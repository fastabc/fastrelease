// Package apicheck compares frozen module API surfaces using a pinned,
// independently installed Go Authors apidiff command. It never mutates the
// inspected repositories or treats a compiler/download failure as compatibility.
package apicheck

import (
	"context"
	"errors"
	"fmt"
	goversion "go/version"
	"maps"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/fastabc/fastrelease/internal/consumer"
	"github.com/fastabc/fastrelease/internal/inventory"
	"github.com/fastabc/fastrelease/internal/plan"
	"golang.org/x/mod/semver"
)

const (
	StatusChecked        = "checked"
	StatusUnchanged      = "unchanged"
	StatusSkippedPinOnly = "skipped_pin_only"
	StatusNew            = "new"
)

type Request struct {
	Ref, Base, Version, GoBinary, APIDiff string
	Targets                               []string
	BasePolicy                            []byte
	Jobs                                  int
	SkipPinOnly                           bool
	ToolNetwork, TrustSource              bool
}

type Result struct {
	Dir              string `json:"directory"`
	Module           string `json:"module"`
	Baseline         string `json:"baseline_commit,omitempty"`
	Candidate        string `json:"candidate_commit"`
	BaseVersion      string `json:"base_version,omitempty"`
	CandidateVersion string `json:"candidate_version"`
	Status           string `json:"status,omitempty"`
	Changes          string `json:"changes,omitempty"`
	Compatible       bool   `json:"compatible"`
}

// ErrCompatibility is returned only after every requested comparison has
// completed and a semantic API compatibility gate was rejected.
var ErrCompatibility = errors.New("API compatibility gate rejected changes; review module report (patch releases cannot add API; breaking changes require a separate reviewed migration)")

type Report struct {
	PolicySHA256           string   `json:"policy_sha256"`
	BasePolicySHA256       string   `json:"base_policy_sha256"`
	CandidateClosureSHA256 string   `json:"candidate_closure_sha256"`
	BaselineClosureSHA256  string   `json:"baseline_closure_sha256"`
	Go                     string   `json:"go"`
	ReviewedSHA256         string   `json:"reviewed_report_sha256,omitempty"`
	Scope                  string   `json:"scope"`
	Tool                   string   `json:"tool"`
	GOOS                   string   `json:"goos"`
	GOARCH                 string   `json:"goarch"`
	CGO                    bool     `json:"cgo"`
	PolicyBlob             string   `json:"policy_blob,omitempty"`
	Base                   string   `json:"base_version"`
	Version                string   `json:"candidate_version"`
	Results                []Result `json:"results"`
}

type workKind int

const (
	workDiff workKind = iota
	workNew
	workUnchanged
	workSkipPinOnly
)

type workItem struct {
	index            int
	dir              string
	kind             workKind
	modPath          string
	baseEv           plan.Evidence
	candEv           plan.Evidence
	baseDeps         []string
	candDeps         []string
	baseVersion      string
	candidateVersion string
}

func Run(ctx context.Context, repo string, raw []byte, req Request) (Report, error) {
	scope := "frozen-public-go-api-native"
	if req.SkipPinOnly {
		scope = "frozen-public-go-api-native+skip-pin-only"
	}
	out := Report{
		Scope:   scope,
		Tool:    toolModule + "/cmd/apidiff@" + ToolVersion,
		GOOS:    runtime.GOOS,
		GOARCH:  runtime.GOARCH,
		Base:    req.Base,
		Version: req.Version,
		Results: []Result{},
	}
	if !req.TrustSource {
		return out, errors.New("api-check requires --trust-source for loading committed Go source")
	}
	if req.Jobs < 0 {
		return out, errors.New("api-check --jobs cannot be negative")
	}
	if req.Base == "latest" {
		rootMod, err := plan.ModulePath(raw)
		if err != nil {
			return out, err
		}
		latest, err := inventory.LatestStableRootTag(repo, rootMod)
		if err != nil {
			return out, err
		}
		req.Base = latest
		out.Base = latest
	}
	if req.Version == "next-minor" || req.Version == "next-patch" {
		derived, err := nextAPIVersion(req.Base, req.Version)
		if err != nil {
			return out, err
		}
		req.Version = derived
		out.Version = derived
	}
	if req.Base == "" || req.Version == "" || !semver.IsValid(req.Base) || !semver.IsValid(req.Version) || semver.Compare(req.Version, req.Base) < 0 {
		return out, errors.New("api-check requires an explicit released base and candidate version >= base")
	}
	if req.Ref == "" {
		req.Ref = "HEAD"
	}
	snap, e := inventory.Read(repo, req.Ref)
	if e != nil {
		return out, e
	}
	described, e := plan.Describe(snap, raw, req.Version)
	if e != nil {
		return out, e
	}
	allSDKs := len(req.Targets) == 0
	if allSDKs {
		for _, m := range described.Modules {
			if m.Role == "sdk" {
				req.Targets = append(req.Targets, m.Dir)
			}
		}
	}
	if len(req.Targets) == 0 {
		return out, errors.New("no SDK API targets; applications/CLI use their own artifact contract")
	}
	for _, dir := range req.Targets {
		if !slices.ContainsFunc(described.Modules, func(m inventory.Module) bool { return m.Dir == dir && m.Role == "sdk" }) {
			return out, fmt.Errorf("%s: API target must be an SDK", dir)
		}
	}
	candidate, e := plan.Check(repo, raw, plan.Request{Ref: snap.Commit, Version: req.Version, Targets: req.Targets})
	if e != nil {
		return out, e
	}
	basePolicy := raw
	allowExtraBaseRoles := true
	if len(req.BasePolicy) > 0 {
		basePolicy = req.BasePolicy
		allowExtraBaseRoles = false
	}
	baseline, e := plan.Check(repo, basePolicy, plan.Request{
		Published:             true,
		Version:               req.Base,
		Targets:               req.Targets,
		AllowLegacySums:       true,
		AllowNewTargets:       true,
		AllowExtraPolicyRoles: allowExtraBaseRoles,
	})
	if e != nil {
		return out, e
	}
	out.PolicySHA256 = candidate.PolicySHA256
	out.BasePolicySHA256 = baseline.PolicySHA256
	out.CandidateClosureSHA256, e = closureFingerprint(candidate)
	if e != nil {
		return out, e
	}
	out.BaselineClosureSHA256, e = closureFingerprint(baseline)
	if e != nil {
		return out, e
	}
	snapshots := map[string]inventory.Snapshot{snap.Commit: snap}
	readSnapshot := func(commit string) (inventory.Snapshot, error) {
		if s, ok := snapshots[commit]; ok {
			return s, nil
		}
		s, err := inventory.Read(repo, commit)
		if err != nil {
			return inventory.Snapshot{}, err
		}
		snapshots[commit] = s
		return s, nil
	}
	if allSDKs {
		baseSnapshot, err := readSnapshot(baseline.Commit)
		if err != nil {
			return out, err
		}
		baseDescription, err := plan.DescribeBaseline(baseSnapshot, basePolicy, req.Base, allowExtraBaseRoles)
		if err != nil {
			return out, err
		}
		for _, m := range baseDescription.Modules {
			if m.Role == "sdk" && !slices.Contains(req.Targets, m.Dir) {
				return out, fmt.Errorf("%s: previously published SDK missing from candidate API inventory", m.Dir)
			}
		}
	}

	candEvByDir := map[string]plan.Evidence{}
	for _, ev := range candidate.Checked {
		candEvByDir[ev.Dir] = ev
	}
	baseEvByDir := map[string]plan.Evidence{}
	for _, ev := range baseline.Checked {
		baseEvByDir[ev.Dir] = ev
	}
	for _, ev := range baseline.Checked {
		if _, err := readSnapshot(ev.Commit); err != nil {
			return out, err
		}
	}

	findMod := func(s inventory.Snapshot, dir string) (inventory.Module, bool) {
		for _, m := range s.Modules {
			if m.Dir == dir {
				return m, true
			}
		}
		return inventory.Module{}, false
	}
	checkExternalReplaces := func(dir string, m inventory.Module) error {
		// A development sibling replacement may be inventoried by policy, but API
		// comparison never reads source outside a frozen tree.
		for _, r := range m.Manifest.Replace {
			if _, same := m.Requires[r.Old.Path]; !same {
				return fmt.Errorf("%s: API comparison refuses external replacement", dir)
			}
		}
		return nil
	}

	// Precompute module file ownership per snapshot so unchanged/pin-only checks
	// are O(files) once per commit rather than O(targets * files).
	ownedFull := map[string]map[string]map[string]string{}
	ownedSrc := map[string]map[string]map[string]string{}
	getOwned := func(commit string, includeManifest bool) map[string]map[string]string {
		cache := ownedSrc
		if includeManifest {
			cache = ownedFull
		}
		if byDir, ok := cache[commit]; ok {
			return byDir
		}
		s := snapshots[commit]
		full, src := partitionModuleFiles(s)
		ownedFull[commit] = full
		ownedSrc[commit] = src
		if includeManifest {
			return full
		}
		return src
	}

	closureOf := func(evByDir map[string]plan.Evidence, dir string) []string {
		seen := map[string]bool{dir: true}
		var outDeps []string
		var visit func(string)
		visit = func(cur string) {
			ev, ok := evByDir[cur]
			if !ok {
				return
			}
			s := snapshots[ev.Commit]
			m, ok := findMod(s, cur)
			if !ok {
				return
			}
			pathToDir := map[string]string{}
			for _, mod := range s.Modules {
				pathToDir[mod.Path] = mod.Dir
			}
			var deps []string
			for reqPath := range m.Requires {
				if depDir, ok := pathToDir[reqPath]; ok && depDir != cur {
					deps = append(deps, depDir)
				}
			}
			slices.Sort(deps)
			for _, depDir := range deps {
				if seen[depDir] {
					continue
				}
				seen[depDir] = true
				outDeps = append(outDeps, depDir)
				visit(depDir)
			}
		}
		visit(dir)
		slices.Sort(outDeps)
		return outDeps
	}

	unchangedMemo := map[string]bool{}
	var isFullyUnchanged func(dir string) bool
	isFullyUnchanged = func(dir string) bool {
		if v, ok := unchangedMemo[dir]; ok {
			return v
		}
		oldEv, hasOld := baseEvByDir[dir]
		newEv, hasNew := candEvByDir[dir]
		if !hasOld || !hasNew {
			unchangedMemo[dir] = false
			return false
		}
		oldSnap, newSnap := snapshots[oldEv.Commit], snapshots[newEv.Commit]
		oldMod, ok1 := findMod(oldSnap, dir)
		newMod, ok2 := findMod(newSnap, dir)
		if !ok1 || !ok2 || oldMod.Path != newMod.Path {
			unchangedMemo[dir] = false
			return false
		}
		if !maps.Equal(getOwned(oldEv.Commit, true)[dir], getOwned(newEv.Commit, true)[dir]) {
			unchangedMemo[dir] = false
			return false
		}
		oldDeps := closureOf(baseEvByDir, dir)
		newDeps := closureOf(candEvByDir, dir)
		if !slices.Equal(oldDeps, newDeps) {
			unchangedMemo[dir] = false
			return false
		}
		for _, dep := range newDeps {
			if !isFullyUnchanged(dep) {
				unchangedMemo[dir] = false
				return false
			}
		}
		unchangedMemo[dir] = true
		return true
	}

	targetSet := map[string]bool{}
	for _, d := range req.Targets {
		targetSet[d] = true
	}
	isPinOnlySkip := func(dir string, oldDeps, newDeps []string) bool {
		if !req.SkipPinOnly || len(newDeps) == 0 || !slices.Equal(oldDeps, newDeps) {
			return false
		}
		oldEv, hasOld := baseEvByDir[dir]
		newEv, hasNew := candEvByDir[dir]
		if !hasOld || !hasNew {
			return false
		}
		oldMod, ok1 := findMod(snapshots[oldEv.Commit], dir)
		newMod, ok2 := findMod(snapshots[newEv.Commit], dir)
		if !ok1 || !ok2 || oldMod.Path != newMod.Path {
			return false
		}
		if oldMod.Go != newMod.Go || oldMod.Toolchain != newMod.Toolchain || oldMod.Excludes != newMod.Excludes {
			return false
		}
		if !maps.Equal(oldMod.External, newMod.External) || !sameKeys(oldMod.Requires, newMod.Requires) {
			return false
		}
		if !maps.Equal(getOwned(oldEv.Commit, false)[dir], getOwned(newEv.Commit, false)[dir]) {
			return false
		}
		for _, dep := range newDeps {
			if !targetSet[dep] {
				return false
			}
		}
		return true
	}

	items := make([]workItem, 0, len(req.Targets))
	var active []workItem
	for idx, dir := range req.Targets {
		newEv, ok := candEvByDir[dir]
		if !ok {
			return out, fmt.Errorf("%s: missing candidate module", dir)
		}
		newMod, ok := findMod(snapshots[newEv.Commit], dir)
		if !ok {
			return out, fmt.Errorf("%s: missing candidate module", dir)
		}
		if err := checkExternalReplaces(dir, newMod); err != nil {
			return out, err
		}
		candDeps := closureOf(candEvByDir, dir)
		candVer := path.Base(newEv.Tag)

		oldEv, hasOld := baseEvByDir[dir]
		if !hasOld {
			it := workItem{
				index:            idx,
				dir:              dir,
				kind:             workNew,
				modPath:          newMod.Path,
				candEv:           newEv,
				candDeps:         candDeps,
				candidateVersion: candVer,
			}
			items = append(items, it)
			active = append(active, it)
			continue
		}
		oldMod, ok := findMod(snapshots[oldEv.Commit], dir)
		if !ok {
			return out, fmt.Errorf("%s: missing base module", dir)
		}
		if newMod.Path != oldMod.Path {
			return out, fmt.Errorf("%s: module identity changed", dir)
		}
		if err := checkExternalReplaces(dir, oldMod); err != nil {
			return out, err
		}
		baseDeps := closureOf(baseEvByDir, dir)
		baseVer := path.Base(oldEv.Tag)

		it := workItem{
			index:            idx,
			dir:              dir,
			kind:             workDiff,
			modPath:          newMod.Path,
			baseEv:           oldEv,
			candEv:           newEv,
			baseDeps:         baseDeps,
			candDeps:         candDeps,
			baseVersion:      baseVer,
			candidateVersion: candVer,
		}
		switch {
		case isFullyUnchanged(dir):
			it.kind = workUnchanged
		case isPinOnlySkip(dir, baseDeps, candDeps):
			it.kind = workSkipPinOnly
		default:
			active = append(active, it)
		}
		items = append(items, it)
	}

	results := make([]Result, len(items))
	for _, it := range items {
		switch it.kind {
		case workUnchanged:
			results[it.index] = Result{
				Dir:              it.dir,
				Module:           it.modPath,
				Baseline:         it.baseEv.Commit,
				Candidate:        it.candEv.Commit,
				BaseVersion:      it.baseVersion,
				CandidateVersion: it.candidateVersion,
				Status:           StatusUnchanged,
				Compatible:       true,
			}
		case workSkipPinOnly:
			results[it.index] = Result{
				Dir:              it.dir,
				Module:           it.modPath,
				Baseline:         it.baseEv.Commit,
				Candidate:        it.candEv.Commit,
				BaseVersion:      it.baseVersion,
				CandidateVersion: it.candidateVersion,
				Status:           StatusSkippedPinOnly,
				Compatible:       true,
			}
		}
	}

	if len(active) == 0 {
		out.Go = "not-executed"
		out.Results = results
		return out, nil
	}
	tmp, e := os.MkdirTemp("", "fastrelease-api-")
	if e != nil {
		return out, e
	}
	defer consumer.Cleanup(tmp)
	goBin := req.GoBinary
	if goBin == "" {
		goBin = "go"
	}
	goBin, e = exec.LookPath(goBin)
	if e != nil {
		return out, errors.New("go executable unavailable")
	}
	goBin, e = filepath.Abs(goBin)
	if e != nil {
		return out, e
	}
	env := apiEnv(goBin, tmp)
	gov, e := runTool(ctx, goBin, tmp, env, "env", "GOVERSION")
	if e != nil {
		return out, e
	}
	out.Go = strings.TrimSpace(gov)
	if !goversion.IsValid(out.Go) {
		return out, errors.New("cannot determine exact API comparison Go toolchain")
	}
	tool, e := prepareTool(ctx, goBin, req.APIDiff, tmp, env, req.ToolNetwork)
	if e != nil {
		return out, e
	}

	// Materialize base and candidate commits into separate scratch trees so same-repo
	// local replaces never collide even when commits overlap.
	baseRoots := map[string]string{}
	candRoots := map[string]string{}
	materialize := func(roots map[string]string, prefix, commit string) (string, error) {
		if root := roots[commit]; root != "" {
			return root, nil
		}
		root := filepath.Join(tmp, prefix+"-"+commit)
		if err := consumer.Materialize(ctx, repo, root, snapshots[commit]); err != nil {
			return "", err
		}
		roots[commit] = root
		return root, nil
	}
	prepareSide := func(roots map[string]string, prefix string, evByDir map[string]plan.Evidence, dir string, deps []string) (string, error) {
		ev := evByDir[dir]
		root, err := materialize(roots, prefix, ev.Commit)
		if err != nil {
			return "", err
		}
		if len(deps) == 0 {
			return root, nil
		}
		depDirs := map[string]string{}
		for _, dep := range deps {
			depEv, ok := evByDir[dep]
			if !ok {
				return "", fmt.Errorf("%s: missing dependency %s", dir, dep)
			}
			depRoot, err := materialize(roots, prefix, depEv.Commit)
			if err != nil {
				return "", err
			}
			depMod, ok := findMod(snapshots[depEv.Commit], dep)
			if !ok {
				return "", fmt.Errorf("%s: missing dependency module %s", dir, dep)
			}
			depDirs[depMod.Path] = filepath.Join(depRoot, filepath.FromSlash(dep))
		}
		modDir := filepath.Join(root, filepath.FromSlash(dir))
		if err := rewriteSameRepoReplaces(modDir, depDirs); err != nil {
			return "", fmt.Errorf("%s: prepare same-repo replaces: %w", dir, err)
		}
		return root, nil
	}

	type preparedItem struct {
		workItem
		baseRoot string
		candRoot string
	}
	prepared := make([]preparedItem, 0, len(active))
	for _, it := range active {
		candRoot, err := prepareSide(candRoots, "cand", candEvByDir, it.dir, it.candDeps)
		if err != nil {
			return out, err
		}
		var baseRoot string
		if it.kind == workDiff {
			baseRoot, err = prepareSide(baseRoots, "base", baseEvByDir, it.dir, it.baseDeps)
			if err != nil {
				return out, err
			}
		}
		prepared = append(prepared, preparedItem{workItem: it, baseRoot: baseRoot, candRoot: candRoot})
	}

	jobs := req.Jobs
	if jobs == 0 {
		jobs = min(runtime.GOMAXPROCS(0), 4)
		if jobs < 1 {
			jobs = 1
		}
	}
	if jobs > len(prepared) {
		jobs = len(prepared)
	}

	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	var (
		mu       sync.Mutex
		firstErr error
	)
	ch := make(chan preparedItem, len(prepared))
	for _, p := range prepared {
		ch <- p
	}
	close(ch)

	var wg sync.WaitGroup
	for range jobs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for p := range ch {
				if runCtx.Err() != nil {
					return
				}
				res, err := executeItem(runCtx, tool, tmp, env, p.workItem, p.baseRoot, p.candRoot)
				if err != nil {
					mu.Lock()
					if firstErr == nil {
						firstErr = err
					}
					mu.Unlock()
					cancel()
					return
				}
				results[p.index] = res
			}
		}()
	}
	wg.Wait()

	if firstErr != nil {
		return out, firstErr
	}
	incompat := map[string]bool{}
	for _, res := range results {
		if !res.Compatible {
			incompat[res.Dir] = true
		}
	}
	for _, it := range items {
		if it.kind != workSkipPinOnly {
			continue
		}
		for _, dep := range it.candDeps {
			if incompat[dep] {
				results[it.index].Compatible = false
				break
			}
		}
	}
	failed := len(incompat) > 0
	out.Results = results
	if failed {
		return out, ErrCompatibility
	}
	return out, nil
}

func acceptable(base, candidate, changes, incompatible string) bool {
	if !semver.IsValid(base) || !semver.IsValid(candidate) || semver.Compare(candidate, base) < 0 {
		return false
	}
	sameMinor := semver.MajorMinor(base) == semver.MajorMinor(candidate)
	return strings.TrimSpace(incompatible) == "" && (!sameMinor || strings.TrimSpace(changes) == "")
}

func nextAPIVersion(base, mode string) (string, error) {
	if !semver.IsValid(base) || semver.Canonical(base) != base || semver.Prerelease(base) != "" {
		return "", fmt.Errorf("%s requires a canonical stable base version, got %q", mode, base)
	}
	parts := strings.Split(strings.TrimPrefix(base, "v"), ".")
	if len(parts) != 3 {
		return "", fmt.Errorf("invalid base version %q", base)
	}
	maj, err1 := strconv.Atoi(parts[0])
	min, err2 := strconv.Atoi(parts[1])
	patch, err3 := strconv.Atoi(parts[2])
	if err1 != nil || err2 != nil || err3 != nil {
		return "", fmt.Errorf("invalid base version %q", base)
	}
	if mode == "next-minor" {
		return fmt.Sprintf("v%d.%d.0-rc.1", maj, min+1), nil
	}
	return fmt.Sprintf("v%d.%d.%d-rc.1", maj, min, patch+1), nil
}
