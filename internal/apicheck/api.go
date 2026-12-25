// Package apicheck compares frozen module API surfaces using a pinned,
// independently installed Go Authors apidiff command. It never mutates the
// inspected repositories or treats a compiler/download failure as compatibility.
package apicheck

import (
	"context"
	"errors"
	"fmt"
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
	"golang.org/x/mod/modfile"
	"golang.org/x/mod/semver"
)

const ToolVersion = "v0.0.0-20260908205506-85c1c2202aba"
const toolModule = "golang.org/x/exp"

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

type Report struct {
	Scope      string   `json:"scope"`
	Tool       string   `json:"tool"`
	GOOS       string   `json:"goos"`
	GOARCH     string   `json:"goarch"`
	CGO        bool     `json:"cgo"`
	PolicyBlob string   `json:"policy_blob,omitempty"`
	Base       string   `json:"base_version"`
	Version    string   `json:"candidate_version"`
	Results    []Result `json:"results"`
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
		return out, errors.New("API compatibility gate rejected changes; review module report (patch releases cannot add API; breaking changes require a separate reviewed migration)")
	}
	return out, nil
}

func executeItem(ctx context.Context, tool, tmp string, env []string, it workItem, baseRoot, candRoot string) (Result, error) {
	newFile := filepath.Join(tmp, fmt.Sprintf("%d-candidate.api", it.index))
	if _, err := runTool(ctx, tool, filepath.Join(candRoot, filepath.FromSlash(it.dir)), env, "-m", "-w", newFile, it.modPath); err != nil {
		return Result{}, fmt.Errorf("%s: candidate API load failed: %w", it.dir, err)
	}
	if it.kind == workNew {
		return Result{
			Dir:              it.dir,
			Module:           it.modPath,
			Candidate:        it.candEv.Commit,
			CandidateVersion: it.candidateVersion,
			Status:           StatusNew,
			Compatible:       true,
		}, nil
	}
	oldFile := filepath.Join(tmp, fmt.Sprintf("%d-base.api", it.index))
	if _, err := runTool(ctx, tool, filepath.Join(baseRoot, filepath.FromSlash(it.dir)), env, "-m", "-w", oldFile, it.modPath); err != nil {
		return Result{}, fmt.Errorf("%s: base API load failed: %w", it.dir, err)
	}
	changes, err := runTool(ctx, tool, tmp, env, "-m", oldFile, newFile)
	if err != nil {
		return Result{}, err
	}
	incompatible, err := runTool(ctx, tool, tmp, env, "-m", "-incompatible", oldFile, newFile)
	if err != nil {
		return Result{}, err
	}
	ok := acceptable(it.baseVersion, it.candidateVersion, changes, incompatible)
	return Result{
		Dir:              it.dir,
		Module:           it.modPath,
		Baseline:         it.baseEv.Commit,
		Candidate:        it.candEv.Commit,
		BaseVersion:      it.baseVersion,
		CandidateVersion: it.candidateVersion,
		Status:           StatusChecked,
		Changes:          strings.TrimSpace(changes),
		Compatible:       ok,
	}, nil
}

func partitionModuleFiles(s inventory.Snapshot) (full, src map[string]map[string]string) {
	full = map[string]map[string]string{}
	src = map[string]map[string]string{}
	nested := make([]string, 0, len(s.Modules))
	for _, m := range s.Modules {
		full[m.Dir] = map[string]string{}
		src[m.Dir] = map[string]string{}
		if m.Dir != "." {
			nested = append(nested, m.Dir)
		}
	}
	// Longest prefix first so nested sub-modules claim their own files before parents.
	slices.SortFunc(nested, func(a, b string) int {
		if len(a) != len(b) {
			return len(b) - len(a)
		}
		return strings.Compare(a, b)
	})
	for name, oid := range s.Files {
		owner := "."
		rel := name
		for _, mDir := range nested {
			if rest, ok := strings.CutPrefix(name, mDir+"/"); ok {
				owner = mDir
				rel = rest
				break
			}
		}
		isBuildSrc := (strings.HasSuffix(rel, ".go") && !strings.HasSuffix(rel, "_test.go")) || strings.HasSuffix(rel, ".s")
		isManifest := rel == "go.mod" || rel == "go.sum"
		if isBuildSrc {
			src[owner][rel] = oid
			full[owner][rel] = oid
		} else if isManifest {
			full[owner][rel] = oid
		}
	}
	return full, src
}

func sameKeys(a, b map[string]string) bool {
	if len(a) != len(b) {
		return false
	}
	for k := range a {
		if _, ok := b[k]; !ok {
			return false
		}
	}
	return true
}

func rewriteSameRepoReplaces(modDir string, depDirs map[string]string) error {
	modPath := filepath.Join(modDir, "go.mod")
	raw, err := os.ReadFile(modPath)
	if err != nil {
		return err
	}
	mf, err := modfile.Parse("go.mod", raw, nil)
	if err != nil {
		return err
	}
	for _, r := range slices.Clone(mf.Replace) {
		if _, ok := depDirs[r.Old.Path]; ok {
			if err := mf.DropReplace(r.Old.Path, r.Old.Version); err != nil {
				return err
			}
		}
	}
	paths := make([]string, 0, len(depDirs))
	for p := range depDirs {
		paths = append(paths, p)
	}
	slices.Sort(paths)
	for _, p := range paths {
		if err := mf.AddReplace(p, "", filepath.ToSlash(depDirs[p]), ""); err != nil {
			return err
		}
	}
	mf.Cleanup()
	formatted, err := mf.Format()
	if err != nil {
		return err
	}
	return os.WriteFile(modPath, formatted, 0600)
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

// Only the trusted existing dependency cache is consulted. No external Go
// request, automatic toolchain download or worktree modification is allowed.
func apiEnv(goBin, tmp string) []string {
	drop := map[string]bool{"GOENV": true, "GOWORK": true, "GOTOOLCHAIN": true, "GOPROXY": true, "GOPRIVATE": true, "GONOPROXY": true, "GONOSUMDB": true, "GOSUMDB": true, "GOINSECURE": true, "GOFLAGS": true, "GOROOT": true, "GOOS": true, "GOARCH": true, "CGO_ENABLED": true, "GOBIN": true, "PATH": true}
	env := []string{}
	for _, v := range os.Environ() {
		name, _, _ := strings.Cut(v, "=")
		if !drop[strings.ToUpper(name)] {
			env = append(env, v)
		}
	}
	env = append(env, "GOENV=off", "GOWORK=off", "GOTOOLCHAIN=local", "GOPROXY=off", "GOPRIVATE=", "GONOPROXY=none", "GONOSUMDB=none", "GOINSECURE=none", "GOSUMDB=sum.golang.org http://127.0.0.1:0", "GOFLAGS=-mod=readonly", "GOOS="+runtime.GOOS, "GOARCH="+runtime.GOARCH, "CGO_ENABLED=0", "GOBIN="+tmp, "PATH="+filepath.Dir(goBin)+string(os.PathListSeparator)+os.Getenv("PATH"))
	return env
}

func prepareTool(ctx context.Context, goBin, existing, tmp string, env []string, network bool) (string, error) {
	tool := existing
	if tool == "" {
		installEnv := slices.Clone(env)
		if network {
			installEnv = slices.DeleteFunc(installEnv, func(v string) bool { return strings.HasPrefix(v, "GOPROXY=") || strings.HasPrefix(v, "GOSUMDB=") })
			installEnv = append(installEnv, "GOPROXY=https://proxy.golang.org", "GOSUMDB=sum.golang.org")
		}
		if _, e := runTool(ctx, goBin, tmp, installEnv, "install", toolModule+"/cmd/apidiff@"+ToolVersion); e != nil {
			return "", fmt.Errorf("pinned apidiff requires Go 1.26+ and cached tool dependencies (or --tool-network for the pinned public tool only): %w", e)
		}
		tool = filepath.Join(tmp, "apidiff")
		if runtime.GOOS == "windows" {
			tool += ".exe"
		}
	} else {
		var e error
		tool, e = filepath.Abs(tool)
		if e != nil {
			return "", e
		}
	}
	meta, e := runTool(ctx, goBin, tmp, env, "version", "-m", tool)
	if e != nil {
		return "", e
	}
	var pathOK, versionOK bool
	for _, line := range strings.Split(meta, "\n") {
		fields := strings.Fields(line)
		if len(fields) == 2 && fields[0] == "path" && fields[1] == toolModule+"/cmd/apidiff" {
			pathOK = true
		}
		if len(fields) >= 3 && fields[0] == "mod" && fields[1] == toolModule && fields[2] == ToolVersion {
			versionOK = true
		}
	}
	if !pathOK || !versionOK {
		return "", errors.New("apidiff binary does not match the pinned tool module version")
	}
	return tool, nil
}

func runTool(ctx context.Context, exe, dir string, env []string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, exe, args...)
	cmd.Dir = dir
	cmd.Env = env
	result, e := cmd.Output()
	if e != nil {
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		// Go can print local replacement paths, private module paths, or other
		// sensitive diagnostics. Do not expose raw stderr in the public report.
		return "", fmt.Errorf("command %s failed: %w", filepath.Base(exe), e)
	}
	if len(result) > 4<<20 {
		return "", errors.New("API report exceeds 4 MiB")
	}
	return string(result), nil
}
