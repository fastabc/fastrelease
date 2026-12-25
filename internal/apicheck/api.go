// Package apicheck compares frozen module API surfaces using a pinned,
// independently installed Go Authors apidiff command. It never mutates the
// inspected repositories or treats a compiler/download failure as compatibility.
package apicheck

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"

	"github.com/fastabc/fastrelease/internal/consumer"
	"github.com/fastabc/fastrelease/internal/inventory"
	"github.com/fastabc/fastrelease/internal/plan"
	"golang.org/x/mod/semver"
)

const ToolVersion = "v0.0.0-20260908205506-85c1c2202aba"
const toolModule = "golang.org/x/exp"

type Request struct {
	Ref, Base, Version, GoBinary, APIDiff string
	Targets                               []string
	BasePolicy                            []byte
	ToolNetwork, TrustSource              bool
}
type Result struct {
	Dir              string `json:"directory"`
	Module           string `json:"module"`
	Baseline         string `json:"baseline_commit"`
	Candidate        string `json:"candidate_commit"`
	BaseVersion      string `json:"base_version"`
	CandidateVersion string `json:"candidate_version"`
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

func Run(ctx context.Context, repo string, raw []byte, req Request) (Report, error) {
	out := Report{Scope: "frozen-public-go-api-native", Tool: toolModule + "/cmd/apidiff@" + ToolVersion, GOOS: runtime.GOOS, GOARCH: runtime.GOARCH, Base: req.Base, Version: req.Version, Results: []Result{}}
	if !req.TrustSource {
		return out, errors.New("api-check requires --trust-source for loading committed Go source")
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
	if len(req.BasePolicy) > 0 {
		basePolicy = req.BasePolicy
	}
	baseline, e := plan.Check(repo, basePolicy, plan.Request{Published: true, Version: req.Base, Targets: req.Targets})
	if e != nil {
		return out, e
	}
	if allSDKs {
		baseSnapshot, err := inventory.Read(repo, baseline.Commit)
		if err != nil {
			return out, err
		}
		baseDescription, err := plan.Describe(baseSnapshot, basePolicy, req.Base)
		if err != nil {
			return out, err
		}
		for _, m := range baseDescription.Modules {
			if m.Role == "sdk" && !slices.Contains(req.Targets, m.Dir) {
				return out, fmt.Errorf("%s: previously published SDK missing from candidate API inventory", m.Dir)
			}
		}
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
	roots := map[string]string{}
	snapshots := map[string]inventory.Snapshot{snap.Commit: snap}
	load := func(commit string) (inventory.Snapshot, string, error) {
		if root := roots[commit]; root != "" {
			return snapshots[commit], root, nil
		}
		s, ok := snapshots[commit]
		if !ok {
			s, e = inventory.Read(repo, commit)
			if e != nil {
				return s, "", e
			}
			snapshots[commit] = s
		}
		root := filepath.Join(tmp, "src-"+commit)
		if e := consumer.Materialize(ctx, repo, root, s); e != nil {
			return s, "", e
		}
		roots[commit] = root
		return s, root, nil
	}
	byDir := func(r plan.Report, dir string) (plan.Evidence, bool) {
		for _, ev := range r.Checked {
			if ev.Dir == dir {
				return ev, true
			}
		}
		return plan.Evidence{}, false
	}
	find := func(s inventory.Snapshot, dir string) (inventory.Module, bool) {
		for _, m := range s.Modules {
			if m.Dir == dir {
				return m, true
			}
		}
		return inventory.Module{}, false
	}
	failed := false
	for n, dir := range req.Targets {
		oldEv, ok := byDir(baseline, dir)
		if !ok {
			return out, fmt.Errorf("%s: missing base module", dir)
		}
		newEv, ok := byDir(candidate, dir)
		if !ok {
			return out, fmt.Errorf("%s: missing candidate module", dir)
		}
		oldSnap, oldRoot, e := load(oldEv.Commit)
		if e != nil {
			return out, e
		}
		newSnap, newRoot, e := load(newEv.Commit)
		if e != nil {
			return out, e
		}
		oldMod, ok := find(oldSnap, dir)
		if !ok {
			return out, fmt.Errorf("%s: missing base module", dir)
		}
		newMod, ok := find(newSnap, dir)
		if !ok || newMod.Path != oldMod.Path {
			return out, fmt.Errorf("%s: module identity changed", dir)
		}
		// A development sibling replacement may be inventoried by policy, but API
		// comparison never reads source outside a frozen tree.
		for _, m := range []inventory.Module{oldMod, newMod} {
			for _, r := range m.Manifest.Replace {
				if _, same := m.Requires[r.Old.Path]; !same {
					return out, fmt.Errorf("%s: API comparison refuses external replacement", dir)
				}
			}
		}
		oldFile := filepath.Join(tmp, fmt.Sprintf("%d-base.api", n))
		newFile := filepath.Join(tmp, fmt.Sprintf("%d-candidate.api", n))
		for _, item := range []struct{ root, file, label string }{{oldRoot, oldFile, "base"}, {newRoot, newFile, "candidate"}} {
			if _, e = runTool(ctx, tool, filepath.Join(item.root, filepath.FromSlash(dir)), env, "-m", "-w", item.file, newMod.Path); e != nil {
				return out, fmt.Errorf("%s: %s API load failed: %w", dir, item.label, e)
			}
		}
		changes, e := runTool(ctx, tool, tmp, env, "-m", oldFile, newFile)
		if e != nil {
			return out, e
		}
		incompatible, e := runTool(ctx, tool, tmp, env, "-m", "-incompatible", oldFile, newFile)
		if e != nil {
			return out, e
		}
		baseVersion, candidateVersion := path.Base(oldEv.Tag), path.Base(newEv.Tag)
		ok = acceptable(baseVersion, candidateVersion, changes, incompatible)
		failed = failed || !ok
		out.Results = append(out.Results, Result{Dir: dir, Module: newMod.Path, Baseline: oldEv.Commit, Candidate: newEv.Commit, BaseVersion: baseVersion, CandidateVersion: candidateVersion, Changes: strings.TrimSpace(changes), Compatible: ok})
	}
	if failed {
		return out, errors.New("API compatibility gate rejected changes; review module report (patch releases cannot add API; breaking changes require a separate reviewed migration)")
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
