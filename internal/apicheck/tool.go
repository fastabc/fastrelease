package apicheck

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
)

const ToolVersion = "v0.0.0-20260908205506-85c1c2202aba"
const toolModule = "golang.org/x/exp"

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
