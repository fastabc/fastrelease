package quality

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"

	"github.com/fastabc/fastrelease/internal/inventory"
)

type listed struct {
	ImportPath, ForTest, Dir, Name string
	Standard                       bool
	Match                          []string
	Module                         *listedModule
}

type listedModule struct {
	Path, Version, Dir string
	Replace            *listedModule
}

func closure(ctx context.Context, s inventory.Snapshot, src, tmp string, p profile, goBin, modCache string, diag io.Writer) (int, error) {
	var main *inventory.Module
	for i := range s.Modules {
		if s.Modules[i].Dir == p.Module {
			main = &s.Modules[i]
			break
		}
	}
	if main == nil {
		return 0, fmt.Errorf("unknown profile module %s", p.Module)
	}
	dir := filepath.Join(src, filepath.FromSlash(p.Module))
	// A local main-module replace must point to an actual frozen sibling;
	// allowing absolute / escaping paths would silently inspect host source.
	replacements := map[string]string{}
	for _, r := range main.Manifest.Replace {
		if r.New.Version != "" {
			return 0, fmt.Errorf("external versioned replace is not permitted for %s", r.Old.Path)
		}
		dest := filepath.Join(dir, filepath.FromSlash(r.New.Path))
		rel, e := filepath.Rel(src, dest)
		if filepath.IsAbs(r.New.Path) || strings.ContainsAny(r.New.Path, "\\:") || e != nil || !filepath.IsLocal(rel) || s.Files[filepath.ToSlash(filepath.Join(rel, "go.mod"))] == "" {
			return 0, fmt.Errorf("non-frozen replace for %s", r.Old.Path)
		}
		var identity string
		for _, m := range s.Modules {
			if m.Dir == filepath.ToSlash(rel) {
				identity = m.Path
				break
			}
		}
		if identity != r.Old.Path {
			return 0, fmt.Errorf("replacement module identity mismatch for %s", r.Old.Path)
		}
		actual, err := filepath.EvalSymlinks(dest)
		if err != nil {
			return 0, err
		}
		replacements[r.Old.Path] = actual
	}
	bin, err := exec.LookPath(goBin)
	if err != nil {
		return 0, err
	}
	bin, err = filepath.Abs(bin)
	if err != nil {
		return 0, err
	}
	// Go's telemetry setting is a mode file; an environment string alone can
	// leave a detached telemetry child recreating the deleted scratch HOME.
	telemetry := filepath.Join(tmp, "telemetry")
	if err = os.Mkdir(telemetry, 0700); err != nil {
		return 0, err
	}
	if err = os.WriteFile(filepath.Join(telemetry, "mode"), []byte("off\n"), 0600); err != nil {
		return 0, err
	}
	// Resolve asdf and other shims with the caller's HOME before entering
	// the isolated tree. Read only the selected local toolchain's GOROOT.
	probe := exec.CommandContext(ctx, bin, "env", "GOROOT")
	probe.Dir = tmp
	probe.Env = append(os.Environ(), "TEST_TELEMETRY_DIR="+telemetry, "GOWORK=off", "GOFLAGS=", "GOENV=off", "GOTOOLCHAIN=local", "GOPROXY=off", "GOROOT=")
	root, err := probe.Output()
	if err != nil {
		return 0, fmt.Errorf("locate local go (or pass --go /absolute/go): %w", err)
	}
	goroot := strings.TrimSpace(string(root))
	if !filepath.IsAbs(goroot) {
		return 0, errors.New("invalid Go toolchain root")
	}
	bin = filepath.Join(goroot, "bin", "go")
	if runtime.GOOS == "windows" {
		bin += ".exe"
	}
	if _, e := os.Stat(filepath.Join(dir, "go.mod")); e != nil {
		return 0, e
	}
	args := []string{"list", "-mod=readonly", "-modcacherw", "-buildvcs=false", "-deps", "-json=ImportPath,Standard,ForTest,Module,Match,Name,Dir", "-tags=" + strings.Join(p.Tags, ",")}
	if p.Tests {
		args = append(args, "-test")
	}
	args = append(args, p.Packages...)
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Dir = dir
	cmd.Stderr = diag
	localURL := func(abs string) string {
		path := filepath.ToSlash(abs)
		if !strings.HasPrefix(path, "/") {
			path = "/" + path
		}
		return (&url.URL{Scheme: "file", Path: path}).String()
	}
	proxy := "off"
	if modCache != "" {
		abs, e := filepath.Abs(modCache)
		if e != nil {
			return 0, e
		}
		dl := filepath.Join(abs, "cache", "download")
		info, e := os.Stat(dl)
		if e != nil || !info.IsDir() {
			return 0, errors.New("--mod-cache must contain cache/download")
		}
		proxy = localURL(dl)
	}
	var env []string
	for _, key := range []string{"PATH", "SystemRoot", "COMSPEC", "PATHEXT", "TMPDIR", "TEMP", "TMP"} {
		if v := os.Getenv(key); v != "" {
			env = append(env, key+"="+v)
		}
	}
	cgo := "0"
	if *p.Cgo {
		cgo = "1"
	}
	// Never accept ambient GOFLAGS/-overlay, GOWORK, GOPRIVATE, proxy fallback,
	// GOTOOLCHAIN=auto, or unverified extracted cache contents. The pinned sums
	// must suffice; the real SumDB key is retained with an offline file endpoint.
	cmd.Env = append(env, "HOME="+tmp, "USERPROFILE="+tmp, "GOPATH="+filepath.Join(tmp, "gopath"), "GOMODCACHE="+filepath.Join(tmp, "modcache"), "GOCACHE="+filepath.Join(tmp, "buildcache"), "GOENV=off", "GOWORK=off", "GOTOOLCHAIN=local", "GO111MODULE=on", "TEST_TELEMETRY_DIR="+telemetry, "GOPROXY="+proxy, "GOSUMDB=sum.golang.org "+localURL(filepath.Join(tmp, "offline-sumdb")), "GOVCS=*:off", "GOOS="+p.Goos, "GOARCH="+p.Goarch, "CGO_ENABLED="+cgo)
	sumPath := filepath.Join(dir, "go.sum")
	before, err := os.ReadFile(sumPath)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return 0, err
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return 0, err
	}
	if err = cmd.Start(); err != nil {
		return 0, err
	}
	d := json.NewDecoder(stdout)
	var rows []listed
	for {
		var row listed
		err = d.Decode(&row)
		if err == io.EOF {
			break
		}
		if err != nil {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
			return 0, err
		}
		rows = append(rows, row)
	}
	if err = cmd.Wait(); err != nil {
		return 0, fmt.Errorf("go list -deps failed for %s/%s (offline; prewarm --mod-cache if applicable): %w", p.Goos, p.Goarch, err)
	}
	after, err := os.ReadFile(sumPath)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return 0, err
	}
	if !bytes.Equal(before, after) {
		return 0, errors.New("closure required uncommitted go.sum changes")
	}
	for _, r := range rows {
		if r.Module == nil {
			continue
		}
		if rep := r.Module.Replace; rep != nil {
			expected := replacements[r.Module.Path]
			actual, e := filepath.EvalSymlinks(rep.Dir)
			if expected == "" || rep.Version != "" || e != nil || actual != expected {
				return 0, fmt.Errorf("unexpected actual replacement for %s", r.Module.Path)
			}
			// The module result must describe the same source directory as its
			// replacement, not merely the admitted alias's import path.
			actual, e = filepath.EvalSymlinks(r.Module.Dir)
			if e != nil || actual != expected {
				return 0, fmt.Errorf("unexpected actual module directory for %s", r.Module.Path)
			}
		}
	}
	return evaluate(p, rows)
}

func hasPrefix(s string, list []string) bool {
	for _, prefix := range list {
		if within(s, prefix) {
			return true
		}
	}
	return false
}

func evaluate(p profile, rows []listed) (int, error) {
	seen := map[string]bool{}
	matches := map[string]bool{}
	roots := map[string]string{}
	for _, r := range rows {
		if len(r.Match) > 0 && r.ForTest == "" {
			roots[r.ImportPath] = r.Dir
		}
	}
	for _, r := range rows {
		if r.ImportPath == "" {
			return 0, errors.New("go list emitted empty import path")
		}
		raw, _, _ := strings.Cut(r.ImportPath, " [")
		n := raw
		// Go emits external-test and synthesized test-main packages that belong
		// to the tested package, not third-party dependencies named *.test.
		if p.Tests && r.ForTest != "" && raw == r.ForTest+"_test" {
			n = r.ForTest
		}
		if p.Tests && r.Name == "main" && strings.HasSuffix(raw, ".test") {
			base := strings.TrimSuffix(raw, ".test")
			if d, ok := roots[base]; ok && d == r.Dir {
				n = base
			}
		}
		seen[n] = true
		for _, m := range r.Match {
			matches[m] = true
		}
		if hasPrefix(raw, p.DenyPackagePrefixes) || hasPrefix(n, p.DenyPackagePrefixes) {
			return 0, fmt.Errorf("forbidden package in built closure: %s", n)
		}
		if r.Standard {
			continue
		}
		if p.AllowPackagePrefixes != nil || p.AllowPackages != nil {
			if !slices.Contains(p.AllowPackages, n) && !hasPrefix(n, p.AllowPackagePrefixes) {
				return 0, fmt.Errorf("package not allowed in built closure: %s", n)
			}
		}
		if p.AllowModulePrefixes != nil || p.AllowModules != nil {
			if r.Module == nil || (!slices.Contains(p.AllowModules, r.Module.Path) && !hasPrefix(r.Module.Path, p.AllowModulePrefixes)) {
				return 0, fmt.Errorf("owning module not allowed for package %s", n)
			}
		}
	}
	for _, m := range p.Packages {
		if !matches[m] {
			return 0, fmt.Errorf("package pattern %q matched no roots", m)
		}
	}
	for _, n := range p.RequirePackages {
		if !seen[n] {
			return 0, fmt.Errorf("required package absent from built closure: %s", n)
		}
	}
	return len(seen), nil
}
