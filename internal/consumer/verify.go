package consumer

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"

	"github.com/fastabc/fastrelease/internal/plan"
	"golang.org/x/mod/modfile"
	"golang.org/x/mod/module"
)

func write(p string, b []byte) error {
	if e := os.MkdirAll(filepath.Dir(p), 0700); e != nil {
		return e
	}
	return os.WriteFile(p, b, 0600)
}
func (s sandbox) online(ctx context.Context, dir string, f frozen, ver string) (artifact, error) {
	// Never leak modules explicitly marked private by the invoking machine.
	if module.MatchPrefixPatterns(s.private, f.mod.Path) {
		return artifact{}, errors.New("configured private module cannot be sent to a public verification service")
	}
	// No callbacks, transitive downloads or implicit corporate proxy fallback.
	if !strings.HasPrefix(f.mod.Path, "github.com/") {
		return artifact{}, errors.New("direct-source verification supports explicitly public github.com modules only")
	}
	if len(strings.Split(f.mod.Path, "/")) < 3 {
		return artifact{}, errors.New("not a public GitHub repository module")
	}
	sum := fmt.Sprintf("%x", sha256.Sum256([]byte(f.mod.Path)))
	var a [2]artifact
	work := filepath.Join(dir, "origin-"+sum[:12])
	if e := write(filepath.Join(work, "go.mod"), []byte("module example.test/origin\n\ngo 1.25.0\n")); e != nil {
		return artifact{}, e
	}
	for i, route := range []string{publicProxyRoute, directRoute} {
		cache := filepath.Join(work, fmt.Sprintf("cache-%d", i))
		var e error
		a[i], e = s.downloadArtifact(ctx, work, cache, f.mod.Path, ver, route)
		if e != nil {
			return artifact{}, e
		}
	}
	if e := confirm(a[0], a[1], f.mod.Path, ver, f.ev.Commit); e != nil {
		return artifact{}, e
	}
	return a[0], nil
}
func copyFile(dst, src string) error {
	in, e := os.Open(src)
	if e != nil {
		return e
	}
	defer in.Close()
	out, e := os.Create(dst)
	if e != nil {
		return e
	}
	_, e = io.Copy(out, in)
	ce := out.Close()
	if e != nil {
		return e
	}
	return ce
}
func (s sandbox) verify(ctx context.Context, repo, dir string, source map[string]string, closure []frozen, f frozen, req Request, pol policyBits, pub map[string]artifact, supplemental externalLedgers) (TargetResult, error) {
	var result TargetResult
	work := filepath.Join(dir, "consumer")
	cache := filepath.Join(dir, "modcache")
	proxy := filepath.Join(dir, "proxy")
	if e := os.MkdirAll(work, 0700); e != nil {
		return result, e
	}
	paths := map[string]string{}
	for _, n := range closure {
		paths[n.mod.Path] = path.Base(n.ev.Tag)
	}
	trusted, e := collect(ctx, repo, closure, paths, pol.Module)
	if e != nil {
		return result, e
	}
	if e = mergeExternal(trusted, supplemental.metadata); e != nil {
		return result, e
	}
	pubURI := fileURL(proxy) + "," + fileURL(filepath.Join(s.cache, "cache", "download"))
	run := func(args ...string) ([]byte, error) { return s.run(ctx, work, cache, pubURI, "none", false, args...) }
	envRaw, e := run("env", "-json", "GOVERSION", "CGO_ENABLED")
	if e != nil {
		return result, e
	}
	var envCfg struct{ GOVERSION, CGO_ENABLED string }
	if e = json.Unmarshal(envRaw, &envCfg); e != nil {
		return result, e
	}
	gov := strings.TrimSpace(envCfg.GOVERSION)
	cgoEnabled := envCfg.CGO_ENABLED == "1"
	if gov != plan.Floor(f.mod.Go) {
		return result, fmt.Errorf("need exact minimum toolchain %s, got %s; select it via --go", plan.Floor(f.mod.Go), gov)
	}
	var target artifact
	var sources []SourceEvidence
	for _, n := range closure {
		tracked := ledger{}
		var sumBlob []byte
		if oid := n.tree.Files[path.Join(n.mod.Dir, "go.sum")]; oid != "" {
			sumBlob, e = blob(ctx, repo, oid)
			if e != nil {
				return result, e
			}
			if e = tracked.parse(sumBlob, nil); e != nil {
				return result, e
			}
		}
		replaced := map[string]bool{}
		for _, r := range n.mod.Manifest.Replace {
			replaced[r.Old.Path] = true
		}
		// Because closure is in topological post-order, every upstream's exact
		// Sum and GoModSum are already in trusted. Any release-ready internal
		// pin (matches target version, no local replace) must already record
		// matching checksums in its committed go.sum.
		needsRewrite := len(n.mod.Manifest.Replace) > 0
		for _, r := range n.mod.Manifest.Require {
			dep, pin := r.Mod.Path, r.Mod.Version
			if paths[dep] == "" {
				continue
			}
			if pin != paths[dep] {
				needsRewrite = true
				continue
			}
			if replaced[dep] {
				continue
			}
			modKey := dep + " " + pin + "/go.mod"
			if got := tracked[modKey]; got == "" {
				return result, fmt.Errorf("%s: tracked go.sum lacks %s", n.mod.Dir, modKey)
			} else if got != trusted[modKey] {
				return result, fmt.Errorf("%s: tracked go.sum conflicts with computed checksum for %s", n.mod.Dir, modKey)
			}
			zipKey := dep + " " + pin
			gotZip := tracked[zipKey]
			if !r.Indirect && gotZip == "" {
				return result, fmt.Errorf("%s: tracked go.sum lacks %s", n.mod.Dir, zipKey)
			}
			if gotZip != "" && gotZip != trusted[zipKey] {
				return result, fmt.Errorf("%s: tracked go.sum conflicts with computed checksum for %s", n.mod.Dir, zipKey)
			}
		}
		var a artifact
		if req.Published || n.ev.SourceKind == plan.SourcePublished {
			var ok bool
			a, ok = pub[n.mod.Path]
			if !ok {
				if req.PrivateOrigin != nil {
					a, e = s.privateArchive(ctx, repo, n, paths[n.mod.Path], *req.PrivateOrigin)
				} else {
					a, e = s.online(ctx, s.dir, n, paths[n.mod.Path])
				}
				if e != nil {
					return result, e
				}
				pub[n.mod.Path] = a
			}
			stem, e := proxyStem(proxy, n.mod.Path, paths[n.mod.Path])
			if e != nil {
				return result, e
			}
			for ext, src := range map[string]string{".info": a.Info, ".mod": a.GoMod, ".zip": a.Zip} {
				if e = copyFile(stem+ext, src); e != nil {
					return result, e
				}
			}
		} else {
			root := filepath.Join(source[n.ev.Commit], filepath.FromSlash(n.mod.Dir))
			if needsRewrite && sumBlob != nil {
				orig := ledger{}
				if e = orig.parse(sumBlob, func(p, v string) bool { return paths[p] != "" && strings.TrimSuffix(v, "/go.mod") == paths[p] }); e != nil {
					return result, e
				}
				if e = write(filepath.Join(root, "go.sum"), orig.bytes()); e != nil {
					return result, e
				}
			}
			if n.mod.Dir != "." && n.tree.Files[path.Join(n.mod.Dir, "LICENSE")] == "" && n.tree.Files["LICENSE"] != "" {
				b, e := blob(ctx, repo, n.tree.Files["LICENSE"])
				if e != nil {
					return result, e
				}
				if e = write(filepath.Join(root, "LICENSE"), b); e != nil {
					return result, e
				}
			}
			a, e = candidateProxy(proxy, root, paths[n.mod.Path], n, paths)
			if e != nil {
				return result, e
			}
		}
		if e = trusted.add(a.Path, a.Version, a.Sum); e != nil {
			return result, e
		}
		if e = trusted.add(a.Path, a.Version+"/go.mod", a.GoModSum); e != nil {
			return result, e
		}
		if req.Published || req.Staged || req.Formal || req.TidyOnly {
			kind := n.ev.SourceKind
			if req.PrivateOrigin != nil {
				kind = "private-signed-tag"
			} else if kind == "" {
				if req.Published {
					kind = plan.SourcePublished
				} else {
					kind = plan.SourceCandidate
				}
			}
			sources = append(sources, SourceEvidence{Module: n.mod.Path, Version: paths[n.mod.Path], Tag: n.ev.Tag, Commit: n.ev.Commit, SourceKind: kind, Sum: a.Sum, GoModSum: a.GoModSum})
		}
		if n.mod.Path == f.mod.Path {
			target = a
		}
	}
	if !req.Published {
		if e = s.tidy(ctx, filepath.Join(source[f.ev.Commit], filepath.FromSlash(f.mod.Dir)), filepath.Join(dir, "tidy-cache"), pubURI, f, paths, trusted, req.TidyOnly); e != nil {
			return result, e
		}
	}
	if req.TidyOnly {
		return TargetResult{Directory: f.mod.Dir, Module: f.mod.Path, Version: paths[f.mod.Path], Commit: f.ev.Commit, Sources: sources, Go: gov, Sum: target.Sum, GoModSum: target.GoModSum, Scope: "frozen-tidy-check"}, nil
	}
	if e = mergeExternal(trusted, supplemental.fixture); e != nil {
		return result, e
	}
	// Pin every real checksum *before* Go reads either proxy. Never consult a remote
	// sum service from the fixture process, including for a newly invented import.
	if e = write(filepath.Join(work, "go.mod"), []byte(fmt.Sprintf("module example.test/fastrelease-consumer\n\ngo %s\n\nrequire %s %s\n", f.mod.Go, f.mod.Path, paths[f.mod.Path]))); e != nil {
		return result, e
	}
	if e = write(filepath.Join(work, "go.sum"), trusted.bytes()); e != nil {
		return result, e
	}
	buildOnly := f.ev.Fixture == ""
	var pkgs []string
	if buildOnly {
		// Explicit build_only_targets: import every public non-main package of
		// the target module archive for this platform. No fixture or test is implied.
		pkgs, e = zipPackages(target.Zip, f.mod.Path, target.Version, gov, cgoEnabled)
		if e != nil {
			return result, e
		}
		if len(pkgs) == 0 {
			return result, errors.New("build-only target has no importable package")
		}
		var src strings.Builder
		src.WriteString("package consumer\n\nimport (\n")
		for _, p := range pkgs {
			fmt.Fprintf(&src, "\t_ %q\n", p)
		}
		src.WriteString(")\n")
		if e = write(filepath.Join(work, "consumer.go"), []byte(src.String())); e != nil {
			return result, e
		}
	} else {
		body, e := blob(ctx, repo, f.ev.Fixture)
		if e != nil {
			return result, e
		}
		if e = write(filepath.Join(work, "consumer_test.go"), body); e != nil {
			return result, e
		}
	}
	if _, e = run("mod", "tidy"); e != nil {
		return result, e
	}
	data, e := os.ReadFile(filepath.Join(work, "go.sum"))
	if e != nil {
		return result, e
	}
	actual := ledger{}
	if e = actual.parse(data, nil); e != nil {
		return result, e
	}
	for k, v := range actual {
		if trusted[k] != v {
			return result, fmt.Errorf("untracked external checksum %s", k)
		}
	}
	if req.PrivateOrigin != nil {
		if e = s.verifyPrivateExternal(ctx, pol.Module, actual); e != nil {
			return result, e
		}
	}
	for k, v := range supplemental.fixture {
		if actual[k] != v {
			return result, fmt.Errorf("unused fixture archive evidence %s", k)
		}
	}
	data, e = os.ReadFile(filepath.Join(work, "go.mod"))
	if e != nil {
		return result, e
	}
	manifest, e := modfile.Parse("go.mod", data, nil)
	if e != nil {
		return result, e
	}
	if manifest.Go == nil || plan.Floor(manifest.Go.Version) != gov || manifest.Toolchain != nil || len(manifest.Replace)+len(manifest.Exclude) > 0 {
		return result, errors.New("consumer Go version or override drift")
	}
	direct := []string{}
	for _, r := range manifest.Require {
		if !r.Indirect {
			direct = append(direct, r.Mod.Path)
		}
	}
	if e = checkDirect(f, closure, pol.FixtureDirect[f.mod.Dir], direct); e != nil {
		return result, e
	}
	graph, e := run("list", "-mod=readonly", "-m", "-json", "all")
	if e != nil {
		return result, e
	}
	dec := json.NewDecoder(bytes.NewReader(graph))
	found := map[string]bool{}
	for dec.More() {
		var m struct {
			Path, Version string
			Replace       *module.Version
		}
		if e = dec.Decode(&m); e != nil {
			return result, e
		}
		if m.Replace != nil {
			return result, errors.New("consumer graph contains a replacement")
		}
		root, _, _ := module.SplitPathVersion(pol.Module)
		if m.Path == root || strings.HasPrefix(m.Path, root+"/") {
			if paths[m.Path] == "" || m.Version != paths[m.Path] {
				return result, fmt.Errorf("unexpected MVS result %s@%s", m.Path, m.Version)
			}
			found[m.Path] = true
		}
	}
	if len(found) != len(paths) {
		return result, errors.New("incomplete SDK consumer graph")
	}
	deps, e := run("list", "-test", "-deps", "-mod=readonly", "-f", "{{.ImportPath}}", "./...")
	if e != nil {
		return result, e
	}
	for _, p := range strings.Fields(string(deps)) {
		for _, denied := range pol.Forbid[f.mod.Dir] {
			if p == denied || strings.HasPrefix(p, denied+"/") {
				return result, fmt.Errorf("consumer links forbidden package %s", p)
			}
		}
	}
	if _, e = run("mod", "verify"); e != nil {
		return result, e
	}
	result = TargetResult{Directory: f.mod.Dir, Module: f.mod.Path, Version: paths[f.mod.Path], Commit: f.ev.Commit, Sources: sources, Fixture: f.ev.Fixture, Go: gov, Sum: target.Sum, GoModSum: target.GoModSum}
	if buildOnly {
		for _, args := range [][]string{{"build", "-mod=readonly", "./..."}, {"vet", "-mod=readonly", "./..."}} {
			if _, e = run(args...); e != nil {
				return TargetResult{}, e
			}
		}
		result.Scope, result.Packages = "build-only-no-fixture", pkgs
		return result, nil
	}
	tests, e := run("test", "-race", "-mod=readonly", "-count=1", "-json", "./...")
	if e != nil {
		return result, e
	}
	d := json.NewDecoder(bytes.NewReader(tests))
	passed := 0
	var skipped []string
	for d.More() {
		var ev struct{ Action, Test string }
		if e = d.Decode(&ev); e != nil {
			return result, e
		}
		if ev.Action == "skip" && ev.Test != "" {
			skipped = append(skipped, ev.Test)
		}
		if ev.Action == "pass" && ev.Test != "" {
			passed++
		}
	}
	if passed == 0 {
		return TargetResult{}, errors.New("no named independent fixture test passed")
	}
	result.Tests, result.Skipped, result.Scope = passed, skipped, "fixture-tests"
	return result, nil
}

// A real integration fixture may intentionally import the host SDK alongside
// its optional extension. Permit only reviewed module directories within the
// actual target closure, never a third party or sibling outside that closure.
func checkDirect(f frozen, closure []frozen, dirs []string, actual []string) error {
	want := []string{f.mod.Path}
	if dirs != nil {
		byDir := map[string]string{}
		for _, n := range closure {
			byDir[n.mod.Dir] = n.mod.Path
		}
		want = nil
		seen := map[string]bool{}
		for _, d := range dirs {
			p := byDir[d]
			if p == "" || seen[p] {
				return fmt.Errorf("invalid fixture direct requirement %q outside target closure or repeated", d)
			}
			seen[p] = true
			want = append(want, p)
		}
		if !seen[f.mod.Path] {
			return errors.New("fixture direct requirements must include target")
		}
	}
	actual = slices.Clone(actual)
	slices.Sort(actual)
	slices.Sort(want)
	if !slices.Equal(want, actual) {
		return fmt.Errorf("wrong direct consumer requirements: got %v; want %v", actual, want)
	}
	return nil
}
