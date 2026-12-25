package frontend

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func put(t *testing.T, dir, n string, b []byte) {
	t.Helper()
	fn := filepath.Join(dir, n)
	if e := os.MkdirAll(filepath.Dir(fn), 0700); e != nil {
		t.Fatal(e)
	}
	if e := os.WriteFile(fn, b, 0600); e != nil {
		t.Fatal(e)
	}
}
func git(t *testing.T, d string, args ...string) {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", d}, args...)...)
	cmd.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_SYSTEM=/dev/null", "GIT_AUTHOR_NAME=Tester", "GIT_AUTHOR_EMAIL=t@test", "GIT_COMMITTER_NAME=Tester", "GIT_COMMITTER_EMAIL=t@test")
	if b, e := cmd.CombinedOutput(); e != nil {
		t.Fatalf("%v: %v %s", args, e, b)
	}
}
func fixture(t *testing.T) (string, string, map[string]string) {
	t.Helper()
	d := t.TempDir()
	cfg := filepath.Join(t.TempDir(), "rules.json")
	put(t, filepath.Dir(cfg), "rules.json", []byte(`{"root":".","packages":{".":{"name":"work","role":"workspace"},"p/ui":{"name":"@demo/ui","role":"npm","dynamic":{"id":"ui","host_api":1,"react_major":19,"entries":["entry.js.gz"]}},"p/base":{"name":"base","role":"npm"},"p/dev":{"name":"build-tool","role":"npm"},"p/host":{"name":"host","role":"private"}}}`))
	all := map[string]string{"package.json": `{"name":"work","private":true,"workspaces":["p/*"]}`, "p/host/package.json": `{"name":"host","version":"0.1.0","private":true}`, "p/base/package.json": `{"name":"base","version":"1.0.0","main":"./entry.js"}`, "p/dev/package.json": `{"name":"build-tool","version":"1.0.0","main":"./entry.js"}`, "p/ui/package.json": `{"name":"@demo/ui","version":"1.0.0","files":["dist"],"exports":{".":{"import":"./dist/index.js","types":"./dist/index.d.ts"},"./screen.css":"./dist/screen.css"},"dependencies":{"base":"workspace:*"},"peerDependencies":{"react":">=19.1 <20"},"devDependencies":{"build-tool":"1.0.0"}}`}
	for n, s := range all {
		put(t, d, n, []byte(s))
	}
	git(t, d, "init", "-q")
	git(t, d, "add", ".")
	git(t, d, "commit", "-qm", "fixture")
	return d, cfg, all
}
func TestFrozenPlan(t *testing.T) {
	d, cfg, _ := fixture(t)
	put(t, d, "p/ui/package.json", []byte(`{}`))
	p, e := Plan(d, "HEAD", cfg)
	if e != nil {
		t.Fatal(e)
	}
	if len(p.Packages) != 5 || len(p.Lockfiles) != 0 || len(p.Layers) != 2 || !slices.Equal(p.Layers[1], []string{"@demo/ui"}) || !slices.Contains(p.Edges, Edge{"@demo/ui", "build-tool", "dev"}) {
		t.Fatalf("%+v", p)
	}
}
func TestPlanRejects(t *testing.T) {
	for _, tc := range []struct{ name, old, new, want string }{{"private", "base\x22:\x22workspace:*", "host\x22:\x220.1.0", "private host"}, {"unresolved", "base\x22:\x22workspace:*", "missing\x22:\x22workspace:*", "unresolved"}, {"version", "workspace:*", "99.0.0", "mismatched"}, {"peercycle", "\x22react\x22:\x22>=19.1 <20\x22", "\x22@demo/ui\x22:\x221.0.0\x22", "ok"}, {"devcycle", "build-tool\x22:\x221.0.0", "@demo/ui\x22:\x221.0.0", "cyclic"}} {
		t.Run(tc.name, func(t *testing.T) {
			d, cfg, m := fixture(t)
			f := "p/ui/package.json"
			put(t, d, f, []byte(strings.Replace(m[f], tc.old, tc.new, 1)))
			git(t, d, "commit", "-qam", "case")
			_, e := Plan(d, "HEAD", cfg)
			if tc.want == "ok" && e != nil || tc.want != "ok" && (e == nil || !strings.Contains(e.Error(), tc.want)) {
				t.Fatalf("got %v", e)
			}
		})
	}
}
func TestWorkspaceAndRoles(t *testing.T) {
	d, cfg, m := fixture(t)
	put(t, d, "package.json", []byte(strings.Replace(m["package.json"], "p/*", "other/*", 1)))
	git(t, d, "commit", "-qam", "drift")
	if _, e := Plan(d, "HEAD", cfg); e == nil {
		t.Fatal("nonmember passed")
	}
	if _, e := Plan(d, "HEAD~1", cfg); e != nil {
		t.Fatal(e)
	}
	put(t, d, "new/package.json", []byte(`{"name":"new"}`))
	git(t, d, "add", ".")
	git(t, d, "commit", "-qm", "new")
	if _, e := Plan(d, "HEAD", cfg); e == nil || !strings.Contains(e.Error(), "not classified") {
		t.Fatal(e)
	}
}

func gz(t *testing.T, b []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	w := gzip.NewWriter(&buf)
	if _, e := w.Write(b); e != nil {
		t.Fatal(e)
	}
	if e := w.Close(); e != nil {
		t.Fatal(e)
	}
	return buf.Bytes()
}
func archive(t *testing.T, m string, omit string, extra string) string {
	t.Helper()
	var b bytes.Buffer
	tw := tar.NewWriter(&b)
	files := map[string]string{"package/package.json": m, "package/dist/index.js": "export{}", "package/dist/index.d.ts": "export{}", "package/dist/screen.css": "body{}"}
	if extra != "" {
		files[extra] = "x"
	}
	for n, s := range files {
		if n == omit {
			continue
		}
		if e := tw.WriteHeader(&tar.Header{Name: n, Typeflag: tar.TypeReg, Mode: 0644, Size: int64(len(s))}); e != nil {
			t.Fatal(e)
		}
		tw.Write([]byte(s))
	}
	if e := tw.Close(); e != nil {
		t.Fatal(e)
	}
	dir := t.TempDir()
	put(t, dir, "package.tgz", gz(t, b.Bytes()))
	return filepath.Join(dir, "package.tgz")
}
func TestPackedSurface(t *testing.T) {
	d, cfg, m := fixture(t)
	s := strings.ReplaceAll(m["p/ui/package.json"], "workspace:*", "1.0.0")
	for _, tc := range []struct {
		name, man, omit, extra string
		pass                   bool
	}{{"good", s, "", "", true}, {"types", s, "package/dist/index.d.ts", "", false}, {"private", strings.Replace(s, `"files":`, `"private":true,"files":`, 1), "", "", false}, {"rewrite", strings.Replace(s, `"base":"1.0.0"`, `"base":"4.0.0"`, 1), "", "", false}, {"external", strings.Replace(s, ">=19.1 <20", "file:../../react", 1), "", "", false}, {"exports drift", strings.Replace(s, "./screen.css", "./replacement", 1), "", "", false}, {"traversal", s, "", "package/../escape", false}} {
		t.Run(tc.name, func(t *testing.T) {
			a, e := Tarball(d, "HEAD", cfg, "@demo/ui", archive(t, tc.man, tc.omit, tc.extra))
			if (e == nil) != tc.pass {
				t.Fatalf("unexpected %v", e)
			}
			if tc.pass && (a.FileCount != 4 || len(a.SHA256) != 64) {
				t.Fatal(a)
			}
		})
	}
}

const entry = "import './chunks/bridge.js'; export default {moduleId:'ui'}"
const guard = "const shared=window.__FASTUI_SHARED__; if(shared.contract.apiVersion!==1 || shared.contract.reactMajor!==19)throw Error()"

func TestDynamicChecks(t *testing.T) {
	d, cfg, _ := fixture(t)
	for _, tc := range []struct {
		name, entry, guard string
		pass               bool
	}{{"good", entry, guard, true}, {"dangling", entry + ";import(\x60./missing.js\x60)", guard, false}, {"bad host", entry, strings.ReplaceAll(guard, "19", "18"), false}, {"unreachable", "export default {moduleId:'ui'}", guard, false}, {"wrong plugin", strings.ReplaceAll(entry, "'ui'", "'else'"), guard, false}, {"leaked bare", entry + ";import('react')", guard, false}, {"bundled React", entry, guard + ";__CLIENT_INTERNALS_DO_NOT_USE_OR_WARN_USERS_THEY_CANNOT_UPGRADE", false}} {
		t.Run(tc.name, func(t *testing.T) {
			out := t.TempDir()
			put(t, out, "entry.js.gz", gz(t, []byte(tc.entry)))
			put(t, out, "chunks/bridge.js.gz", gz(t, []byte(tc.guard)))
			a, e := Dynamic(d, "HEAD", cfg, "@demo/ui", out)
			if (e == nil) != tc.pass {
				t.Fatalf("unexpected: %v", e)
			}
			if tc.pass && (a.HostAPI != 1 || a.ReactMajor != 19 || len(a.Files) != 2) {
				t.Fatal(a)
			}
		})
	}
}

func TestRealConsumer(t *testing.T) {
	repo := os.Getenv("FASTRELEASE_FRONTEND_REPO")
	if repo == "" {
		t.Skip("set FASTRELEASE_FRONTEND_REPO and FASTRELEASE_FRONTEND_REF")
	}
	ref := os.Getenv("FASTRELEASE_FRONTEND_REF")
	if ref == "" {
		t.Fatal("exact ref required")
	}
	cfg := os.Getenv("FASTRELEASE_FRONTEND_POLICY")
	if cfg == "" {
		t.Fatal("FASTRELEASE_FRONTEND_POLICY required")
	}
	p, e := Plan(repo, ref, cfg)
	if e != nil {
		t.Fatal(e)
	}
	js, _ := json.Marshal(p)
	t.Logf("plan=%s", js)
	for _, c := range p.Packages {
		if out := os.Getenv("FASTRELEASE_LOCAL_TARBALLS"); out != "" && c.Role == "npm" {
			name := strings.ReplaceAll(strings.TrimPrefix(c.Name, "@"), "/", "-") + "-" + c.Version + ".tgz"
			a, e := Tarball(repo, ref, cfg, c.Name, filepath.Join(out, name))
			if e != nil {
				t.Errorf("%s: %v", c.Name, e)
			} else {
				t.Logf("packed %s files=%d sha=%s", c.Name, a.FileCount, a.SHA256)
			}
		}
		if out := os.Getenv("FASTRELEASE_LOCAL_DIST"); out != "" && c.Plugin != "" {
			a, e := Dynamic(repo, ref, cfg, c.Name, filepath.Join(out, filepath.FromSlash(c.Dir), "dist-dynamic"))
			if e != nil {
				t.Errorf("%s: %v", c.Name, e)
			} else {
				t.Logf("dynamic %s files=%d sha=%s", c.Name, a.FileCount, a.SHA256)
			}
		}
	}
}

func TestOptionalOverridesRuntimeAndPrivateBuildTools(t *testing.T) {
	d, cfg, all := fixture(t)
	f := "p/ui/package.json"
	m := strings.Replace(all[f], `"base":"workspace:*"`, `"base":"99.0.0"`, 1)
	m = strings.Replace(m, `"peerDependencies":`, `"optionalDependencies":{"base":"1.0.0"},"peerDependencies":`, 1)
	m = strings.Replace(m, `"build-tool":"1.0.0"`, `"host":"0.1.0"`, 1)
	put(t, d, f, []byte(m))
	git(t, d, "commit", "-qam", "optional and private tools")
	p, e := Plan(d, "HEAD", cfg)
	if e != nil {
		t.Fatal(e)
	}
	if !slices.Contains(p.Edges, Edge{"@demo/ui", "base", "optional"}) || slices.Contains(p.Edges, Edge{"@demo/ui", "base", "runtime"}) || !slices.Contains(p.BuildLayers[0], "host") || slices.Contains(p.Layers[0], "host") {
		t.Fatalf("%+v", p)
	}
}
func TestRejectReorderedConditionalExportsAndWiderRange(t *testing.T) {
	d, cfg, all := fixture(t)
	m := strings.ReplaceAll(all["p/ui/package.json"], "workspace:*", "1.0.0")
	for _, smuggled := range []string{strings.Replace(m, `"import":"./dist/index.js","types":"./dist/index.d.ts"`, `"types":"./dist/index.d.ts","import":"./dist/index.js"`, 1), strings.Replace(m, `"base":"1.0.0"`, `"base":"*"`, 1)} {
		if _, e := Tarball(d, "HEAD", cfg, "@demo/ui", archive(t, smuggled, "", "")); e == nil {
			t.Fatal("changed contract passed")
		}
	}
}

func TestArchiveHasNoUnlistedSidecar(t *testing.T) {
	d, cfg, m := fixture(t)
	s := strings.ReplaceAll(m["p/ui/package.json"], "workspace:*", "1.0.0")
	if _, e := Tarball(d, "HEAD", cfg, "@demo/ui", archive(t, s, "", "package/extra.txt")); e == nil {
		t.Fatal("undeclared extra file passed")
	}
	if _, e := Tarball(d, "HEAD", cfg, "@demo/ui", archive(t, s, "", "package/LICENSE.md")); e != nil {
		t.Fatal(e)
	}
}
