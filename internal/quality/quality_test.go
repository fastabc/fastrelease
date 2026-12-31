package quality

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func fixture(t *testing.T, files map[string]string) string {
	t.Helper()
	d := t.TempDir()
	for n, s := range files {
		f := filepath.Join(d, filepath.FromSlash(n))
		if e := os.MkdirAll(filepath.Dir(f), 0700); e != nil {
			t.Fatal(e)
		}
		if e := os.WriteFile(f, []byte(s), 0600); e != nil {
			t.Fatal(e)
		}
	}
	for _, args := range [][]string{{"init", "-q"}, {"add", "."}, {"-c", "user.name=fixture", "-c", "user.email=fixture@example.org", "-c", "commit.gpgsign=false", "-c", "core.hooksPath=" + t.TempDir(), "commit", "-qm", "fixture"}} {
		cmd := exec.Command("git", args...)
		cmd.Dir = d
		if b, e := cmd.CombinedOutput(); e != nil {
			t.Fatalf("git %s: %v %s", args, e, b)
		}
	}
	return d
}

func run(t *testing.T, want string, args ...string) {
	t.Helper()
	var out, diag bytes.Buffer
	err := Run(args, &out, &diag)
	if want != "" {
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("%v: want %q, got %v out=%s diag=%s", args, want, err, &out, &diag)
		}
		return
	}
	if err != nil || !strings.Contains(out.String(), `"count":`) {
		t.Fatalf("%v: %v, out=%s diag=%s", args, err, &out, &diag)
	}
}

func TestImportsFrozenAndTags(t *testing.T) {
	files := map[string]string{"go.mod": "module example.org/core\n\ngo 1.25.0\n", "go.go": "package core\n", "sub/go.mod": "module example.org/core/sub\n\ngo 1.25.0\n", "sub/file.go": "//go:build rare\n\npackage sub\nimport _ \"example.org/core/internal/a\"\n"}
	dir := fixture(t, files)
	if e := os.WriteFile(filepath.Join(dir, "sub", "file.go"), []byte("package sub\n"), 0600); e != nil {
		t.Fatal(e)
	}
	run(t, "imports internal package", "imports", "--repo", dir)
	files["sub/file_test.go"] = files["sub/file.go"]
	delete(files, "sub/file.go")
	dir = fixture(t, files)
	run(t, "", "imports", "--repo", dir)
	run(t, "imports internal package", "imports", "--tests", "--repo", dir)
	files["sub/go.mod"] = "module example.org/other\n\ngo 1.25.0\n"
	dir = fixture(t, files)
	run(t, "module path mismatch", "imports", "--repo", dir)
}

func TestClosureIsActualFrozenTaggedPackageSet(t *testing.T) {
	makeProfile := func(pattern, tag string, tests bool) string {
		return fmt.Sprintf(`{"module":".","packages":[%q],"goos":%q,"goarch":%q,"cgo":false,"tags":[%q],"tests":%t,"deny_package_prefixes":["database/sql"],"allow_modules":["example.org/core"]}`, pattern, runtime.GOOS, runtime.GOARCH, tag, tests)
	}
	policy := fmt.Sprintf(`{"quality":{"profiles":{"lite":%s,"full":%s,"tests":%s,"empty":%s}}}`, makeProfile(".", "lite", false), makeProfile(".", "full", false), makeProfile(".", "lite", true), makeProfile("./nada/...", "lite", false))
	files := map[string]string{"go.mod": "module example.org/core\n\ngo 1.25.0\n", "policy.json": policy, "main.go": "package core\n", "driver.go": "//go:build full\n\npackage core\nimport _ \"database/sql\"\n", "main_test.go": "package core\nimport _ \"database/sql\"\n"}
	repo := fixture(t, files)
	if err := os.Remove(filepath.Join(repo, "driver.go")); err != nil {
		t.Fatal(err)
	}
	base := []string{"closure", "--repo", repo, "--policy-path", "policy.json", "--go", filepath.Join(runtime.GOROOT(), "bin", "go")}
	for _, c := range []struct {
		key, want string
		trusted   bool
	}{{"lite", "requires --trust-source", false}, {"lite", "", true}, {"full", "forbidden package", true}, {"tests", "forbidden package", true}, {"empty", "", true}} {
		a := append([]string{}, base...)
		a = append(a, "--profile", c.key)
		if c.trusted {
			a = append(a, "--trust-source")
		}
		if c.key == "empty" {
			var o, d bytes.Buffer
			if err := Run(a, &o, &d); err == nil {
				t.Fatalf("unmatched root accepted: %s", &o)
			}
			continue
		}
		run(t, c.want, a...)
	}
	files["go.mod"] += "\nreplace example.org/outside => /tmp/outside\n"
	run(t, "non-frozen replace", "closure", "--repo", fixture(t, files), "--policy-path", "policy.json", "--profile", "lite", "--trust-source")
}

func TestAssertTestsExact(t *testing.T) {
	const pkg = "example.org/core"
	log := func(rows ...string) string {
		var s strings.Builder
		for _, row := range rows {
			a, test, _ := strings.Cut(row, " ")
			fmt.Fprintf(&s, "{\"Package\":%q,\"Action\":%q,\"Test\":%q}\n", pkg, a, test)
		}
		return s.String()
	}
	for _, c := range []struct {
		input string
		pass  bool
	}{
		{log("run TestDB", "run TestDB/x", "pass TestDB/x", "pass TestDB", "pass"), true},
		{log("pass TestDB", "pass"), false}, {log("run TestDB", "pass TestDB"), false},
		{log("run TestDB", "run TestDB/x", "skip TestDB/x", "pass TestDB", "pass"), false},
		{log("run TestDB", "pass TestDB", "run TestDB", "pass TestDB", "pass"), false},
		{log("run TestDB", "pass TestDB", "skip"), false}, {log("run TestDB", "pass TestDB", "pass", "fail"), false},
		{log("run TestOther", "pass TestOther", "pass"), false}, {log("run TestDB", "pass TestDB", "pass") + "xxx", false},
		{log("run TestDB", "pass TestDB") + `{"Action":"output","Package":"example.org/core","Output":"ok  example.org/core (cached)"}` + "\n" + log("pass"), false},
		{log("run TestDB") + `{"Action":"fail","Action":"pass","Package":"example.org/core","Test":"TestDB"}` + "\n" + log("pass"), false},
		{log("run TestDB") + `{"Action":"fail","action":"pass","Package":"example.org/core","Test":"TestDB"}` + "\n" + log("pass"), false},
	} {
		if err := assertTests(strings.NewReader(c.input), []string{pkg + ":TestDB"}); (err == nil) != c.pass {
			t.Fatalf("got %v for %s", err, c.input)
		}
	}
}

func TestReviewPolicyRejectsAmbiguousRules(t *testing.T) {
	for _, bad := range []string{`{"quality":{"profiles":{},"profiles":{}}}`, `{"quality":{"Profiles":{}}}`, `{"quality":{"typo":true}}`, `{"quality":{"profiles":{"a":{"module":".","packages":["./..."],"goos":"linux","goarch":"amd64"}}}}`, `{"quality":{"required_tests":{"t":["wrong"]}}}`, `{"quality":null}`} {
		if _, e := parse([]byte(bad)); e == nil {
			t.Errorf("accepted %s", bad)
		}
	}
}

func TestClosureReplacementsMustMatchFrozenIdentity(t *testing.T) {
	policy := fmt.Sprintf(`{"quality":{"profiles":{"worker":{"module":".","packages":["."],"goos":%q,"goarch":%q,"cgo":false,"allow_modules":["example.org/core","example.org/core/allowed"]}}}}`, runtime.GOOS, runtime.GOARCH)
	files := map[string]string{
		"go.mod":         "module example.org/core\n\ngo 1.25.0\n\nrequire example.org/core/allowed v0.0.0\nreplace example.org/core/allowed => ./allowed\n",
		"allowed/go.mod": "module example.org/core/allowed\n\ngo 1.25.0\n",
		"allowed/a.go":   "package allowed\n",
		"main.go":        "package core\nimport _ \"example.org/core/allowed\"\n",
		"policy.json":    policy,
	}
	check := func(want string) {
		run(t, want, "closure", "--trust-source", "--repo", fixture(t, files), "--policy-path", "policy.json", "--profile", "worker", "--go", filepath.Join(runtime.GOROOT(), "bin", "go"))
	}
	check("")
	files["allowed/go.mod"] = "module example.org/evil\n\ngo 1.25.0\n"
	check("identity mismatch")
	files["go.mod"] = strings.Replace(files["go.mod"], "./allowed", "example.org/evil v0.0.0", 1)
	check("external versioned replace")
}

func TestImportExceptionsExactAndGoLegal(t *testing.T) {
	files := map[string]string{
		"go.mod":                         "module example.org/core\n\ngo 1.25.0\n",
		"main.go":                        "package core\n",
		"internal/view/view.go":          "package view\n",
		"internal/extra/extra.go":        "package extra\n",
		"isolated/internal/view/view.go": "package view\n",
		"isolated/internal/view/internal/nested/n.go": "package nested\n",
		"sub/go.mod": "module example.org/core/sub\n\ngo 1.25.0\n",
		"sub/a.go":   "package sub\nimport _ \"example.org/core/internal/view\"\n",
		"sub/b.go":   "//go:build hidden\n\npackage sub\nimport _ \"example.org/core/internal/view\"\n",
	}
	exception := `{"from":"sub","package":"example.org/core/internal/view","reason":"reviewed shared operator views"}`
	set := func(values string) {
		files["policy.json"] = `{"quality":{"internal_import_exceptions":[` + values + `]}}`
	}
	set(exception)
	dir := fixture(t, files)
	var out, diag bytes.Buffer
	if err := Run([]string{"imports", "--repo", dir, "--policy-path", "policy.json"}, &out, &diag); err != nil {
		t.Fatalf("expected exception accepted: %v", err)
	}
	if !strings.Contains(out.String(), `"exception_matches":1`) || !strings.Contains(out.String(), `"matches":2`) {
		t.Fatalf("did not account for every import: %s", &out)
	}
	check := func(want string) {
		run(t, want, "imports", "--repo", fixture(t, files), "--policy-path", "policy.json")
	}
	files["sub/b.go"] = "package sub\nimport _ \"example.org/core/internal/extra\"\n"
	check("imports internal package")
	files["sub/b.go"] = "package sub\n"
	set(exception + "," + exception)
	check("duplicate")
	set(strings.Replace(exception, "internal/view", "internal/*", 1))
	check("invalid")
	set(strings.Replace(exception, "sub", "sub/...", 1))
	check("invalid")
	set(strings.Replace(exception, "reviewed shared operator views", " ", 1))
	check("invalid")
	set(strings.Replace(exception, "internal/view", "internal/ghost", 1))
	check("invalid")
	set(strings.Replace(exception, "internal/view", "isolated/internal/view", 1))
	check("Go internal visibility")
	set(strings.Replace(exception, "internal/view", "isolated/internal/view/internal/nested", 1))
	check("Go internal visibility")
	set(strings.Replace(exception, "example.org/core", "other.org/project", 1))
	check("same-repository")
	set(exception)
	files["sub/a.go"] = "package sub\n"
	check("unused internal import exception")
}
