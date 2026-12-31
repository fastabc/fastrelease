package consumer

import (
	"context"
	"encoding/base64"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/fastabc/fastrelease/internal/inventory"
	"github.com/fastabc/fastrelease/internal/plan"
	"golang.org/x/mod/module"
)

// Keep every fixture independent of host credentials and signing defaults.
func fixtureGit(t *testing.T, dir string) func(...string) {
	t.Helper()
	git := func(args ...string) {
		t.Helper()
		c := exec.Command("git", append([]string{"-C", dir}, args...)...)
		c.Env = append(os.Environ(), "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL="+os.DevNull, "GIT_AUTHOR_NAME=Fixture", "GIT_AUTHOR_EMAIL=fixture@example.test", "GIT_COMMITTER_NAME=Fixture", "GIT_COMMITTER_EMAIL=fixture@example.test")
		if b, err := c.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v: %s", args, err, b)
		}
	}
	git("init", "-q")
	return git
}

func testGoBinary() string {
	bin := filepath.Join(runtime.GOROOT(), "bin", "go")
	if runtime.GOOS == "windows" {
		bin += ".exe"
	}
	return bin
}

func TestRequireExplicitTrustAndNetwork(t *testing.T) {
	for _, r := range []Request{{}, {TrustFixtures: true, Published: true, Version: "v1.0.0"}, {TrustFixtures: true, Version: "v1.0.0", Network: true}} {
		if _, e := Run(context.Background(), "absent", nil, r); e == nil {
			t.Fatal("missing opt-in accepted")
		}
	}
}
func TestOriginRequiresIndependentMatchingEvidence(t *testing.T) {
	h := "h1:" + base64.StdEncoding.EncodeToString(make([]byte, 32))
	p := artifact{Path: "example.net/a", Version: "v1.0.0", Sum: h, GoModSum: h}
	d := p
	d.Origin.Hash = "commit-A"
	if e := confirm(p, d, p.Path, p.Version, "commit-A"); e != nil {
		t.Fatal(e)
	}
	for _, change := range []func(*artifact){func(a *artifact) { a.Origin.Hash = "wrong" }, func(a *artifact) { a.GoModSum = "" }, func(a *artifact) { a.Version = "v1.0.1" }, func(a *artifact) { a.Sum = "h1:bad" }} {
		bad := d
		change(&bad)
		if confirm(p, bad, p.Path, p.Version, "commit-A") == nil {
			t.Fatal("bad direct evidence accepted")
		}
	}
}
func TestFrozenConsumer(t *testing.T) {
	dir := t.TempDir()
	git := fixtureGit(t, dir)
	bin := testGoBinary()
	goVer := strings.TrimPrefix(runtime.Version(), "go")
	var e error
	for name, data := range map[string]string{"go.mod": "module example.net/engine\n\ngo " + goVer + "\n", "engine.go": "package engine\nconst Version=2\n", "tools/testdata/gate_test.go": "package gate_test\nimport(\"testing\";\"example.net/engine\")\nfunc TestGate(t *testing.T){if engine.Version!=2{t.Fatal(engine.Version)}}\n"} {
		if e = write(filepath.Join(dir, name), []byte(data)); e != nil {
			t.Fatal(e)
		}
	}
	for k, v := range map[string]string{
		"cmd/go.mod":                   "module example.net/engine/cmd\n\ngo " + goVer + "\n",
		"cmd/main.go":                  "package main\nfunc main(){}\n",
		"child/go.mod":                 "module example.net/engine/child\n\ngo " + goVer + "\n\nrequire example.net/engine v0.0.0\n\nreplace example.net/engine => ..\n",
		"child/child.go":               "package child\nimport \"example.net/engine\"\nconst Value=engine.Version\n",
		"tools/testdata/child_test.go": "package gate_test\nimport(\"testing\";\"example.net/engine/child\")\nfunc TestChild(t *testing.T){if child.Value!=2{t.Fatal(child.Value)}}\n",
	} {
		if e = write(filepath.Join(dir, k), []byte(v)); e != nil {
			t.Fatal(e)
		}
	}

	git("add", ".")
	git("commit", "-qm", "fixture")
	if e = write(filepath.Join(dir, "engine.go"), []byte("invalid working copy\n")); e != nil {
		t.Fatal(e)
	}
	p := []byte(`{"module":"example.net/engine","roles":{".":"sdk","child":"sdk","cmd":"cli"},"versions":{"child":"v0.3.2"},"fixtures":{".":"tools/testdata/gate_test.go","child":"tools/testdata/child_test.go"}}`)
	report, e := Run(context.Background(), dir, p, Request{Version: "v0.1.0", TrustFixtures: true, GoBinary: bin})
	if e != nil {
		t.Fatal(e)
	}
	if len(report.Targets) != 2 || report.Targets[0].Tests != 1 || report.Targets[1].Tests != 1 || report.Targets[1].Version != "v0.3.2" || report.Scope != "local-file-proxy-candidate" {
		t.Fatalf("%+v", report)
	}
	if _, err := Run(context.Background(), dir, p, Request{Version: "v0.1.0", TrustFixtures: true, Targets: []string{"cmd"}, GoBinary: bin}); err == nil {
		t.Fatal("CLI accepted as SDK")
	}
	b, e := os.ReadFile(filepath.Join(dir, "engine.go"))
	if e != nil || string(b) != "invalid working copy\n" {
		t.Fatal("worktree changed")
	}
	if _, e = os.Stat(filepath.Join(dir, "go.sum")); !os.IsNotExist(e) {
		t.Fatal("source checksum written")
	}
}

func TestPrivateIdentityRefusal(t *testing.T) {
	s := sandbox{private: "github.com/privateco/*"}
	var f frozen
	f.mod.Path = "github.com/privateco/nested/sdk"
	if _, e := s.online(context.Background(), t.TempDir(), f, "v1.0.0"); e == nil || !strings.Contains(e.Error(), "private") {
		t.Fatal(e)
	}
}

// Optional additional real consumers; requires a reviewed, local policy and explicit paths.
func TestPolicyConsumerReplay(t *testing.T) {
	repo, policy := os.Getenv("FASTRELEASE_REPLAY_REPO"), os.Getenv("FASTRELEASE_REPLAY_POLICY")
	if repo == "" || policy == "" {
		t.Skip("explicit local policy and consumer fixture trust required")
	}
	p, e := os.ReadFile(policy)
	if e != nil {
		t.Fatal(e)
	}
	var targets []string
	if sel := os.Getenv("FASTRELEASE_REPLAY_TARGET"); sel != "" {
		targets = []string{sel}
	}
	published := os.Getenv("FASTRELEASE_REPLAY_PUBLISHED") == "1"
	r, e := Run(context.Background(), repo, p, Request{Ref: os.Getenv("FASTRELEASE_REPLAY_REF"), Version: os.Getenv("FASTRELEASE_REPLAY_VERSION"), Published: published, Network: published, TrustFixtures: true, Targets: targets, GoBinary: os.Getenv("FASTRELEASE_REPLAY_GO")})
	for _, v := range r.Targets {
		t.Log(v.Directory, v.Version, v.Go, v.Commit, v.Tests)
	}
	if e != nil {
		t.Fatal(e)
	}
}

func TestReviewedFixtureDirectRequirements(t *testing.T) {
	var root, child frozen
	root.mod.Dir = "."
	root.mod.Path = "example.net/sdk"
	child.mod.Dir = "hook"
	child.mod.Path = "example.net/sdk/hook"
	all := []frozen{root, child}
	both := []string{root.mod.Path, child.mod.Path}
	if checkDirect(child, all, nil, both) == nil {
		t.Fatal("default must require exactly target")
	}
	if e := checkDirect(child, all, []string{"hook", "."}, both); e != nil {
		t.Fatal(e)
	}
	for _, bad := range [][]string{{}, {"."}, {"hook", "other"}, {"hook", "hook"}} {
		if checkDirect(child, all, bad, both) == nil {
			t.Fatal("accepted invalid fixture policy", bad)
		}
	}
}

func TestCandidateCohortSumValidationAndBuildOnly(t *testing.T) {
	dir := t.TempDir()
	git := fixtureGit(t, dir)
	bin := testGoBinary()
	goVer := strings.TrimPrefix(runtime.Version(), "go")
	for name, data := range map[string]string{
		"go.mod":                       "module example.net/engine\n\ngo " + goVer + "\n",
		"engine.go":                    "package engine\nconst Version = 2\n",
		"tools/testdata/root_test.go":  "package root_test\nimport(\"testing\";\"example.net/engine\")\nfunc TestRoot(t *testing.T){if engine.Version!=2{t.Fatal(engine.Version)}}\n",
		"child/go.mod":                 "module example.net/engine/child\n\ngo " + goVer + "\n\nrequire example.net/engine v0.1.0\n",
		"child/child.go":               "package child\nimport \"example.net/engine\"\nconst Value = engine.Version\n",
		"child/internal/secret/s.go":   "package secret\nconst Hidden = 1\n",
		"tools/testdata/child_test.go": "package child_test\nimport(\"testing\";\"example.net/engine/child\")\nfunc TestChild(t *testing.T){if child.Value!=2{t.Fatal(child.Value)}}\n",
	} {
		if e := write(filepath.Join(dir, name), []byte(data)); e != nil {
			t.Fatal(e)
		}
	}
	git("add", ".")
	git("commit", "-qm", "missing-cohort-sum")

	// Missing go.sum on a release-ready pin must be rejected by candidate.
	polFull := []byte(`{"module":"example.net/engine","roles":{".":"sdk","child":"sdk"},"fixtures":{".":"tools/testdata/root_test.go","child":"tools/testdata/child_test.go"}}`)
	if _, e := Run(context.Background(), dir, polFull, Request{Version: "v0.1.0", TrustFixtures: true, Targets: []string{"child"}, GoBinary: bin}); e == nil || !strings.Contains(e.Error(), "tracked go.sum lacks") {
		t.Fatalf("expected missing cohort sum failure, got %v", e)
	}

	// Obtain exact real zip/mod hashes for root by running root candidate first.
	rootRep, e := Run(context.Background(), dir, polFull, Request{Version: "v0.1.0", TrustFixtures: true, Targets: []string{"."}, GoBinary: bin})
	if e != nil || len(rootRep.Targets) != 1 {
		t.Fatalf("root candidate: %+v %v", rootRep, e)
	}
	rootSum, rootModSum := rootRep.Targets[0].Sum, rootRep.Targets[0].GoModSum

	// Tampered zip hash must fail with conflict.
	tampered := "h1:" + base64.StdEncoding.EncodeToString(make([]byte, 32))
	if e := write(filepath.Join(dir, "child/go.sum"), []byte("example.net/engine v0.1.0 "+tampered+"\nexample.net/engine v0.1.0/go.mod "+rootModSum+"\n")); e != nil {
		t.Fatal(e)
	}
	git("add", "child/go.sum")
	git("commit", "-qm", "tampered-sum")
	if _, e := Run(context.Background(), dir, polFull, Request{Version: "v0.1.0", TrustFixtures: true, Targets: []string{"child"}, GoBinary: bin}); e == nil || !strings.Contains(e.Error(), "conflicts with computed checksum") {
		t.Fatalf("expected checksum conflict, got %v", e)
	}

	// Exact matching hashes pass.
	if e := write(filepath.Join(dir, "child/go.sum"), []byte("example.net/engine v0.1.0 "+rootSum+"\nexample.net/engine v0.1.0/go.mod "+rootModSum+"\n")); e != nil {
		t.Fatal(e)
	}
	git("add", "child/go.sum")
	git("commit", "-qm", "exact-sum")
	if rep, e := Run(context.Background(), dir, polFull, Request{Version: "v0.1.0", TrustFixtures: true, Targets: []string{"child"}, GoBinary: bin}); e != nil || rep.Scope != "local-file-proxy-candidate" || rep.Targets[0].Scope != "fixture-tests" {
		t.Fatalf("expected exact cohort sum pass: %+v %v", rep, e)
	}

	// Without fixture and without build_only_targets: rejected.
	polNoChildFixture := []byte(`{"module":"example.net/engine","roles":{".":"sdk","child":"sdk"},"partial_fixtures":true,"fixtures":{".":"tools/testdata/root_test.go"}}`)
	if _, e := Run(context.Background(), dir, polNoChildFixture, Request{Version: "v0.1.0", TrustFixtures: true, Targets: []string{"child"}, GoBinary: bin}); e == nil || !strings.Contains(e.Error(), "no trusted independent consumer fixture") {
		t.Fatalf("expected missing fixture rejection, got %v", e)
	}

	// Explicit build_only_targets compiles public packages (skipping internal), reports 0 tests and distinct scope.
	polBuildOnly := []byte(`{"module":"example.net/engine","roles":{".":"sdk","child":"sdk"},"partial_fixtures":true,"fixtures":{".":"tools/testdata/root_test.go"},"build_only_targets":["child"]}`)
	repBO, e := Run(context.Background(), dir, polBuildOnly, Request{Version: "v0.1.0", TrustFixtures: true, Targets: []string{"child"}, GoBinary: bin})
	if e != nil || repBO.Scope != "local-file-proxy-candidate+build-only-no-fixture" || len(repBO.Targets) != 1 || repBO.Targets[0].Tests != 0 || repBO.Targets[0].Scope != "build-only-no-fixture" || len(repBO.Targets[0].Packages) != 1 || repBO.Targets[0].Packages[0] != "example.net/engine/child" {
		t.Fatalf("unexpected build-only report: %+v %v", repBO, e)
	}
	// Mixed targets (root fixture + child build-only) report mixed scope.
	repMix, e := Run(context.Background(), dir, polBuildOnly, Request{Version: "v0.1.0", TrustFixtures: true, GoBinary: bin})
	if e != nil || repMix.Scope != "local-file-proxy-candidate+mixed-build-only" || len(repMix.Targets) != 2 {
		t.Fatalf("unexpected mixed report: %+v %v", repMix, e)
	}

	// Negative control: broken exported package must fail build-only qualification.
	if e := write(filepath.Join(dir, "child/child.go"), []byte("package child\nimport \"example.net/engine\"\nconst Value = engine.DoesNotExist\n")); e != nil {
		t.Fatal(e)
	}
	git("add", "child/child.go")
	git("commit", "-qm", "broken-export")
	if _, e := Run(context.Background(), dir, polBuildOnly, Request{Version: "v0.1.0", TrustFixtures: true, Targets: []string{"child"}, GoBinary: bin}); e == nil {
		t.Fatal("broken build-only target unexpectedly passed")
	}
}

func TestMatchGoPrefetchAndSiblingGoModSums(t *testing.T) {
	dir := t.TempDir()
	git := fixtureGit(t, dir)
	bin := testGoBinary()
	goVer := strings.TrimPrefix(runtime.Version(), "go")
	otherGo := "1.24.0"
	if goVer == "1.24.0" {
		otherGo = "1.23.0"
	}
	extHash := "h1:" + base64.StdEncoding.EncodeToString([]byte("01234567890123456789012345678901"))
	extZipHash := "h1:" + base64.StdEncoding.EncodeToString([]byte("abcdefghijklmnopqrstuvwxyz012345"))
	sameHash := "h1:" + base64.StdEncoding.EncodeToString([]byte("99999999999999999999999999999999"))
	for name, data := range map[string]string{
		"go.mod":                      "module example.net/multi\n\ngo " + goVer + "\n",
		"lib.go":                      "package multi\nconst OK = true\n",
		"tools/testdata/root_test.go": "package root_test\nimport(\"testing\";\"example.net/multi\")\nfunc TestOK(t *testing.T){if !multi.OK{t.Fatal()}}\n",
		"other/go.mod":                "module example.net/multi/other\n\ngo " + otherGo + "\n",
		"other/other.go":              "package other\nconst N = 1\n",
		"other/go.sum":                "example.org/dep v1.0.0/go.mod " + extHash + "\nexample.org/dep v1.0.0 " + extZipHash + "\nexample.net/multi v0.1.0/go.mod " + sameHash + "\n",
	} {
		if e := write(filepath.Join(dir, name), []byte(data)); e != nil {
			t.Fatal(e)
		}
	}
	git("add", ".")
	git("commit", "-qm", "init")

	pol := []byte(`{"module":"example.net/multi","roles":{".":"sdk","other":"sdk"},"partial_fixtures":true,"fixtures":{".":"tools/testdata/root_test.go"},"build_only_targets":["other"]}`)

	// Guardrails: --match-go cannot combine with --target; prefetch requires --network.
	if _, err := Run(context.Background(), dir, pol, Request{Version: "v0.1.0", TrustFixtures: true, MatchGo: true, Targets: []string{"."}, GoBinary: bin}); err == nil || !strings.Contains(err.Error(), "cannot be combined") {
		t.Fatalf("expected match-go/target conflict, got %v", err)
	}
	if _, err := Prefetch(context.Background(), dir, pol, PrefetchRequest{MatchGo: true, GoBinary: bin}); err == nil || !strings.Contains(err.Error(), "explicit --network") {
		t.Fatalf("expected prefetch --network refusal, got %v", err)
	}
	if _, err := Prefetch(context.Background(), dir, pol, PrefetchRequest{MatchGo: true, Targets: []string{"."}, Network: true, GoBinary: bin}); err == nil || !strings.Contains(err.Error(), "cannot be combined") {
		t.Fatalf("expected prefetch match-go/target conflict, got %v", err)
	}

	// MatchGo selects only "." (matching runtime Go) and skips "other" (different floor).
	rep, err := Run(context.Background(), dir, pol, Request{Version: "v0.1.0", TrustFixtures: true, MatchGo: true, GoBinary: bin})
	if err != nil || len(rep.Targets) != 1 || rep.Targets[0].Directory != "." {
		t.Fatalf("match-go candidate: rep=%+v err=%v", rep, err)
	}
	// Prefetch with --match-go and --network succeeds cleanly for zero-external-dep root.
	pre, err := Prefetch(context.Background(), dir, pol, PrefetchRequest{MatchGo: true, Network: true, GoBinary: bin})
	if err != nil || len(pre.Targets) != 1 || pre.Targets[0] != "." || pre.Modules != 0 {
		t.Fatalf("prefetch match-go: pre=%+v err=%v", pre, err)
	}

	// Verify collect() supplements only external /go.mod entries from sibling go.sum files
	// in the same frozen commit (never external zips, never same-repo entries) and rejects conflicts.
	snap, err := inventory.Read(dir, "HEAD")
	if err != nil {
		t.Fatal(err)
	}
	var rootMod inventory.Module
	for _, m := range snap.Modules {
		if m.Dir == "." {
			rootMod = m
		}
	}
	l, err := collect(context.Background(), dir, []frozen{{ev: plan.Evidence{Dir: ".", Commit: snap.Commit}, mod: rootMod, tree: snap}}, map[string]string{"example.net/multi": "v0.1.0"}, "example.net/multi")
	if err != nil {
		t.Fatal(err)
	}
	if l["example.org/dep v1.0.0/go.mod"] != extHash {
		t.Fatalf("expected sibling external /go.mod checksum, got %+v", l)
	}
	if l["example.org/dep v1.0.0"] != "" {
		t.Fatalf("sibling external zip hash must not be supplemented: %+v", l)
	}
	if l["example.net/multi v0.1.0/go.mod"] != "" {
		t.Fatalf("sibling same-repo hash must not be supplemented: %+v", l)
	}
	// Conflicting external /go.mod hash in closure vs sibling must fail closed.
	conflictHash := "h1:" + base64.StdEncoding.EncodeToString([]byte("11111111111111111111111111111111"))
	if e := write(filepath.Join(dir, "go.sum"), []byte("example.org/dep v1.0.0/go.mod "+conflictHash+"\n")); e != nil {
		t.Fatal(e)
	}
	git("add", "go.sum")
	git("commit", "-qm", "conflict")
	snap2, err := inventory.Read(dir, "HEAD")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := collect(context.Background(), dir, []frozen{{ev: plan.Evidence{Dir: ".", Commit: snap2.Commit}, mod: rootMod, tree: snap2}}, map[string]string{"example.net/multi": "v0.1.0"}, "example.net/multi"); err == nil || !strings.Contains(err.Error(), "conflicting checksum") {
		t.Fatalf("expected conflicting sibling checksum error, got %v", err)
	}
}

func TestPrefetchBaselineLegacySumsAndNewModule(t *testing.T) {
	dir := t.TempDir()
	git := fixtureGit(t, dir)
	bin := testGoBinary()
	for name, body := range map[string]string{
		"go.mod":         "module example.net/prebase\n\ngo 1.25.0\n",
		"root.go":        "package prebase\n\nconst V = 1\n",
		"child/go.mod":   "module example.net/prebase/child\n\ngo 1.25.0\n\nrequire example.net/prebase v0.1.0\n",
		"child/child.go": "package child\n\nimport _ \"example.net/prebase\"\n",
	} {
		if err := write(filepath.Join(dir, name), []byte(body)); err != nil {
			t.Fatal(err)
		}
	}
	git("add", ".")
	git("commit", "-qm", "v0.1.0")
	git("tag", "v0.1.0")
	git("tag", "child/v0.1.0")

	for name, body := range map[string]string{
		"child/go.mod":   "module example.net/prebase/child\n\ngo 1.25.0\n\nrequire example.net/prebase v0.2.0\n",
		"fresh/go.mod":   "module example.net/prebase/fresh\n\ngo 1.25.0\n",
		"fresh/fresh.go": "package fresh\n\nconst New = true\n",
	} {
		if err := write(filepath.Join(dir, name), []byte(body)); err != nil {
			t.Fatal(err)
		}
	}
	git("add", ".")
	git("commit", "-qm", "v0.2.0")

	pol := []byte(`{"module":"example.net/prebase","same_commit":true,"roles":{".":"sdk","child":"sdk","fresh":"sdk"},"build_only_targets":[".","child","fresh"]}`)
	rep, err := Prefetch(context.Background(), dir, pol, PrefetchRequest{Base: "v0.1.0", Network: true, GoBinary: bin})
	if err != nil {
		t.Fatalf("prefetch with legacy baseline and new module failed: %v", err)
	}
	if rep.BaseVersion != "v0.1.0" || len(rep.Targets) != 3 {
		t.Fatalf("unexpected prefetch report: %+v", rep)
	}
}

func TestPrefetchRejectsExternalWorkspaceReplace(t *testing.T) {
	repo := t.TempDir()
	git := fixtureGit(t, repo)
	mod := "module example.org/sdk\n\ngo 1.25.0\n\nrequire example.org/ext v1.0.0\nreplace example.org/ext => ../outside\n"
	if err := write(filepath.Join(repo, "go.mod"), []byte(mod)); err != nil {
		t.Fatal(err)
	}
	git("add", ".")
	git("commit", "-qm", "metadata-only replacement")
	raw := []byte(`{"module":"example.org/sdk","roles":{".":"sdk"},"development_external_replaces":{".":["example.org/ext"]}}`)
	if _, err := plan.Check(repo, raw, plan.Request{}); err != nil {
		t.Fatalf("development inventory: %v", err)
	}
	t.Setenv("GOPROXY", "off")
	_, err := Prefetch(t.Context(), repo, raw, PrefetchRequest{Network: true, GoBinary: testGoBinary()})
	if err == nil || !strings.Contains(err.Error(), "prefetch refuses external replacement") || strings.Contains(err.Error(), "outside") {
		t.Fatalf("expected refusal before Go dependency resolution, got %v", err)
	}
}

func TestPrefetchRejectsPartialModuleList(t *testing.T) {
	const main = `{"Path":"example.org/sdk","Main":true}`
	const dep = `{"Path":"example.org/lib","Version":"v1.0.0"}`
	for _, stream := range []string{"", dep, main + dep + `{"Path":`, main + "null", main + main, main + `{"Path":"example.org/other"}`} {
		if err := recordExternalModules([]byte(stream), func(string) bool { return false }, map[module.Version]bool{}); err == nil {
			t.Errorf("accepted malformed module list %q", stream)
		}
	}
}
