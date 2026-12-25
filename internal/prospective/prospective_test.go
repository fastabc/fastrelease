package prospective

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/fastabc/fastrelease/internal/consumer"
	"github.com/fastabc/fastrelease/internal/plan"
	"golang.org/x/mod/module"
	"golang.org/x/mod/sumdb/dirhash"
	modzip "golang.org/x/mod/zip"
)

const base = "example.test/prospective"
const version = "v0.1.0"

var policy = []byte(`{"module":"example.test/prospective","roles":{".":"sdk","sdk":"sdk","cmd/app":"cli"},"same_commit":true,"release_order":"sdk-first","build_only_targets":["sdk"],"fixtures":{".":"consumer_test.go"},"partial_fixtures":true}`)

type fixture struct {
	t    *testing.T
	repo string
}

func (f fixture) git(args ...string) string {
	f.t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = f.repo
	cmd.Env = append(os.Environ(), "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL="+os.DevNull,
		"GIT_AUTHOR_NAME=Prospective", "GIT_AUTHOR_EMAIL=test@example.invalid",
		"GIT_COMMITTER_NAME=Prospective", "GIT_COMMITTER_EMAIL=test@example.invalid")
	b, err := cmd.CombinedOutput()
	if err != nil {
		f.t.Fatalf("git %v: %v: %s", args, err, b)
	}
	return strings.TrimSpace(string(b))
}

func (f fixture) put(name, body string) {
	f.t.Helper()
	p := filepath.Join(f.repo, filepath.FromSlash(name))
	if err := os.MkdirAll(filepath.Dir(p), 0700); err != nil {
		f.t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(body), 0600); err != nil {
		f.t.Fatal(err)
	}
}

func (f fixture) commit() {
	f.t.Helper()
	f.git("add", ".")
	f.git("-c", "commit.gpgsign=false", "commit", "-qm", "fixture")
}

func newFixture(t *testing.T) fixture {
	t.Helper()
	f := fixture{t, t.TempDir()}
	f.git("init", "--quiet", "--template=")
	f.put("go.mod", "module "+base+"\n\ngo 1.25.0\n")
	f.put("root.go", "package prospective\nfunc OK() bool { return true }\n")
	f.put("consumer_test.go", "package prospective_test\nimport(\"testing\"; \""+base+"\")\nfunc TestOK(t *testing.T){if !prospective.OK(){t.Fatal()}}\n")
	f.put("LICENSE", "root fixture license\n")
	f.put(".gitattributes", "*.go linguist-language=Go\n")
	f.put("ignored.txt", "ordinary committed file\n")
	f.put("sdk/go.mod", "module "+base+"/sdk\n\ngo 1.25.0\n\nrequire "+base+" "+version+"\n")
	f.put("sdk/sdk.go", "package sdk\nimport \""+base+"\"\nfunc OK() bool { return prospective.OK() }\n")
	// A pre-existing unrelated ledger record must survive byte-for-byte.
	f.put("sdk/go.sum", "example.test/historical v1.0.0/go.mod h1:"+strings.Repeat("A", 43)+"=\n")
	f.put("cmd/app/go.mod", "module "+base+"/cmd/app\n\ngo 1.25.0\n\nrequire "+base+"/sdk "+version+"\nrequire "+base+" "+version+" // indirect\n")
	f.put("cmd/app/main.go", "package main\nimport \""+base+"/sdk\"\nfunc main(){ _ = sdk.OK() }\n")
	f.commit()
	return f
}

func moduleResult(t *testing.T, r Report, dir string) ModuleResult {
	t.Helper()
	for _, result := range r.Modules {
		if result.Directory == dir {
			return result
		}
	}
	t.Fatalf("missing result %s", dir)
	return ModuleResult{}
}

func TestProspectiveDAGMatchesRealVCSArchiveAndRecheck(t *testing.T) {
	f := newFixture(t)
	oldCommit := f.git("rev-parse", "HEAD")
	oldTree := f.git("rev-parse", "HEAD^{tree}")
	original, err := os.ReadFile(filepath.Join(f.repo, "sdk", "go.sum"))
	if err != nil {
		t.Fatal(err)
	}

	// The new preparation is not a relaxation of the ordinary strict gate:
	// current manifests lack internal sums and strict must refuse them.
	if _, err := plan.Check(f.repo, policy, plan.Request{Version: version, Strict: true}); err == nil || !strings.Contains(err.Error(), "go.sum") {
		t.Fatalf("strict check accepted incomplete prospective sums: %v", err)
	}
	r, err := Prepare(context.Background(), f.repo, policy, Request{Version: version})
	if err != nil {
		t.Fatal(err)
	}
	if r.Ready || r.Commit != oldCommit || r.SourceTree != oldTree || r.ProposedTree == oldTree || r.Scope != Scope ||
		len(r.Modules) != 3 || r.Modules[0].Directory != "." || r.Modules[1].Directory != "sdk" || r.Modules[2].Directory != "cmd/app" {
		t.Fatalf("unexpected prospective report: %+v", r)
	}
	if f.git("status", "--porcelain=v1") != "" || f.git("rev-parse", "HEAD") != oldCommit || f.git("tag", "-l") != "" {
		t.Fatal("prepare modified source repository")
	}
	root, sdk, cli := r.Modules[0], r.Modules[1], r.Modules[2]
	if len(root.GoSumAdditions) != 0 || len(sdk.GoSumAdditions) != 2 || len(cli.GoSumAdditions) != 3 ||
		!strings.Contains(sdk.ProposedGoSum, base+" "+version+" "+root.Sum+"\n") ||
		!strings.Contains(cli.ProposedGoSum, base+"/sdk "+version+" "+sdk.Sum+"\n") ||
		!strings.Contains(sdk.ProposedGoSum, string(original)) ||
		sdk.BaseGoSumSHA256 != digest(original) {
		t.Fatalf("wrong dependency/checksum additions: %+v", r.Modules)
	}
	if strings.Contains(cli.ProposedGoSum, base+" "+version+" "+root.Sum+"\n") {
		t.Fatal("did not preserve indirect archive checksum semantics")
	}
	// This is the operator action: apply only the reviewed bytes in an isolated
	// test fixture and commit. Prepare itself never performs this action.
	for _, m := range r.Modules {
		if len(m.GoSumAdditions) == 0 {
			continue
		}
		if digest([]byte(m.ProposedGoSum)) != m.ProposedGoSumSHA256 {
			t.Fatal("proposal hash mismatch")
		}
		f.put(m.GoSumPath, m.ProposedGoSum)
	}
	f.commit()
	if f.git("rev-parse", "HEAD^{tree}") != r.ProposedTree {
		t.Fatal("reviewed proposal did not predict the final source tree")
	}
	for _, m := range r.Modules {
		// Compare against the official x/mod VCS backend, not the prospective
		// algorithm or a synthetic directory walk. Includes LICENSE fallback,
		// nested module exclusions and ordinary committed attributes.
		p := filepath.Join(t.TempDir(), "module.zip")
		z, e := os.Create(p)
		if e != nil {
			t.Fatal(e)
		}
		subdir := m.Directory
		if subdir == "." {
			subdir = ""
		}
		e = modzip.CreateFromVCS(z, module.Version{Path: m.Module, Version: m.Version}, f.repo, f.git("rev-parse", "HEAD"), subdir)
		ce := z.Close()
		if e != nil || ce != nil {
			t.Fatalf("official Go VCS archive: %v %v", e, ce)
		}
		sum, e := dirhash.HashZip(p, dirhash.Hash1)
		if e != nil || sum != m.Sum {
			t.Fatalf("%s: prospective checksum differs from official archive: got %s expected %s (%v)", m.Directory, m.Sum, sum, e)
		}
		actual, e := ExpectedArchive(context.Background(), f.repo, "HEAD", m.Directory, module.Version{Path: m.Module, Version: m.Version})
		if e != nil || actual != m.Checksum {
			t.Fatalf("%s: final frozen parity mismatch: %+v, %v", m.Directory, actual, e)
		}
	}
	again, err := Prepare(context.Background(), f.repo, policy, Request{Version: version})
	if err != nil {
		t.Fatal(err)
	}
	if !again.Ready || again.SourceTree != r.ProposedTree || again.ProposedTree != r.ProposedTree {
		t.Fatalf("second preparation is not idempotent: %+v", again)
	}
	if _, err := plan.Check(f.repo, policy, plan.Request{Version: version, Strict: true}); err != nil {
		t.Fatalf("reviewed source must satisfy normal strict manifest gate: %v", err)
	}
	for _, m := range again.Modules {
		prev := moduleResult(t, r, m.Directory)
		if len(m.GoSumAdditions) != 0 || m.Checksum != prev.Checksum {
			t.Fatalf("unexpected second proposal or checksum drift: %+v", m)
		}
	}
}

func TestPreparationRejectsUncoordinatedSource(t *testing.T) {
	for _, tc := range []struct {
		name, wanted string
		modify       func(fixture)
		policy       []byte
	}{
		{"wrong-pin", "pins", func(f fixture) {
			f.put("sdk/go.mod", "module "+base+"/sdk\n\ngo 1.25.0\n\nrequire "+base+" v0.2.0\n")
			f.commit()
		}, policy},
		{"replace", "release manifest retains local replace", func(f fixture) {
			f.put("sdk/go.mod", "module "+base+"/sdk\n\ngo 1.25.0\n\nrequire "+base+" "+version+"\nreplace "+base+" => ..\n")
			f.commit()
		}, policy},
		{"conflicting-sum", "conflicts", func(f fixture) {
			f.put("sdk/go.sum", base+" "+version+"/go.mod h1:"+strings.Repeat("A", 43)+"=\n")
			f.commit()
		}, policy},
		{"existing-tag", "existing local release tag", func(f fixture) { f.git("tag", "sdk/"+version) }, policy},
		{"export-subst", "export-subst", func(f fixture) {
			f.put(".gitattributes", "root.go export-subst\n")
			f.commit()
		}, policy},
		{"exclude-manifest", "excludes go.mod", func(f fixture) {
			f.put(".gitattributes", "sdk/go.mod export-ignore\n")
			f.commit()
		}, policy},
		{"not-one-commit", "same_commit", func(fixture) {}, bytes.ReplaceAll(policy, []byte(`"same_commit":true`), []byte(`"same_commit":false`))},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			tc.modify(f)
			before := f.git("rev-parse", "HEAD")
			status := f.git("status", "--porcelain=v1")
			tags := f.git("tag", "-l")
			_, err := Prepare(context.Background(), f.repo, tc.policy, Request{Version: version})
			if err == nil || !strings.Contains(err.Error(), tc.wanted) {
				t.Fatalf("expected %q rejection, got %v", tc.wanted, err)
			}
			if f.git("rev-parse", "HEAD") != before || f.git("status", "--porcelain=v1") != status || f.git("tag", "-l") != tags {
				t.Fatal("failed preparation modified repository")
			}
		})
	}
}

func TestArchiveIgnoresLocalAttributesAndDirtyFiles(t *testing.T) {
	f := newFixture(t)
	mv := module.Version{Path: base, Version: version}
	before, err := ExpectedArchive(context.Background(), f.repo, "HEAD", ".", mv)
	if err != nil {
		t.Fatal(err)
	}
	f.put(".git/info/attributes", "root.go export-ignore\n")
	f.put("root.go", "package prospective\nfunc Dirty() {}\n")
	f.put(".gitattributes", "root.go export-subst\n")
	after, err := ExpectedArchive(context.Background(), f.repo, "HEAD", ".", mv)
	if err != nil || before != after {
		t.Fatalf("local attributes or dirty files affected frozen source: %+v vs %+v (%v)", before, after, err)
	}
}

func TestCandidateParityRejectsExportIgnoreDifference(t *testing.T) {
	f := newFixture(t)
	f.put(".gitattributes", "ignored.txt export-ignore\n")
	f.commit()
	mv := module.Version{Path: base, Version: version}
	frozen, err := ExpectedArchive(context.Background(), f.repo, "HEAD", ".", mv)
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), "official.zip")
	z, err := os.Create(p)
	if err != nil {
		t.Fatal(err)
	}
	err = modzip.CreateFromVCS(z, mv, f.repo, f.git("rev-parse", "HEAD"), "")
	ce := z.Close()
	if err != nil || ce != nil {
		t.Fatalf("official Git archive: %v %v", err, ce)
	}
	sum, err := dirhash.HashZip(p, dirhash.Hash1)
	if err != nil || sum != frozen.Sum {
		t.Fatalf("official export-ignore archive mismatch: %v %s != %s", err, sum, frozen.Sum)
	}
	_, err = Prepare(context.Background(), f.repo, policy, Request{Version: version})
	if err == nil || !strings.Contains(err.Error(), "differs from the current candidate archiver") {
		t.Fatalf("expected refusal of real VCS/candidate archive difference: %v", err)
	}
	if f.git("status", "--porcelain=v1") != "" {
		t.Fatal("failed parity modified source")
	}
}

func TestPublishedArchiveParityOptIn(t *testing.T) {
	if os.Getenv("FASTRELEASE_TEST_PUBLISHED_PARITY") != "1" {
		t.Skip("explicit public FastRelease v0.1.3 download is opt-in")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	mv := module.Version{Path: "github.com/fastabc/fastrelease", Version: "v0.1.3"}
	expected, err := ExpectedArchive(ctx, "../..", "refs/tags/v0.1.3", ".", mv)
	if err != nil {
		t.Fatal(err)
	}
	bin := filepath.Join(runtime.GOROOT(), "bin", "go")
	if runtime.GOOS == "windows" {
		bin += ".exe"
	}
	cmd := exec.CommandContext(ctx, bin, "mod", "download", "-json", mv.Path+"@"+mv.Version)
	cmd.Dir = t.TempDir()
	cache := t.TempDir()
	t.Cleanup(func() { consumer.Cleanup(cache) })
	cmd.Env = append(os.Environ(), "GOENV=off", "GOWORK=off", "GOTOOLCHAIN=local", "GOFLAGS=",
		"GOPROXY=https://proxy.golang.org", "GONOPROXY=none", "GOPRIVATE=", "GONOSUMDB=none",
		"GOSUMDB=sum.golang.org", "GOMODCACHE="+cache)
	b, err := cmd.Output()
	if err != nil {
		t.Fatalf("public Go module download: %v: %s", err, b)
	}
	var actual struct{ Path, Version, Sum, GoModSum, Error string }
	if err := json.Unmarshal(b, &actual); err != nil {
		t.Fatal(err)
	}
	if actual.Path != mv.Path || actual.Version != mv.Version || actual.Error != "" ||
		actual.Sum != expected.Sum || actual.GoModSum != expected.GoModSum {
		t.Fatalf("published ZIP checksum differs from frozen VCS source: %+v vs %+v", actual, expected)
	}
}
