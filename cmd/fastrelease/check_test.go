package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/mod/sumdb/dirhash"
)

const samplePolicy = `{
    "module":"example.org/lib",
    "roles":{".":"sdk","adapter":"sdk","integration":"test"},
    "fixtures":{".":"samples/root.go","adapter":"samples/adapter.go"}
}`

type project struct {
	t           *testing.T
	dir, policy string
}

func (p project) git(args ...string) string {
	p.t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = p.dir
	data, err := cmd.CombinedOutput()
	if err != nil {
		p.t.Fatalf("git %v: %v %s", args, err, data)
	}
	return strings.TrimSpace(string(data))
}

func (p project) write(name, data string) {
	p.t.Helper()
	file := filepath.Join(p.dir, name)
	if err := os.MkdirAll(filepath.Dir(file), 0755); err != nil {
		p.t.Fatal(err)
	}
	if err := os.WriteFile(file, []byte(data), 0644); err != nil {
		p.t.Fatal(err)
	}
}

func (p project) snapshot() string {
	p.git("add", "-A")
	args := []string{"-c", "user.name=fixture", "-c", "user.email=fixture@example.org", "commit-tree", p.git("write-tree"), "-m", "test"}
	cmd := exec.Command("git", "rev-parse", "--verify", "-q", "HEAD")
	cmd.Dir = p.dir
	if head, err := cmd.Output(); err == nil {
		if sha := strings.TrimSpace(string(head)); sha != "" {
			args = append(args, "-p", sha)
		}
	}
	sha := p.git(args...)
	p.git("update-ref", "HEAD", sha)
	return sha
}

func (p project) snapshotOrphan() string {
	p.git("add", "-A")
	sha := p.git("-c", "user.name=fixture", "-c", "user.email=fixture@example.org", "commit-tree", p.git("write-tree"), "-m", "orphan")
	p.git("update-ref", "HEAD", sha)
	return sha
}

func modSumLines(modPath, ver, modContent string) string {
	h, err := dirhash.Hash1([]string{"go.mod"}, func(string) (io.ReadCloser, error) {
		return io.NopCloser(strings.NewReader(modContent)), nil
	})
	if err != nil {
		panic(err)
	}
	zipHash := "h1:" + base64.StdEncoding.EncodeToString(make([]byte, 32))
	return modPath + " " + ver + " " + zipHash + "\n" + modPath + " " + ver + "/go.mod " + h + "\n"
}

func makeProject(t *testing.T) project {
	t.Helper()
	t.Setenv("GIT_CONFIG_GLOBAL", os.DevNull)
	t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
	p := project{t, t.TempDir(), filepath.Join(t.TempDir(), "policy.json")}
	p.git("init", "-q")
	if err := os.WriteFile(p.policy, []byte(samplePolicy), 0644); err != nil {
		t.Fatal(err)
	}
	p.write("go.mod", "module example.org/lib\n\ngo 1.25.0\n")
	p.write("adapter/go.mod", "module example.org/lib/adapter\ngo 1.25.0\nrequire example.org/lib v0.0.0\nreplace example.org/lib => ..\n")
	p.write("integration/go.mod", "module example.org/lib/integration\ngo 1.25.0\nrequire example.org/lib/adapter v0.0.0\nreplace example.org/lib/adapter => ../adapter\n")
	p.write("samples/root.go", "package root\n")
	p.write("samples/adapter.go", "package adapter\n")
	return p
}

func (p project) invoke(wantErr, command string, args ...string) string {
	p.t.Helper()
	var out, diag bytes.Buffer
	flags := append([]string{command, "--repo", p.dir, "--policy", p.policy}, args...)
	err := run(flags, &out, &diag)
	if wantErr != "" {
		if err == nil || !strings.Contains(err.Error(), wantErr) || out.Len() != 0 {
			p.t.Fatalf("%s %v: want error containing %q, got %v stdout=%s stderr=%s", command, args, wantErr, err, out.String(), diag.String())
		}
	} else if err != nil {
		p.t.Fatalf("%s %v: %v %s", command, args, err, diag.String())
	}
	return out.String()
}

func TestStagedManifestChecks(t *testing.T) {
	p := makeProject(t)
	a := p.snapshot()
	before := p.git("status", "--porcelain")
	p.invoke("", "check")
	p.invoke("", "check", "--strict", "--version", "v0.2.0", "--target", ".")
	p.invoke("replace", "check", "--strict", "--version", "v0.2.0")
	p.invoke("replace", "check", "--tag", "adapter/v0.2.0", "--ref", a)
	p.invoke("test", "check", "--strict", "--version", "v0.2.0", "--target", "integration")
	p.invoke("unknown", "check", "--target", "missing")
	p.invoke("version", "check", "--strict")
	p.invoke("tag", "check", "--tag", "./v0.2.0")
	p.invoke("tag", "check", "--tag", "")
	p.invoke("strict", "check", "--strict", "--published", "--version", "v0.2.0")
	p.invoke("tag", "check", "--tag", "integration/v0.2.0")
	p.invoke("tag", "check", "--tag", "adapter/v0.2.0", "--target", ".")
	if got := p.invoke("", "modules", "--format", "dirs", "--role", "sdk"); got != ".\nadapter\n" {
		t.Fatal(got)
	}
	rows := p.invoke("", "modules", "--version", "v0.2.0")
	if !strings.Contains(rows, `"adapter/v0.2.0"`) || !strings.Contains(rows, `"role": "test"`) {
		t.Fatal(rows)
	}
	if p.git("status", "--porcelain") != before {
		t.Fatal("checkout changed")
	}
	p.git("update-ref", "refs/tags/v0.2.0", a)
	p.invoke("adapter/v0.2.0", "check", "--published", "--version", "v0.2.0")
	p.write("adapter/go.mod", "module example.org/lib/adapter\ngo 1.25.0\nrequire example.org/lib v0.2.0\n")
	p.write("adapter/go.sum", modSumLines("example.org/lib", "v0.2.0", "module example.org/lib\n\ngo 1.25.0\n"))
	p.write("samples/adapter.go", "package upgraded\n")
	b := p.snapshot()
	p.git("update-ref", "refs/tags/adapter/v0.2.0", b)
	p.invoke("", "check", "--tag", "adapter/v0.2.0")
	p.invoke("", "check", "--strict", "--version", "v0.2.0", "--target", ".", "--target", "adapter")
	p.invoke("expected v0.3.0", "check", "--strict", "--version", "v0.3.0", "--target", "adapter")
	p.invoke("", "check", "--strict", "--version", "v0.3.0", "--target", ".")
	// Neither HEAD nor the worktree can supply tagged fixtures.
	p.write("samples/adapter.go", "package dirty\n")
	if err := os.Remove(filepath.Join(p.dir, "samples/root.go")); err != nil {
		t.Fatal(err)
	}
	p.invoke("", "check", "--ref", a, "--target", ".", "--strict", "--version", "v0.2.0")
	p.write("extra/go.mod", "module example.org/lib/extra\ngo 1.25.0\n")
	p.snapshot()
	got := p.invoke("", "check", "--published", "--version", "v0.2.0")
	if !json.Valid([]byte(got)) || !strings.Contains(got, a) || !strings.Contains(got, b) {
		t.Fatal(got)
	}
	p.invoke("ref", "check", "--published", "--version", "v0.2.0", "--ref", "HEAD")
}

func TestMissingFixtureCannotBeBackfilled(t *testing.T) {
	p := makeProject(t)
	if err := os.Remove(filepath.Join(p.dir, "samples/root.go")); err != nil {
		t.Fatal(err)
	}
	sha := p.snapshot()
	p.write("samples/root.go", "package fresh\n")
	p.invoke("fixture", "check", "--ref", sha, "--strict", "--target", ".", "--version", "v1.0.0")
	p.invoke("fixture", "plan", "--ref", sha, "--version", "v1.0.0")
}

func TestSymlinkRejectedInCommit(t *testing.T) {
	for _, name := range []string{"samples/root.go", "go.mod"} {
		t.Run(name, func(t *testing.T) {
			p := makeProject(t)
			if err := os.Remove(filepath.Join(p.dir, name)); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink("adapter/go.mod", filepath.Join(p.dir, name)); err != nil {
				t.Skip(err)
			}
			p.snapshot()
			p.invoke("regular", "check")
		})
	}
}

func TestDoctorTrustIsReadOnly(t *testing.T) {
	p := makeProject(t)
	p.snapshot()
	p.git("config", "gpg.ssh.allowedSignersFile", filepath.Join(p.dir, "missing"))
	p.write("trusted", "sensitive-test-content\n")
	before := p.git("config", "--local", "--list")
	report := p.invoke("", "doctor", "--allowed-signers", filepath.Join(p.dir, "trusted"))
	if !strings.Contains(report, "readable") || strings.Contains(report, "sensitive-test-content") || strings.Contains(report, p.dir) {
		t.Fatal(report)
	}
	if p.git("config", "--local", "--list") != before {
		t.Fatal("configuration changed")
	}
	if got := p.invoke("", "doctor"); !strings.Contains(got, "unavailable") {
		t.Fatal(got)
	}
}

func TestPublishedRequiresOwnTagAndFixture(t *testing.T) {
	p := makeProject(t)
	p.git("update-ref", "refs/tags/v1.0.0", p.snapshot())
	p.write("adapter/go.mod", "module example.org/lib/adapter\ngo 1.25.0\nrequire example.org/lib v1.0.0\n")
	p.write("adapter/go.sum", modSumLines("example.org/lib", "v1.0.0", "module example.org/lib\n\ngo 1.25.0\n"))
	if err := os.Remove(filepath.Join(p.dir, "samples/adapter.go")); err != nil {
		t.Fatal(err)
	}
	bad := p.snapshot()
	p.write("samples/adapter.go", "package repaired\n")
	head := p.snapshot()
	// A branch with a confusing name must not satisfy exact tag lookup.
	p.git("update-ref", "refs/heads/refs/tags/adapter/v1.0.0", head)
	p.invoke("adapter/v1.0.0", "check", "--published", "--version", "v1.0.0")
	p.git("update-ref", "refs/tags/adapter/v1.0.0", bad)
	p.invoke("fixture", "check", "--published", "--version", "v1.0.0")
	p.invoke("", "check", "--published", "--version", "v1.0.0", "--target", ".")
	p.invoke("", "check", "--tag", "adapter/v1.0.0", "--ref", head)
}

func TestCohortSumChecks(t *testing.T) {
	p := makeProject(t)
	rootMod := "module example.org/lib\n\ngo 1.25.0\n"
	a := p.snapshot()
	p.git("update-ref", "refs/tags/v1.0.0", a)
	p.write("adapter/go.mod", "module example.org/lib/adapter\ngo 1.25.0\nrequire example.org/lib v1.0.0\n")
	// Missing go.sum fails strict and published checks.
	b := p.snapshot()
	p.git("update-ref", "refs/tags/adapter/v1.0.0", b)
	p.invoke("go.sum missing", "check", "--strict", "--version", "v1.0.0", "--target", "adapter")
	p.invoke("go.sum missing", "check", "--published", "--version", "v1.0.0")
	// Missing zip h1 line fails.
	valid := modSumLines("example.org/lib", "v1.0.0", rootMod)
	modOnly := strings.Split(strings.TrimSpace(valid), "\n")[1] + "\n"
	p.write("adapter/go.sum", modOnly)
	p.snapshot()
	p.invoke("go.sum lacks example.org/lib v1.0.0", "check", "--strict", "--version", "v1.0.0", "--target", "adapter")
	// Invalid h1 format fails.
	p.write("adapter/go.sum", "example.org/lib v1.0.0 h1:not-valid\n"+modOnly)
	p.snapshot()
	p.invoke("go.sum lacks example.org/lib v1.0.0", "check", "--strict", "--version", "v1.0.0", "--target", "adapter")
	// Wrong /go.mod hash fails.
	p.write("adapter/go.sum", modSumLines("example.org/lib", "v1.0.0", rootMod+"\n// tampered\n"))
	p.snapshot()
	p.invoke("/go.mod", "check", "--strict", "--version", "v1.0.0", "--target", "adapter")
	// Conflicting duplicate lines fail.
	p.write("adapter/go.sum", valid+"example.org/lib v1.0.0 h1:"+base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{1}, 32))+"\n")
	p.snapshot()
	p.invoke("conflicting checksums", "check", "--strict", "--version", "v1.0.0", "--target", "adapter")
	// Exact matching lines pass both strict and published.
	p.write("adapter/go.sum", valid)
	c := p.snapshot()
	p.git("update-ref", "refs/tags/adapter/v1.0.0", c)
	p.invoke("", "check", "--strict", "--version", "v1.0.0")
	p.invoke("", "check", "--published", "--version", "v1.0.0")
}

func TestPublishedRejectsNonAncestorTag(t *testing.T) {
	p := makeProject(t)
	rootMod := "module example.org/lib\n\ngo 1.25.0\n"
	a := p.snapshot()
	p.git("update-ref", "refs/tags/v1.0.0", a)
	p.write("adapter/go.mod", "module example.org/lib/adapter\ngo 1.25.0\nrequire example.org/lib v1.0.0\n")
	p.write("adapter/go.sum", modSumLines("example.org/lib", "v1.0.0", rootMod))
	orphan := p.snapshotOrphan()
	p.git("update-ref", "refs/tags/adapter/v1.0.0", orphan)
	p.invoke("not an ancestor", "check", "--published", "--version", "v1.0.0")
	// Re-parent onto a so ancestry holds.
	p.git("update-ref", "HEAD", a)
	desc := p.snapshot()
	p.git("update-ref", "refs/tags/adapter/v1.0.0", desc)
	p.invoke("", "check", "--published", "--version", "v1.0.0")
}

func TestPolicyFromCommit(t *testing.T) {
	p := makeProject(t)
	p.write("tools/policy.json", samplePolicy)
	a := p.snapshot()
	// Worktree edits must not affect --policy-path.
	p.write("tools/policy.json", "{broken json")
	runNoPolicy := func(wantErr string, args ...string) string {
		t.Helper()
		var out, diag bytes.Buffer
		err := run(append([]string{args[0], "--repo", p.dir}, args[1:]...), &out, &diag)
		if wantErr != "" {
			if err == nil || !strings.Contains(err.Error(), wantErr) {
				t.Fatalf("%v: want %q, got %v", args, wantErr, err)
			}
		} else if err != nil {
			t.Fatalf("%v: %v %s", args, err, diag.String())
		}
		return out.String()
	}
	planOut := runNoPolicy("", "plan", "--ref", a, "--version", "v0.2.0", "--policy-path", "tools/policy.json")
	if !strings.Contains(planOut, `"policy_blob"`) || !strings.Contains(planOut, `"policy_sha256"`) {
		t.Fatal(planOut)
	}
	checkOut := runNoPolicy("", "check", "--ref", a, "--policy-path", "tools/policy.json")
	if !strings.Contains(checkOut, `"policy_blob"`) {
		t.Fatal(checkOut)
	}
	docOut := runNoPolicy("", "doctor", "--ref", a, "--policy-path", "tools/policy.json")
	if !strings.Contains(docOut, `"git:`+a+`:tools/policy.json"`) || !strings.Contains(docOut, `"policy_blob"`) {
		t.Fatal(docOut)
	}
	// Matching --policy and --policy-path pass; differing content fails.
	runNoPolicy("", "check", "--ref", a, "--policy", p.policy, "--policy-path", "tools/policy.json")
	other := filepath.Join(t.TempDir(), "other.json")
	if err := os.WriteFile(other, []byte(samplePolicy+"\n"), 0644); err != nil {
		t.Fatal(err)
	}
	runNoPolicy("differs from committed policy", "check", "--ref", a, "--policy", other, "--policy-path", "tools/policy.json")
	runNoPolicy("must be a regular file", "check", "--ref", a, "--policy-path", "tools/missing.json")
	runNoPolicy("--policy-ref requires --policy-path", "check", "--ref", a, "--policy", p.policy, "--policy-ref", a)
}

func TestModuleOutputRedactsOverrides(t *testing.T) {
	p := makeProject(t)
	p.write("go.mod", "module example.org/lib\ngo 1.25.0\nrequire example.org/other v0.2.0\nreplace example.org/other => /local/private/override\n")
	p.snapshot()
	out := p.invoke("", "modules")
	if strings.Contains(out, "/local/private") || strings.Contains(out, p.dir) || !strings.Contains(out, "example.org/other") || !strings.Contains(out, "go_mod_sha256") {
		t.Fatal(out)
	}
}

func TestCLIAutoVersionGoFloorAndTagGuardrails(t *testing.T) {
	p := makeProject(t)
	p.write("adapter/go.mod", "module example.org/lib/adapter\ngo 1.26.0\nrequire example.org/lib v0.2.0\n")
	p.write("integration/go.mod", "module example.org/lib/integration\ngo 1.26.0\nrequire (\n\texample.org/lib v0.2.0\n\texample.org/lib/adapter v0.0.0\n)\nreplace (\n\texample.org/lib => ..\n\texample.org/lib/adapter => ../adapter\n)\n")
	p.snapshot()

	for _, format := range []string{"json", "dirs", "github-matrix"} {
		p.invoke("invalid Go floor", "modules", "--format", format, "--go-floor", "goX")
	}
	// modules --go-floor filters by declared Go minimum.
	dirs125 := strings.TrimSpace(p.invoke("", "modules", "--role", "sdk", "--go-floor", "1.25.0", "--format", "dirs"))
	if dirs125 != "." {
		t.Fatalf("go-floor 1.25.0: got %q, want .", dirs125)
	}
	dirs126 := strings.TrimSpace(p.invoke("", "modules", "--role", "sdk", "--go-floor", "go1.26.0", "--format", "dirs"))
	if dirs126 != "adapter" {
		t.Fatalf("go-floor 1.26.0: got %q, want adapter", dirs126)
	}

	// plan --version auto picks coordinated unreleased pin v0.2.0.
	planOut := p.invoke("", "plan", "--version", "auto")
	if !strings.Contains(planOut, `"version": "v0.2.0"`) {
		t.Fatalf("plan --version auto: %s", planOut)
	}
	// check --strict never accepts auto.
	p.invoke("expected a canonical release version", "check", "--strict", "--version", "auto")
	// verify --tag guardrails.
	p.invoke("verify requires --published", "verify", "--tag", "adapter/v0.2.0", "--trust-fixtures")
	p.invoke("--tag cannot be combined", "verify", "--tag", "adapter/v0.2.0", "--target", ".", "--published", "--network", "--trust-fixtures")
	p.invoke("--tag cannot be combined", "verify", "--tag", "adapter/v0.2.0", "--match-go", "--published", "--network", "--trust-fixtures")
	// prefetch requires explicit --network.
	p.invoke("explicit --network", "prefetch")
}
