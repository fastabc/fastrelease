package consumer

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/fastabc/fastrelease/internal/inventory"
)

func TestQualifyFrozenSourcesAndTidyOnly(t *testing.T) {
	repo := t.TempDir()
	git := func(a ...string) {
		t.Helper()
		c := exec.Command("git", append([]string{"-C", repo, "-c", "user.name=Fixture", "-c", "user.email=fixture@example.test", "-c", "commit.gpgsign=false"}, a...)...)
		if b, e := c.CombinedOutput(); e != nil {
			t.Fatalf("%s: %v", b, e)
		}
	}
	git("init", "-q")
	ver := strings.TrimPrefix(runtime.Version(), "go")
	bin := filepath.Join(runtime.GOROOT(), "bin", "go")
	if runtime.GOOS == "windows" {
		bin += ".exe"
	}
	for name, body := range map[string]string{
		"go.mod":                      "module example.net/engine\n\ngo " + ver + "\n",
		"engine.go":                   "package engine\nconst Version=2\n",
		"tools/testdata/gate_test.go": "package gate_test\nimport(\"testing\";\"example.net/engine\")\nfunc TestGate(t *testing.T){if engine.Version!=2{t.Fatal(engine.Version)}}\n",
	} {
		if e := write(filepath.Join(repo, name), []byte(body)); e != nil {
			t.Fatal(e)
		}
	}
	git("add", ".")
	git("commit", "-qm", "frozen")
	sha, e := inventory.Resolve(repo, "HEAD")
	if e != nil {
		t.Fatal(e)
	}
	p := []byte(`{"module":"example.net/engine","roles":{".":"sdk"},"fixtures":{".":"tools/testdata/gate_test.go"}}`)
	if e = write(filepath.Join(repo, "engine.go"), []byte("invalid worktree; should never be used\n")); e != nil {
		t.Fatal(e)
	}
	ctx := context.Background()
	req := Request{Ref: sha, Version: "v0.1.0", Network: true, TrustFixtures: true, GoBinary: bin}
	q, e := Qualify(ctx, repo, p, QualifyRequest{Request: req, PolicyBlob: strings.Repeat("a", 40)})
	if e != nil {
		t.Fatal(e)
	}
	if q.Scope != "frozen-local-release-candidate-no-remote-proof" || q.TagAbsence != "local-tags-only" || q.Prefetch.Commit != sha ||
		q.Verification.Targets[0].Tests != 1 || q.Prefetch.PolicyBlob != q.Verification.PolicyBlob ||
		q.Prefetch.EvidenceSHA256 != q.Verification.EvidenceSHA256 ||
		len(q.Verification.Targets[0].Sources) != 1 ||
		q.Verification.Targets[0].Sources[0].SourceKind != "candidate" {
		t.Fatalf("bad qualification: %+v", q)
	}
	req.Network = false
	tidy, e := CheckTidy(ctx, repo, p, req)
	if e != nil {
		t.Fatal(e)
	}
	if tidy.Scope != "frozen-tidy-check" || tidy.Targets[0].Tests != 0 || tidy.Targets[0].Scope != "frozen-tidy-check" {
		t.Fatalf("tidy gave false fixture evidence: %+v", tidy)
	}
	if b, e := os.ReadFile(filepath.Join(repo, "engine.go")); e != nil || string(b) != "invalid worktree; should never be used\n" {
		t.Fatal("qualify/tidy edited source worktree")
	}
	if _, e = Qualify(ctx, repo, p, QualifyRequest{Request: req}); e == nil {
		t.Fatal("network opt-in missing")
	}
	req.Network = true
	req.TrustFixtures = false
	if _, e = Qualify(ctx, repo, p, QualifyRequest{Request: req}); e == nil {
		t.Fatal("trust opt-in missing")
	}
	for _, v := range []string{"auto", "v0.2.0-candidate.0"} {
		bad := req
		bad.Version = v
		bad.TrustFixtures = true
		if _, e = Qualify(ctx, repo, p, QualifyRequest{Request: bad}); e == nil || !strings.Contains(e.Error(), "source-mode") {
			t.Fatalf("reserved formal release version accepted: %s, %v", v, e)
		}
	}
	git("tag", "v0.1.0")
	req.TrustFixtures = true
	if _, e = Qualify(ctx, repo, p, QualifyRequest{Request: req}); e == nil || !strings.Contains(e.Error(), "already has tag") {
		t.Fatalf("formal qualifier synthesized an already-tagged source: %v", e)
	}
}
