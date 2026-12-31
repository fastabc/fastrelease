package plan

import (
	"bytes"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/fastabc/fastrelease/internal/inventory"
	"golang.org/x/mod/sumdb/dirhash"
)

func matrixFixture(t *testing.T) (string, func(...string), func(string, string)) {
	t.Helper()
	repo := t.TempDir()
	git := func(args ...string) {
		t.Helper()
		opts := []string{"-C", repo, "-c", "user.name=Fixture", "-c", "user.email=fixture@example.org", "-c", "commit.gpgsign=false", "-c", "tag.gpgsign=false"}
		cmd := exec.CommandContext(t.Context(), "git", append(opts, args...)...)
		cmd.Env = append(os.Environ(), "GIT_NO_LAZY_FETCH=1", "GIT_NO_REPLACE_OBJECTS=1", "GIT_TERMINAL_PROMPT=0")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %s: %v: %s", args[0], err, out)
		}
	}
	put := func(name, body string) {
		t.Helper()
		p := filepath.Join(repo, name)
		if err := os.MkdirAll(filepath.Dir(p), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	git("init", "-q")
	return repo, git, put
}

func TestStagedMatrixAndPredecessor(t *testing.T) {
	repo, git, put := matrixFixture(t)
	raw := []byte(`{"module":"example.org/stage","roles":{".":"sdk","child":"sdk"},"build_only_targets":[".","child"]}`)
	const ver = "v0.1.0"
	rootmod := "module example.org/stage\n\ngo 1.25.0\n"
	put("go.mod", rootmod)
	put("README.md", "original\n")
	put("root.go", "package stage\n")
	h, err := dirhash.Hash1([]string{"go.mod"}, func(string) (io.ReadCloser, error) { return io.NopCloser(bytes.NewBufferString(rootmod)), nil })
	if err != nil {
		t.Fatal(err)
	}

	git("add", ".")
	git("commit", "-qm", "root")
	root, err := inventory.Resolve(repo, "HEAD")
	if err != nil {
		t.Fatal(err)
	}
	git("tag", ver)
	put("child/go.mod", "module example.org/stage/child\n\ngo 1.26.0\n\nrequire example.org/stage v0.1.0\n")
	put("child/child.go", "package child\nimport _ \"example.org/stage\"\n")
	put("child/go.sum", "example.org/stage "+ver+" "+h+"\nexample.org/stage "+ver+"/go.mod "+h+"\n")
	put("README.md", "updated after root release\n")
	// The tagged root's lower Go floor remains authoritative; only the
	// candidate's native module matrix follows the current root directive.
	put("go.mod", strings.ReplaceAll(rootmod, "1.25.0", "1.26.0"))
	git("add", ".")
	git("commit", "-qm", "child")
	child, err := inventory.Resolve(repo, "HEAD")
	if err != nil {
		t.Fatal(err)
	}
	req := Request{Version: ver, Staged: true, Targets: []string{"child"}}
	out, err := Check(repo, raw, req)
	if err != nil {
		t.Fatal(err)
	}
	if len(out.Checked) != 2 || out.Checked[0].Commit != root || out.Checked[0].SourceKind != SourcePublished ||
		out.Checked[1].Commit != child || out.Checked[1].SourceKind != SourceCandidate {
		t.Fatalf("wrong staged closure: %+v", out)
	}
	matrix, err := GitHubMatrix(repo, raw, MatrixRequest{Staged: true, Version: ver})
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(matrix.SDKFloors, []string{"1.25.0", "1.26.0"}) || matrix.RootFloor != "1.25.0" ||
		matrix.Include[0].Commit != root || matrix.Include[1].Commit != child {
		t.Fatalf("wrong staged matrix: %+v", matrix)
	}
	same := []byte(strings.Replace(string(raw), "{", `{"same_commit":true,`, 1))
	if _, err = Check(repo, same, req); err == nil {
		t.Fatal("same-commit staged accepted")
	}
	git("tag", "-d", ver)
	if _, err = Check(repo, raw, req); err == nil || !strings.Contains(err.Error(), "missing predecessor tag") {
		t.Fatalf("missing published dependency was synthesized: %v", err)
	}
	// Even explicitly selecting both cannot reuse the previously-tagged
	// upstream checksum when its manifest has changed.
	req.Targets = []string{".", "child"}
	if _, err = Check(repo, raw, req); err == nil {
		t.Fatal("conflicting same-repository manifest checksum accepted")
	}
}

func TestOptionalPolicyExtensionsDoNotAllowUnknownKeys(t *testing.T) {
	raw := []byte(`{"module":"example.org/mod","roles":{".":"sdk"},"quality":{},"artifacts":{},"docs":{}}`)
	if _, err := parsePolicy(raw); err != nil {
		t.Fatal(err)
	}
	raw = []byte(`{"module":"example.org/mod","roles":{".":"sdk"},"typo":{}}`)
	if _, err := parsePolicy(raw); err == nil {
		t.Fatal("unknown key accepted")
	}
}

func TestPublishedSDKMatrixBeforeCLIRelease(t *testing.T) {
	repo, git, put := matrixFixture(t)
	put("go.mod", "module example.org/tool\n\ngo 1.25.0\n")
	put("cli/go.mod", "module example.org/tool/cli\n\ngo 1.25.0\n")
	git("add", ".")
	git("commit", "-qm", "sdk first")
	git("tag", "v1.0.0")
	raw := []byte(`{"module":"example.org/tool","roles":{".":"sdk","cli":"cli"},"release_order":"sdk-first"}`)
	req := MatrixRequest{Version: "v1.0.0", Published: true, Role: "sdk"}
	got, err := GitHubMatrix(repo, raw, req)
	if err != nil || len(got.Include) != 1 || got.Include[0].Module != "." {
		t.Fatalf("SDK-only selection: %+v %v", got, err)
	}
	req.Role = ""
	if _, err := GitHubMatrix(repo, raw, req); err == nil || !strings.Contains(err.Error(), "refs/tags/cli/v1.0.0") {
		t.Fatalf("full release did not require CLI tag: %v", err)
	}
}
