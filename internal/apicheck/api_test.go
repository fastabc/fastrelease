package apicheck

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestVersionGate(t *testing.T) {
	for _, tt := range []struct {
		base, next, changes, broken string
		want                        bool
	}{
		{"v0.2.0", "v0.2.1", "", "", true},
		{"v0.2.0", "v0.2.1", "added Foo", "", false},
		{"v0.2.0", "v0.3.0", "added Foo", "", true},
		{"v0.2.0", "v0.3.0", "removed Foo", "removed Foo", false},
		{"v1.0.0", "v0.9.0", "", "", false},
		{"", "v1.0.0", "", "", false},
	} {
		if got := acceptable(tt.base, tt.next, tt.changes, tt.broken); got != tt.want {
			t.Errorf("%+v: %v", tt, got)
		}
	}
}

func TestAllSDKsRejectRemovedModuleBeforeToolExecution(t *testing.T) {
	dir := t.TempDir()
	git := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", dir, "-c", "user.name=fixture", "-c", "user.email=fixture@example.invalid", "-c", "commit.gpgsign=false", "-c", "core.hooksPath=/dev/null"}, args...)...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v: %s", args, err, out)
		}
	}
	put := func(name, body string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	git("init", "-q")
	put("go.mod", "module github.com/example/lib\n\ngo 1.25.0\n")
	if err := os.Mkdir(filepath.Join(dir, "child"), 0700); err != nil {
		t.Fatal(err)
	}
	put("child/go.mod", "module github.com/example/lib/child\n\ngo 1.25.0\n")
	git("add", ".")
	git("commit", "-qm", "base")
	git("tag", "v0.1.0")
	git("tag", "child/v0.1.0")
	git("rm", "child/go.mod")
	git("commit", "-qm", "remove child")
	_, err := Run(context.Background(), dir, []byte(`{"module":"github.com/example/lib","roles":{".":"sdk"}}`), Request{Base: "v0.1.0", Version: "v0.2.0", TrustSource: true, BasePolicy: []byte(`{"module":"github.com/example/lib","roles":{".":"sdk","child":"sdk"}}`), GoBinary: "must-not-execute"})
	if err == nil || !strings.Contains(err.Error(), "child: previously published SDK missing") {
		t.Fatalf("expected module removal, got %v", err)
	}
}
