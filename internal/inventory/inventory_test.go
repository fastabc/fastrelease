package inventory

import (
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestCommittedInventory(t *testing.T) {
	root := t.TempDir()
	gitCmd := func(args ...string) string {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = root
		cmd.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL="+os.DevNull, "GIT_CONFIG_NOSYSTEM=1")
		data, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %s: %v, %s", args[0], err, data)
		}
		return strings.TrimSpace(string(data))
	}
	write := func(name, data string) {
		t.Helper()
		f := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(f), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(f, []byte(data), 0644); err != nil {
			t.Fatal(err)
		}
	}
	gitCmd("init", "-q")
	write("go.mod", "module example.com/repo\n\ngo 1.25.0\n")
	write("sub/go.mod", "module example.com/repo/sub\n\ngo 1.28\ntoolchain go1.28rc1\nrequire example.com/repo v0.0.0\nreplace example.com/repo => ..\nrequire example.com/other v1.0.0\n")
	write("package.json", `{"name":"ws","private":true}`)
	write("packages/core/package.json", `{"name":"@org/core","version":"0.0.1"}`)
	write("plugins/a/package.json", `{"name":"@org/a","dependencies":{"@org/core":"0.0.1","external":"*"},"peerDependencies":{"react":"*"},"devDependencies":{"@org/core":"workspace:*"}}`)
	write(".github/workflows/verify.yaml", "name: checks")
	gitCmd("add", ".")
	// Use an isolated fixture object database. No real branch or tag is changed.
	tree := gitCmd("write-tree")
	sha := gitCmd("-c", "user.name=fixture", "-c", "user.email=fixture@example.invalid", "commit-tree", tree, "-m", "inventory fixture")
	write("go.mod", "broken")
	write("untracked/go.mod", "untracked")
	write("package.json", "invalid")
	before := gitCmd("status", "--porcelain")
	snap, err := Read(root, sha)
	if err != nil {
		t.Fatal(err)
	}
	if snap.Commit != sha || len(snap.Modules) != 2 || len(snap.Packages) != 3 || !snap.Packages[0].Private ||
		!reflect.DeepEqual(snap.Workflows, []string{".github/workflows/verify.yaml"}) {
		t.Fatalf("unexpected tree: %+v", snap)
	}
	m := snap.Modules[1]
	if m.Toolchain != "go1.28rc1" || m.Replaces != 1 || m.Go != "1.28" ||
		!reflect.DeepEqual(m.Requires, map[string]string{"example.com/repo": "v0.0.0"}) {
		t.Fatalf("module: %+v", m)
	}
	p := snap.Packages[2]
	if len(p.Peers) != 0 || p.Dev["@org/core"] != "workspace:*" || len(p.Dependencies) != 1 || p.Dependencies["@org/core"] != "0.0.1" {
		t.Fatalf("package: %+v", p)
	}
	if _, err := Read(root, "--bad-ref"); err == nil {
		t.Fatal("invalid ref accepted")
	}
	if got := gitCmd("status", "--porcelain"); got != before {
		t.Fatalf("checkout changed: %q", got)
	}
}

func TestInvalidManifests(t *testing.T) {
	for _, src := range []string{"go 1.25.0", "module example.com/a", "module a\ngo 1.25.0\nrequire b v1.0.0\nrequire b v1.1.0"} {
		if _, err := readModule("go.mod", []byte(src)); err == nil {
			t.Errorf("accepted %q", src)
		}
	}
	for _, snap := range []Snapshot{
		{Modules: []Module{{Path: "same"}, {Path: "same"}}},
		{Packages: []Package{{Name: "same"}, {Name: "same"}}},
	} {
		if snap.link() == nil {
			t.Error("duplicate identity accepted")
		}
	}
}

func TestUnresolvedChildIsDistinctFromAnotherRepo(t *testing.T) {
	snap := Snapshot{Modules: []Module{{Dir: ".", Path: "example.com/repo", Requires: map[string]string{
		"example.com/repo/missing": "v0.2.0", "example.com/repo2": "v0.3.0",
	}}}}
	if err := snap.link(); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(snap.Modules[0].Unresolved, []string{"example.com/repo/missing"}) {
		t.Fatalf("unexpected paths: %+v", snap.Modules)
	}
}
