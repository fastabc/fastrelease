// Package testpolicy locates reviewed project policies that stay on the local
// machine under examples/projects/ (ignored by Git) and gates real-repository
// replay tests so missing inputs can fail instead of silently skipping.
package testpolicy

import (
	"os"
	"path/filepath"
	"testing"
)

const (
	// RequireEnv turns a missing local policy into a failure instead of a skip.
	RequireEnv = "FASTRELEASE_REQUIRE_LOCAL_POLICIES"
	// RequireReplayEnv turns a missing replay checkout env var into a failure.
	RequireReplayEnv = "FASTRELEASE_REQUIRE_REPLAY"
)

// Path returns the absolute path of examples/projects/<name>.json, where name
// may contain slashes (for example "historical/sample").
func Path(t testing.TB, name string) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			break
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatal("module root not found")
		}
		dir = parent
	}
	file := filepath.Join(dir, "examples", "projects", filepath.FromSlash(name)+".json")
	if _, err := os.Stat(file); err != nil {
		if os.Getenv(RequireEnv) == "1" || os.Getenv(RequireReplayEnv) == "1" {
			t.Fatalf("local policy examples/projects/%s.json is required: %v", name, err)
		}
		t.Skipf("local policy examples/projects/%s.json is not present; set %s=1 to require it", name, RequireEnv)
	}
	return file
}

// Read returns the content of a local project policy, skipping when absent.
func Read(t testing.TB, name string) []byte {
	t.Helper()
	raw, err := os.ReadFile(Path(t, name))
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// ReplayRepo returns the checkout path named by env. When env is unset it skips
// by default, or fails if FASTRELEASE_REQUIRE_REPLAY=1 is set.
func ReplayRepo(t testing.TB, env string) string {
	t.Helper()
	repo := os.Getenv(env)
	if repo == "" {
		if os.Getenv(RequireReplayEnv) == "1" {
			t.Fatalf("%s is required when %s=1", env, RequireReplayEnv)
		}
		t.Skipf("set %s (or %s=1 to fail when unset)", env, RequireReplayEnv)
	}
	if _, err := os.Stat(repo); err != nil {
		t.Fatalf("%s=%q is not accessible: %v", env, repo, err)
	}
	return repo
}
