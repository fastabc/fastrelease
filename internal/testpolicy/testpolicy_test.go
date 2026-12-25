package testpolicy

import (
	"os"
	"os/exec"
	"testing"
)

func TestReplayRepoReturnsExistingDir(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("FASTRELEASE_TEST_REPLAY_ENV", dir)
	if got := ReplayRepo(t, "FASTRELEASE_TEST_REPLAY_ENV"); got != dir {
		t.Fatalf("got %q, want %q", got, dir)
	}
}

func TestReplayRepoSkipsByDefault(t *testing.T) {
	t.Setenv("FASTRELEASE_TEST_REPLAY_UNSET", "")
	t.Setenv(RequireReplayEnv, "")
	skipped := false
	t.Run("sub", func(t *testing.T) {
		defer func() { skipped = t.Skipped() }()
		ReplayRepo(t, "FASTRELEASE_TEST_REPLAY_UNSET")
		t.Fatal("expected skip")
	})
	if !skipped {
		t.Fatal("subtest was not skipped")
	}
}

func TestReplayRepoFailsWhenRequired(t *testing.T) {
	cmd := exec.Command(os.Args[0], "-test.run=^TestReplayRepoRequireSubprocess$")
	cmd.Env = append(os.Environ(), "FASTRELEASE_RUN_REQUIRE_SUBPROCESS=1", RequireReplayEnv+"=1", "FASTRELEASE_TEST_REPLAY_UNSET=")
	if out, err := cmd.CombinedOutput(); err == nil {
		t.Fatalf("expected failure when %s=1, got pass: %s", RequireReplayEnv, out)
	}
}

func TestReplayRepoRequireSubprocess(t *testing.T) {
	if os.Getenv("FASTRELEASE_RUN_REQUIRE_SUBPROCESS") != "1" {
		return
	}
	ReplayRepo(t, "FASTRELEASE_TEST_REPLAY_UNSET")
}
