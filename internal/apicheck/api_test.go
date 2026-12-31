package apicheck

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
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

	// Latest tag resolution picks highest stable root tag and next-minor / next-patch derive rc versions.
	git("tag", "v0.2.0-rc.1")
	if got, err := nextAPIVersion("v0.2.0", "next-minor"); err != nil || got != "v0.3.0-rc.1" {
		t.Fatalf("next-minor: %q %v", got, err)
	}
	if got, err := nextAPIVersion("v0.2.0", "next-patch"); err != nil || got != "v0.2.1-rc.1" {
		t.Fatalf("next-patch: %q %v", got, err)
	}
	if _, err := nextAPIVersion("v0.2.0-rc.1", "next-minor"); err == nil {
		t.Fatal("prerelease base accepted for next-minor")
	}
	// Base="latest" must ignore v0.2.0-rc.1 and pick v0.1.0, then fail on removed child module before executing Go.
	rep, err := Run(context.Background(), dir, []byte(`{"module":"github.com/example/lib","roles":{".":"sdk"}}`), Request{Base: "latest", Version: "next-minor", TrustSource: true, BasePolicy: []byte(`{"module":"github.com/example/lib","roles":{".":"sdk","child":"sdk"}}`), GoBinary: "must-not-execute"})
	if err == nil || !strings.Contains(err.Error(), "child: previously published SDK missing") || rep.Base != "v0.1.0" || rep.Version != "v0.2.0-rc.1" {
		t.Fatalf("latest+next-minor: rep=%+v err=%v", rep, err)
	}
	if _, err := Run(context.Background(), dir, []byte(`{"module":"github.com/example/lib","roles":{".":"sdk"}}`), Request{Base: "v0.1.0", Version: "v0.2.0", TrustSource: true, Jobs: -1}); err == nil || !strings.Contains(err.Error(), "--jobs") {
		t.Fatalf("expected negative jobs error, got %v", err)
	}
}

func makeFakeTools(t *testing.T, failDir string) (goBin, apiDiff string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell stub used for offline apidiff fixture")
	}
	binDir := t.TempDir()
	goBin = filepath.Join(binDir, "go")
	apiDiff = filepath.Join(binDir, "apidiff")
	goScript := `#!/bin/sh
if [ "$1" = "env" ] && [ "$2" = "GOVERSION" ]; then
  printf 'go1.26.0\n'
  exit 0
fi
if [ "$1" = "version" ] && [ "$2" = "-m" ]; then
  printf 'path\tgolang.org/x/exp/cmd/apidiff\n'
  printf 'mod\tgolang.org/x/exp\t` + ToolVersion + `\th1:fake=\n'
  exit 0
fi
exit 1
`
	// Fake apidiff:
	// - On `-m -w FILE MOD`: verify local replace for same-repo require, record exported func lines into FILE.
	// - On `-m [-incompatible] OLD NEW`: report removed funcs (incompatible) and added funcs (compatible).
	apiScript := `#!/bin/sh
set -eu
if [ "$1" = "-m" ] && [ "$2" = "-w" ]; then
  out="$3"
  mod="$4"
  if [ -n "${FAKE_FAIL_MOD:-}" ] && [ "$mod" = "$FAKE_FAIL_MOD" ]; then
    sleep 0.05
    exit 2
  fi
  if [ -n "${FAKE_SLOW_MOD:-}" ] && [ "$mod" = "$FAKE_SLOW_MOD" ]; then
    sleep 2
  fi
  if grep -q 'require github.com/example/lib ' go.mod 2>/dev/null; then
    rep=$(awk '$1 == "replace" && $2 == "github.com/example/lib" && $3 == "=>" {print $4}' go.mod)
    if [ -z "$rep" ] || [ ! -f "$rep/go.mod" ]; then
      echo "missing materialized same-repo replace" >&2
      exit 3
    fi
  fi
  grep -h '^func [A-Z]' ./*.go 2>/dev/null | sort > "$out" || : > "$out"
  exit 0
fi
incompat=0
if [ "$1" = "-m" ] && [ "$2" = "-incompatible" ]; then
  incompat=1
  old="$3"
  new="$4"
else
  old="$2"
  new="$3"
fi
removed=$(comm -23 "$old" "$new" || true)
added=$(comm -13 "$old" "$new" || true)
if [ "$incompat" -eq 1 ]; then
  if [ -n "$removed" ]; then
    printf 'Incompatible changes:\n%s\n' "$removed"
  fi
  exit 0
fi
if [ -n "$removed" ]; then
  printf 'Incompatible changes:\n%s\n' "$removed"
fi
if [ -n "$added" ]; then
  printf 'Compatible changes:\n%s\n' "$added"
fi
`
	if err := os.WriteFile(goBin, []byte(goScript), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(apiDiff, []byte(apiScript), 0700); err != nil {
		t.Fatal(err)
	}
	if failDir != "" {
		t.Setenv("FAKE_FAIL_MOD", failDir)
	}
	return goBin, apiDiff
}

func TestMultiModuleOfflineSkipNewAndConcurrency(t *testing.T) {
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
		full := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(full), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}

	git("init", "-q")
	put("go.mod", "module github.com/example/lib\n\ngo 1.25.0\n")
	put("lib.go", "package lib\n\nfunc Keep() {}\n")
	// Legacy baseline: depmod intentionally lacks same-commit go.sum for root.
	put("depmod/go.mod", "module github.com/example/lib/depmod\n\ngo 1.25.0\n\nrequire github.com/example/lib v0.1.0\n")
	put("depmod/dep.go", "package depmod\n\nfunc Use() {}\n")
	put("indep/go.mod", "module github.com/example/lib/indep\n\ngo 1.25.0\n")
	put("indep/indep.go", "package indep\n\nfunc Solo() {}\n")
	git("add", ".")
	git("commit", "-qm", "v0.1.0")
	git("tag", "v0.1.0")
	git("tag", "depmod/v0.1.0")
	git("tag", "indep/v0.1.0")

	basePol := []byte(`{"module":"github.com/example/lib","same_commit":true,"roles":{".":"sdk","depmod":"sdk","indep":"sdk"}}`)

	// All-unchanged path must pass without invoking go/apidiff at all.
	unchRep, err := Run(context.Background(), dir, basePol, Request{
		Base:        "v0.1.0",
		Version:     "v0.1.0",
		TrustSource: true,
		GoBinary:    "must-not-execute",
	})
	if err != nil || len(unchRep.Results) != 3 {
		t.Fatalf("all unchanged: rep=%+v err=%v", unchRep, err)
	}
	for _, r := range unchRep.Results {
		if r.Status != StatusUnchanged || !r.Compatible {
			t.Fatalf("expected unchanged result, got %+v", r)
		}
	}

	// v0.2.0: root adds exported func, depmod only bumps root pin, indep untouched, fresh added.
	put("lib.go", "package lib\n\nfunc Keep() {}\nfunc Added() {}\n")
	put("depmod/go.mod", "module github.com/example/lib/depmod\n\ngo 1.25.0\n\nrequire github.com/example/lib v0.2.0\n")
	put("fresh/go.mod", "module github.com/example/lib/fresh\n\ngo 1.25.0\n\nrequire github.com/example/lib v0.2.0\n")
	put("fresh/fresh.go", "package fresh\n\nfunc BrandNew() {}\n")
	git("add", ".")
	git("commit", "-qm", "v0.2.0")

	candPol := []byte(`{"module":"github.com/example/lib","same_commit":true,"roles":{".":"sdk","depmod":"sdk","indep":"sdk","fresh":"sdk"}}`)
	goBin, apiDiff := makeFakeTools(t, "")

	byDir := func(rep Report) map[string]Result {
		m := map[string]Result{}
		for _, r := range rep.Results {
			m[r.Dir] = r
		}
		return m
	}

	// 1. Default lossless mode with concurrent jobs (without --base-policy).
	fullRep, err := Run(context.Background(), dir, candPol, Request{
		Base:        "v0.1.0",
		Version:     "v0.2.0",
		TrustSource: true,
		GoBinary:    goBin,
		APIDiff:     apiDiff,
		Jobs:        2,
	})
	if err != nil {
		t.Fatalf("full lossless run failed: %v", err)
	}
	if fullRep.Scope != "frozen-public-go-api-native" || len(fullRep.Results) != 4 {
		t.Fatalf("unexpected full report: %+v", fullRep)
	}
	fm := byDir(fullRep)
	if fm["."].Status != StatusChecked || !strings.Contains(fm["."].Changes, "func Added()") {
		t.Fatalf("root result: %+v", fm["."])
	}
	if fm["depmod"].Status != StatusChecked || !fm["depmod"].Compatible {
		t.Fatalf("depmod result: %+v", fm["depmod"])
	}
	if fm["indep"].Status != StatusUnchanged || !fm["indep"].Compatible {
		t.Fatalf("indep result: %+v", fm["indep"])
	}
	if fm["fresh"].Status != StatusNew || !fm["fresh"].Compatible || fm["fresh"].Baseline != "" {
		t.Fatalf("fresh result: %+v", fm["fresh"])
	}

	// 2. Explicit --base-policy with newly added SDK module must succeed.
	bpRep, err := Run(context.Background(), dir, candPol, Request{
		Base:        "v0.1.0",
		Version:     "v0.2.0",
		BasePolicy:  basePol,
		TrustSource: true,
		GoBinary:    goBin,
		APIDiff:     apiDiff,
		Jobs:        2,
	})
	if err != nil || byDir(bpRep)["fresh"].Status != StatusNew {
		t.Fatalf("explicit base-policy with new module: rep=%+v err=%v", bpRep, err)
	}

	// 3. --skip-pin-only skips depmod when root is also targeted.
	fastRep, err := Run(context.Background(), dir, candPol, Request{
		Base:        "v0.1.0",
		Version:     "v0.2.0",
		TrustSource: true,
		SkipPinOnly: true,
		GoBinary:    goBin,
		APIDiff:     apiDiff,
		Jobs:        2,
	})
	if err != nil {
		t.Fatalf("skip-pin-only failed: %v", err)
	}
	if fastRep.Scope != "frozen-public-go-api-native+skip-pin-only" {
		t.Fatalf("unexpected fast scope: %q", fastRep.Scope)
	}
	if byDir(fastRep)["depmod"].Status != StatusSkippedPinOnly {
		t.Fatalf("expected depmod skipped_pin_only, got %+v", byDir(fastRep)["depmod"])
	}

	// 4. Targeting only depmod with --skip-pin-only must NOT skip it because root is not targeted.
	singleRep, err := Run(context.Background(), dir, candPol, Request{
		Base:        "v0.1.0",
		Version:     "v0.2.0",
		Targets:     []string{"depmod"},
		TrustSource: true,
		SkipPinOnly: true,
		GoBinary:    goBin,
		APIDiff:     apiDiff,
	})
	if err != nil || len(singleRep.Results) != 1 || singleRep.Results[0].Status != StatusChecked {
		t.Fatalf("single target skip-pin-only: rep=%+v err=%v", singleRep, err)
	}

	// 5. Patch release rejects compatible addition on root AND propagates Compatible=false to skipped_pin_only depmod.
	patchRep, err := Run(context.Background(), dir, candPol, Request{
		Base:        "v0.1.0",
		Version:     "v0.1.1",
		TrustSource: true,
		SkipPinOnly: true,
		GoBinary:    goBin,
		APIDiff:     apiDiff,
		Jobs:        2,
	})
	if err == nil {
		t.Fatal("expected patch release to reject root API addition")
	}
	pm := byDir(patchRep)
	if pm["."].Compatible || pm["depmod"].Compatible || pm["depmod"].Status != StatusSkippedPinOnly {
		t.Fatalf("expected incompatibility propagation to skipped depmod, got root=%+v depmod=%+v", pm["."], pm["depmod"])
	}

	// 6. Concurrent worker error must preserve root-cause error rather than sibling context.Canceled.
	t.Setenv("FAKE_SLOW_MOD", "github.com/example/lib")
	t.Setenv("FAKE_FAIL_MOD", "github.com/example/lib/depmod")
	_, err = Run(context.Background(), dir, candPol, Request{
		Base:        "v0.1.0",
		Version:     "v0.2.0",
		TrustSource: true,
		GoBinary:    goBin,
		APIDiff:     apiDiff,
		Jobs:        2,
	})
	if err == nil || !strings.Contains(err.Error(), "depmod: candidate API load failed") {
		t.Fatalf("expected depmod root-cause error, got %v", err)
	}
}
