package plan

import (
	"encoding/json"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/fastabc/fastrelease/internal/inventory"
)

const base = "example.com/sdk"
const roles = `{"module":"example.com/sdk","roles":{".":"sdk","client":"sdk","db":"test","wire":"sdk"}}`

func fixture() inventory.Snapshot {
	return inventory.Snapshot{Commit: "test", Modules: []inventory.Module{
		{Dir: ".", Path: base},
		{Dir: "client", Path: base + "/client", Requires: map[string]string{base + "/wire": "v0.0.0"}},
		{Dir: "db", Path: base + "/db", Requires: map[string]string{base: "v0.0.0"}},
		{Dir: "wire", Path: base + "/wire"},
	}}
}

func TestLayers(t *testing.T) {
	got, err := Build(fixture(), []byte(roles), "v0.3.0-rc.1")
	if err != nil {
		t.Fatal(err)
	}
	want := [][]Target{{{".", "v0.3.0-rc.1", true}, {"wire", "wire/v0.3.0-rc.1", true}}, {{"client", "client/v0.3.0-rc.1", true}}}
	if !reflect.DeepEqual(got.Layers, want) || !reflect.DeepEqual(got.Excluded, []string{"db"}) ||
		got.Scope != "source-topology-only" || len(got.PolicySHA256) != 64 {
		t.Fatalf("%+v", got)
	}
}

func TestRefuseInvalidPlan(t *testing.T) {
	for _, v := range []string{"", "1.0.0", "v0.0.0", "v1.0", "v2.0.0", "v1.0.0+local", "v0.0.0-testrelease.g123", "v0.0.0-dryrun", "v1.0.1-api-check", "v0.0.0-20201201120000-123456789abc"} {
		if _, err := Build(fixture(), []byte(roles), v); err == nil {
			t.Errorf("accepted %s", v)
		}
	}
	for _, raw := range []string{`{}`, roles + "{}", `{"module":"example.com/sdk","extra":1}`, `{"module":"example.com/sdk","roles":{".":"sdk","client":"sdk","db":"test","typo":"sdk"}}`} {
		if _, err := Build(fixture(), []byte(raw), "v0.3.0"); err == nil {
			t.Errorf("accepted %s", raw)
		}
	}
	missing := fixture()
	missing.Modules[0].Unresolved = []string{base + "/missing"}
	if _, err := Build(missing, []byte(roles), "v0.3.0"); err == nil {
		t.Error("accepted missing nested module")
	}
	for _, dep := range []string{base + "/client", base + "/db"} {
		snap := fixture()
		snap.Modules[3].Requires = map[string]string{dep: "v0.0.0"}
		if _, err := Build(snap, []byte(roles), "v0.3.0"); err == nil {
			t.Errorf("invalid graph accepted: %s", dep)
		}
	}
}

// A synthetic staged SDK layout: two independent base modules, five dependent
// modules and two excluded test modules. Real project policies stay local.
const stagedPolicy = `{
  "module": "example.org/stack",
  "roles": {".": "sdk", "api/wire": "sdk", "coord/cache": "sdk", "hasher/kdf": "sdk",
    "pdp/server": "sdk", "sdk/client": "sdk", "store/sql": "sdk",
    "store/sql/internal/itest": "test", "store/sql/internal/lite": "test"},
  "fixtures": {".": "tools/testdata/root_test.go", "api/wire": "tools/testdata/wire_test.go",
    "coord/cache": "tools/testdata/cache_test.go", "hasher/kdf": "tools/testdata/kdf_test.go",
    "pdp/server": "tools/testdata/server_test.go", "sdk/client": "tools/testdata/client_test.go",
    "store/sql": "tools/testdata/sql_test.go"},
  "exact_dependencies": {"api/wire": [], "sdk/client": ["api/wire"]},
  "forbid_dependencies": {"pdp/server": ["sdk/client"]}
}`

func TestStagedExamplePolicy(t *testing.T) {
	data := []byte(stagedPolicy)
	root := "example.org/stack"
	wire := "api/wire"
	deps := map[string][]string{
		"coord/cache": {""}, "hasher/kdf": {""}, "store/sql": {""},
		"pdp/server": {"", wire}, "sdk/client": {wire},
	}
	var p policy
	if err := json.Unmarshal(data, &p); err != nil {
		t.Fatal(err)
	}
	s := inventory.Snapshot{Files: map[string]string{}}
	for _, name := range p.Fixtures {
		s.Files[name] = "fixture-oid"
	}
	for _, d := range []string{".", wire, "coord/cache", "hasher/kdf", "pdp/server", "sdk/client", "store/sql", "store/sql/internal/itest", "store/sql/internal/lite"} {
		m := inventory.Module{Dir: d, Path: path.Join(root, d), Requires: map[string]string{}}
		for _, dep := range deps[d] {
			m.Requires[path.Join(root, dep)] = "v0.2.0"
		}
		s.Modules = append(s.Modules, m)
	}
	got, err := Build(s, data, "v0.2.0")
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Layers) != 2 || len(got.Layers[0]) != 2 || len(got.Layers[1]) != 5 || len(got.Excluded) != 2 {
		t.Fatalf("wrong layers: %+v", got)
	}
}

func TestTagEventBatchingAndPolicyFields(t *testing.T) {
	// Root-last with tag_event_patterns=["v*"]: all satellites merge into one
	// quiet atomic batch; root triggers in its own batch.
	s := inventory.Snapshot{Commit: "test", Modules: []inventory.Module{
		{Dir: ".", Path: base},
		{Dir: "cmd/tool", Path: base + "/cmd/tool"},
	}}
	rolesMap := map[string]string{".": "sdk", "cmd/tool": "cli"}
	for _, d := range []string{"a", "b", "c", "d", "e"} {
		s.Modules = append(s.Modules, inventory.Module{Dir: d, Path: base + "/" + d, Requires: map[string]string{base: "v0.0.0"}})
		rolesMap[d] = "sdk"
	}
	mustJSON := func(v any) []byte {
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	rootLast := mustJSON(map[string]any{
		"module":             base,
		"roles":              rolesMap,
		"same_commit":        true,
		"release_order":      "root-last",
		"tag_event_patterns": []string{"v*"},
	})
	got, err := Build(s, rootLast, "v1.0.0")
	if err != nil {
		t.Fatal(err)
	}
	if len(got.ReleaseBatches) != 2 || len(got.ReleaseBatches[0]) != 6 || len(got.ReleaseBatches[1]) != 1 || got.ReleaseBatches[1][0].Dir != "." || !got.ReleaseBatches[1][0].Event {
		t.Fatalf("root-last batches: %+v", got.ReleaseBatches)
	}
	for _, row := range got.ReleaseBatches[0] {
		if row.Event {
			t.Fatalf("satellite unexpectedly marked event-triggering: %+v", row)
		}
	}

	// SDK-first with tag_event_patterns=["cmd/tool/v*"]: multi-layer SDKs merge
	// into one atomic batch, CLI follows separately, required_gates records gate.
	s.Modules = append(s.Modules, inventory.Module{Dir: "deep", Path: base + "/deep", Requires: map[string]string{base + "/a": "v0.0.0"}})
	rolesMap["deep"] = "sdk"
	sdkFirst := mustJSON(map[string]any{
		"module":             base,
		"roles":              rolesMap,
		"same_commit":        true,
		"release_order":      "sdk-first",
		"tag_event_patterns": []string{"cmd/tool/v*"},
	})
	got, err = Build(s, sdkFirst, "v1.0.0")
	if err != nil {
		t.Fatal(err)
	}
	if len(got.ReleaseBatches) != 2 || len(got.ReleaseBatches[0]) != 7 || len(got.ReleaseBatches[1]) != 1 || got.ReleaseBatches[1][0].Dir != "cmd/tool" || !got.ReleaseBatches[1][0].Event {
		t.Fatalf("sdk-first batches: %+v", got.ReleaseBatches)
	}
	if len(got.Gates) != 1 || got.Gates[0] != GateSDKBeforeCLI {
		t.Fatalf("expected SDK-before-CLI gate, got %+v", got.Gates)
	}

	// Even when neither SDK nor CLI triggers events, sdk-first must never merge
	// SDK and CLI across the phase boundary.
	allQuiet := mustJSON(map[string]any{
		"module":             base,
		"roles":              rolesMap,
		"same_commit":        true,
		"release_order":      "sdk-first",
		"tag_event_patterns": []string{"unrelated/*"},
	})
	got, err = Build(s, allQuiet, "v1.0.0")
	if err != nil {
		t.Fatal(err)
	}
	if len(got.ReleaseBatches) != 2 || len(got.ReleaseBatches[0]) != 7 || len(got.ReleaseBatches[1]) != 1 || got.ReleaseBatches[1][0].Dir != "cmd/tool" {
		t.Fatalf("phase boundary violated: %+v", got.ReleaseBatches)
	}

	// **/v* matches both root and nested tags, capping pushes at 3.
	allLoud := mustJSON(map[string]any{
		"module":             base,
		"roles":              rolesMap,
		"same_commit":        true,
		"release_order":      "sdk-first",
		"tag_event_patterns": []string{"**/v*"},
	})
	got, err = Build(s, allLoud, "v1.0.0")
	if err != nil {
		t.Fatal(err)
	}
	for _, b := range got.ReleaseBatches {
		if len(b) > 3 {
			t.Fatalf("event batch exceeded 3: %+v", b)
		}
	}

	// Reject invalid tag_event_patterns and build_only_targets.
	for _, bad := range []map[string]any{
		{"module": base, "roles": rolesMap, "tag_event_patterns": []string{}},
		{"module": base, "roles": rolesMap, "tag_event_patterns": []string{"v?"}},
		{"module": base, "roles": rolesMap, "tag_event_patterns": []string{"/v*"}},
		{"module": base, "roles": rolesMap, "tag_event_patterns": []string{"v*", "v*"}},
		{"module": base, "roles": rolesMap, "build_only_targets": []string{"cmd/tool"}},
		{"module": base, "roles": rolesMap, "partial_fixtures": true, "fixtures": map[string]string{".": "f.go"}, "build_only_targets": []string{"."}},
		{"module": base, "roles": rolesMap, "build_only_targets": []string{"a", "a"}},
	} {
		if _, err := parsePolicy(mustJSON(bad)); err == nil {
			t.Errorf("accepted invalid policy: %v", bad)
		}
	}
}

func TestParseTagAndResolveVersion(t *testing.T) {
	pol := []byte(`{"module":"example.org/lib","roles":{".":"sdk","child":"sdk","internal/test":"test"}}`)
	if dir, ver, err := ParseTag(pol, "v0.2.0"); err != nil || dir != "." || ver != "v0.2.0" {
		t.Fatalf("ParseTag root: %q %q %v", dir, ver, err)
	}
	if dir, ver, err := ParseTag(pol, "child/v0.2.0"); err != nil || dir != "child" || ver != "v0.2.0" {
		t.Fatalf("ParseTag child: %q %q %v", dir, ver, err)
	}
	for _, bad := range []string{"internal/test/v0.2.0", "unknown/v0.2.0", "v0.0.0-dryrun", "v0.2.0+meta"} {
		if _, _, err := ParseTag(pol, bad); err == nil {
			t.Errorf("ParseTag unexpectedly accepted %q", bad)
		}
	}

	dir := t.TempDir()
	git := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", dir, "-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false", "-c", "core.hooksPath=/dev/null"}, args...)...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	put := func(rel, body string) {
		t.Helper()
		full := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(body), 0644); err != nil {
			t.Fatal(err)
		}
	}
	git("init", "-q")
	put("go.mod", "module example.org/lib\n\ngo 1.25.0\n")
	put("child/go.mod", "module example.org/lib/child\n\ngo 1.25.0\n\nrequire example.org/lib v0.2.0\n")
	put("internal/test/go.mod", "module example.org/lib/internal/test\n\ngo 1.25.0\n\nrequire example.org/lib v0.0.0\nreplace example.org/lib => ../..\n")
	git("add", ".")
	git("commit", "-qm", "coordinated-unreleased")

	// Unreleased coordinated pin resolves to exact version (v0.2.0).
	if v, err := ResolveVersion(dir, "HEAD", pol, "auto"); err != nil || v != "v0.2.0" {
		t.Fatalf("unreleased coordinated auto: got %q err=%v", v, err)
	}
	// Explicit version passes through unchanged.
	if v, err := ResolveVersion(dir, "HEAD", pol, "v0.9.0"); err != nil || v != "v0.9.0" {
		t.Fatalf("explicit version: got %q err=%v", v, err)
	}
	// Tagging HEAD at v0.2.0 still resolves to v0.2.0.
	git("tag", "v0.2.0")
	if v, err := ResolveVersion(dir, "HEAD", pol, "auto"); err != nil || v != "v0.2.0" {
		t.Fatalf("current-commit tagged auto: got %q err=%v", v, err)
	}
	// Moving past v0.2.0 derives prospective v0.2.1-candidate.0.
	put("note.txt", "post-release edit\n")
	git("add", "note.txt")
	git("commit", "-qm", "post-release")
	if v, err := ResolveVersion(dir, "HEAD", pol, "auto"); err != nil || v != "v0.2.1-candidate.0" {
		t.Fatalf("post-release auto: got %q err=%v", v, err)
	}
	// Existing candidate tag increments suffix.
	git("tag", "v0.2.1-candidate.0")
	if v, err := ResolveVersion(dir, "HEAD", pol, "auto"); err != nil || v != "v0.2.1-candidate.1" {
		t.Fatalf("collision-avoided auto: got %q err=%v", v, err)
	}
	// Local replace in publishable SDK falls back to latest stable tag -> prospective version.
	put("child/go.mod", "module example.org/lib/child\n\ngo 1.25.0\n\nrequire example.org/lib v0.0.0\nreplace example.org/lib => ..\n")
	git("add", "child/go.mod")
	git("commit", "-qm", "dev-replace")
	if v, err := ResolveVersion(dir, "HEAD", pol, "auto"); err != nil || v != "v0.2.1-candidate.1" {
		t.Fatalf("dev-replace auto: got %q err=%v", v, err)
	}
	// /v2 module without tags derives v2.0.1-candidate.0.
	dir2 := t.TempDir()
	git2 := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", dir2, "-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false", "-c", "core.hooksPath=/dev/null"}, args...)...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	git2("init", "-q")
	if err := os.WriteFile(filepath.Join(dir2, "go.mod"), []byte("module example.org/lib/v2\n\ngo 1.25.0\n"), 0644); err != nil {
		t.Fatal(err)
	}
	git2("add", ".")
	git2("commit", "-qm", "v2")
	polV2 := []byte(`{"module":"example.org/lib/v2","roles":{".":"sdk"}}`)
	if v, err := ResolveVersion(dir2, "HEAD", polV2, "auto"); err != nil || v != "v2.0.1-candidate.0" {
		t.Fatalf("v2 auto: got %q err=%v", v, err)
	}
}
