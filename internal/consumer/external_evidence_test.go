package consumer

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/fastabc/fastrelease/internal/plan"
	"golang.org/x/mod/module"
	"golang.org/x/mod/sumdb/dirhash"
	modzip "golang.org/x/mod/zip"
)

func evidenceTestHash(b byte) string {
	return "h1:" + base64.StdEncoding.EncodeToString([]byte(strings.Repeat(string(b), 32)))
}

func TestExternalEvidenceBindingAndScopes(t *testing.T) {
	bind := externalBinding{Commit: "abc", PolicySHA256: "policy", Version: "v0.1.0-candidate.0", Go: "go1.25.0", GOOS: "linux", GOARCH: "arm64", CGO: "0", Targets: []string{"."}, Closure: []plan.Evidence{{Dir: ".", Tag: "v0.1.0-candidate.0", Commit: "abc", Manifest: "manifest", Fixture: "fixture"}}}
	e := externalEvidence{Schema: 1, Scope: "public-sumdb-external-consumer-evidence", Binding: bind, Entries: []externalEntry{
		{Target: ".", Path: "example.org/dep", Version: "v1.0.0", Hash: evidenceTestHash('a')},
		{Target: ".", Path: "example.org/dep", Version: "v1.0.0/go.mod", Hash: evidenceTestHash('b')},
	}}
	data, err := evidenceBytes(e)
	if err != nil {
		t.Fatal(err)
	}
	decode := func(b []byte, sum string, want externalBinding) (map[string]externalLedgers, error) {
		return decodeExternalEvidence(b, sum, want, "example.net/repo", "example.org/private")
	}
	l, err := decode(data, evidenceDigest(data), bind)
	if err != nil {
		t.Fatal(err)
	}
	if len(l["."].fixture) != 1 || len(l["."].metadata) != 1 || l["."].metadata["example.org/dep v1.0.0/go.mod"] != evidenceTestHash('b') {
		t.Fatalf("wrong phase ledgers: %+v", l)
	}
	if _, err = decode(data, strings.Repeat("0", 64), bind); err == nil {
		t.Fatal("accepted wrong digest")
	}
	for _, change := range []func(*externalBinding){
		func(b *externalBinding) { b.Commit = "different" }, func(b *externalBinding) { b.PolicySHA256 = "different" }, func(b *externalBinding) { b.Version = "v0.1.1" },
		func(b *externalBinding) { b.Go = "go1.27.5" }, func(b *externalBinding) { b.GOARCH = "amd64" }, func(b *externalBinding) { b.GOOS = "darwin" }, func(b *externalBinding) { b.CGO = "1" },
		func(b *externalBinding) { b.Targets = []string{"other"} }, func(b *externalBinding) { b.Closure = slices.Clone(b.Closure); b.Closure[0].Fixture = "changed" },
	} {
		w := bind
		change(&w)
		if _, err = decode(data, evidenceDigest(data), w); err == nil {
			t.Fatal("accepted changed binding")
		}
	}
	for _, change := range []func(*externalEvidence){
		func(e *externalEvidence) { e.Entries[0].Path = "example.net/repo" },
		func(e *externalEvidence) { e.Entries[0].Path = "example.net/repo/sub" },
		func(e *externalEvidence) { e.Entries[0].Path = "example.org/private/sub" },
		func(e *externalEvidence) { e.Entries[0].Version = "v1.0.0/latest" },
		func(e *externalEvidence) { e.Entries[0].Hash = "h1:bad" },
		func(e *externalEvidence) { e.Entries[0].Target = "other" },
		func(e *externalEvidence) { e.Entries = append(e.Entries, e.Entries[1]) },
		func(e *externalEvidence) { e.Entries[0], e.Entries[1] = e.Entries[1], e.Entries[0] },
	} {
		bad := e
		bad.Entries = slices.Clone(e.Entries)
		change(&bad)
		b, err := evidenceBytes(bad)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = decode(b, evidenceDigest(b), bind); err == nil {
			t.Fatalf("accepted malformed evidence %+v", bad)
		}
	}
	for _, b := range [][]byte{append([]byte(" "), data...), []byte(strings.Replace(string(data), `"schema":1`, `"schema":1,"schema":1`, 1)), []byte(strings.Replace(string(data), `"schema":1`, `"schema":1,"unknown":true`, 1))} {
		if _, err = decode(b, evidenceDigest(b), bind); err == nil {
			t.Fatal("accepted noncanonical or unknown JSON")
		}
	}
	if err = mergeExternal(ledger{"example.org/dep v1.0.0/go.mod": evidenceTestHash('c')}, l["."].metadata); err == nil {
		t.Fatal("tracked checksum conflict accepted")
	}
	if err = mergeExternal(ledger{"example.org/dep v1.0.0/go.mod": evidenceTestHash('b')}, l["."].metadata); err != nil {
		t.Fatal(err)
	}
}

func TestExternalEvidenceDiscoveryExactVersions(t *testing.T) {
	cache := t.TempDir()
	for _, m := range []module.Version{{Path: "example.org/Upper", Version: "v1.0.0"}, {Path: "example.org/Upper", Version: "v1.1.0"}, {Path: "example.net/sdk/sub", Version: "v1.0.0"}} {
		p, _ := module.EscapePath(m.Path)
		v, _ := module.EscapeVersion(m.Version)
		if err := write(filepath.Join(cache, "cache", "download", filepath.FromSlash(p), "@v", v+".mod"), []byte("module "+m.Path)); err != nil {
			t.Fatal(err)
		}
	}
	got, err := discoveredMetadata(cache, "example.net/sdk")
	if err != nil || len(got) != 2 || got[0].Version != "v1.0.0" || got[1].Version != "v1.1.0" {
		t.Fatalf("%+v %v", got, err)
	}
	s := sandbox{private: "example.org/private,github.com/example/PrivateRepo"}
	for _, p := range []string{"example.org/private/sub", "example.net/sdk/sub", "github.com/EXAMPLE/privaterepo/pkg"} {
		if _, err := s.publicEvidenceDownload(context.Background(), cache, cache, "example.net/sdk", p, "v1.0.0"); err == nil || !strings.Contains(err.Error(), "private or same-repository") {
			t.Fatal(err)
		}
	}
	for p, v := range map[string]string{"example.org/sdk": "v0.0.0", "example.org/sdk/v2": "v2.0.0", "gopkg.in/yaml.v3": "v3.0.0"} {
		if got := prefetchPlaceholder(p); got != v || module.Check(p, got) != nil {
			t.Fatalf("%s: %s", p, got)
		}
	}
}

// A real, zero-dependency candidate follows the production prefetch and
// verification entrypoints without touching a remote service.
func TestExternalEvidenceEntryPoints(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	t.Setenv("GOMODCACHE", t.TempDir())
	t.Setenv("GOPROXY", "off")
	git := func(a ...string) {
		t.Helper()
		c := exec.Command("git", append([]string{"-C", dir}, a...)...)
		c.Env = append(os.Environ(), "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL="+os.DevNull, "GIT_AUTHOR_NAME=Fixture", "GIT_AUTHOR_EMAIL=fixture@example.test", "GIT_COMMITTER_NAME=Fixture", "GIT_COMMITTER_EMAIL=fixture@example.test")
		if b, e := c.CombinedOutput(); e != nil {
			t.Fatalf("%s: %v", b, e)
		}
	}
	git("init", "-q")
	for name, data := range map[string]string{
		"go.mod":                 "module example.net/sdk/v2\n\ngo " + strings.TrimPrefix(runtime.Version(), "go") + "\n",
		"sdk.go":                 "package sdk\nconst Value=42\n",
		"tools/testdata/gate.go": "package gate_test\nimport(\"testing\";\"example.net/sdk/v2\")\nfunc TestX(t *testing.T){if sdk.Value!=42 {t.Fatal()}}\n",
	} {
		if err := write(filepath.Join(dir, name), []byte(data)); err != nil {
			t.Fatal(err)
		}
	}
	git("add", ".")
	git("commit", "-qm", "fixture")
	pol := []byte(`{"module":"example.net/sdk/v2","roles":{".":"sdk"},"fixtures":{".":"tools/testdata/gate.go"}}`)
	bin := filepath.Join(runtime.GOROOT(), "bin", "go")
	if runtime.GOOS == "windows" {
		bin += ".exe"
	}
	outPath := filepath.Join(t.TempDir(), "evidence.json")
	const ver = "v2.0.0-candidate.0"
	pre, err := Prefetch(ctx, dir, pol, PrefetchRequest{Version: ver, EvidenceOut: outPath, Network: true, GoBinary: bin})
	if err != nil || len(pre.EvidenceSHA256) != 64 {
		t.Fatalf("prefetch %+v %v", pre, err)
	}
	data, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatal(err)
	}
	if evidenceDigest(data) != pre.EvidenceSHA256 {
		t.Fatal("wrong digest")
	}
	if err := writeExternalEvidence(outPath, []byte("overwrite")); err == nil {
		t.Fatal("existing evidence overwritten")
	}
	req := Request{Version: ver, TrustFixtures: true, Evidence: data, EvidenceSHA256: pre.EvidenceSHA256, GoBinary: bin}
	rep, err := Run(ctx, dir, pol, req)
	if err != nil || rep.EvidenceSHA256 != pre.EvidenceSHA256 || len(rep.Targets) != 1 || rep.Targets[0].Tests != 1 {
		t.Fatalf("candidate %+v %v", rep, err)
	}
	var extra externalEvidence
	if err = json.Unmarshal(data, &extra); err != nil {
		t.Fatal(err)
	}
	extra.Entries = append(extra.Entries, externalEntry{Target: ".", Path: "example.org/unused", Version: "v1.0.0", Hash: evidenceTestHash('a')})
	b, err := evidenceBytes(extra)
	if err != nil {
		t.Fatal(err)
	}
	req.Evidence, req.EvidenceSHA256 = b, evidenceDigest(b)
	if _, err = Run(ctx, dir, pol, req); err == nil || !strings.Contains(err.Error(), "unused fixture archive evidence") {
		t.Fatalf("unused ZIP evidence accepted: %v", err)
	}
	req.Evidence, req.EvidenceSHA256 = data, pre.EvidenceSHA256
	req.Version = "v2.0.1-candidate.0"
	if _, err = Run(ctx, dir, pol, req); err == nil || !strings.Contains(err.Error(), "binding mismatch") {
		t.Fatal(err)
	}
	if _, err = os.Stat(filepath.Join(dir, "go.sum")); !os.IsNotExist(err) {
		t.Fatal("source go.sum changed")
	}
}

// Optional real published replay. The caller explicitly supplies repository,
// reviewed policy, exact version and public-network opt-in; ordinary CI
// remains synthetic and offline.
func TestPublicExternalEvidenceReplay(t *testing.T) {
	repo, policy, version := os.Getenv("FASTRELEASE_EVIDENCE_REPLAY_REPO"), os.Getenv("FASTRELEASE_EVIDENCE_REPLAY_POLICY"), os.Getenv("FASTRELEASE_EVIDENCE_REPLAY_VERSION")
	if repo == "" || policy == "" || version == "" || os.Getenv("FASTRELEASE_EVIDENCE_REPLAY_NETWORK") != "1" {
		t.Skip("explicit reviewed public replay required")
	}
	raw, err := os.ReadFile(policy)
	if err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(t.TempDir(), "evidence.json")
	ref := "refs/tags/" + version
	bin := filepath.Join(runtime.GOROOT(), "bin", "go")
	if runtime.GOOS == "windows" {
		bin += ".exe"
	}
	pre, err := Prefetch(context.Background(), repo, raw, PrefetchRequest{Ref: ref, Version: version, EvidenceOut: out, Network: true, Targets: []string{"."}, GoBinary: bin})
	if err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	r, err := Run(context.Background(), repo, raw, Request{Version: version, Published: true, Network: true, TrustFixtures: true, Targets: []string{"."}, GoBinary: bin, Evidence: b, EvidenceSHA256: pre.EvidenceSHA256})
	if err != nil {
		t.Fatal(err)
	}
	if r.EvidenceSHA256 != pre.EvidenceSHA256 || len(r.Targets) != 1 || r.Targets[0].Directory != "." || r.Targets[0].Tests == 0 || !strings.HasPrefix(r.Scope, "public-proxy-sumdb-and-direct-origin") {
		t.Fatalf("published evidence %+v", r)
	}
	t.Logf("published evidence: %s, commit %s, %d fixture tests, %d discovery modules", r.Targets[0].Version, r.Targets[0].Commit, r.Targets[0].Tests, pre.Modules)
}

// Supplemental evidence cannot repair a missing source dependency checksum.
// Create an offline module in the temporary file proxy; its h1 values are
// authentic for those synthetic bytes, not asserted to be public artifacts.
func TestExternalEvidenceDoesNotWeakenSourceTidy(t *testing.T) {
	ctx := context.Background()
	dir, cache := t.TempDir(), t.TempDir()
	t.Setenv("GOMODCACHE", cache)
	t.Setenv("GOPROXY", "off")
	bin := filepath.Join(runtime.GOROOT(), "bin", "go")
	if runtime.GOOS == "windows" {
		bin += ".exe"
	}
	verGo := strings.TrimPrefix(runtime.Version(), "go")
	dep, depVer := "example.org/dep", "v1.0.0"
	depSrc := t.TempDir()
	mf := []byte("module " + dep + "\n\ngo " + verGo + "\n")
	if err := write(filepath.Join(depSrc, "go.mod"), mf); err != nil {
		t.Fatal(err)
	}
	if err := write(filepath.Join(depSrc, "dep.go"), []byte("package dep\nconst Value=42\n")); err != nil {
		t.Fatal(err)
	}
	stem, err := proxyStem(filepath.Join(cache, "cache", "download"), dep, depVer)
	if err != nil {
		t.Fatal(err)
	}
	if err = write(stem+".mod", mf); err != nil {
		t.Fatal(err)
	}
	if err = write(stem+".info", []byte(`{"Version":"v1.0.0","Time":"2000-01-01T00:00:00Z"}`)); err != nil {
		t.Fatal(err)
	}
	z, err := os.Create(stem + ".zip")
	if err != nil {
		t.Fatal(err)
	}
	err = modzip.CreateFromDir(z, module.Version{Path: dep, Version: depVer}, depSrc)
	ce := z.Close()
	if err != nil || ce != nil {
		t.Fatalf("zip %v %v", err, ce)
	}
	h, err := dirhash.HashZip(stem+".zip", dirhash.Hash1)
	if err != nil {
		t.Fatal(err)
	}
	// Use the Go mod-only canonical h1, not the entire directory.
	modOnly := t.TempDir()
	if err = write(filepath.Join(modOnly, "go.mod"), mf); err != nil {
		t.Fatal(err)
	}
	mh, err := dirhash.HashDir(modOnly, "", dirhash.Hash1)
	if err != nil {
		t.Fatal(err)
	}
	git := func(a ...string) {
		t.Helper()
		c := exec.Command("git", append([]string{"-C", dir}, a...)...)
		c.Env = append(os.Environ(), "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL="+os.DevNull, "GIT_AUTHOR_NAME=Fixture", "GIT_AUTHOR_EMAIL=fixture@example.test", "GIT_COMMITTER_NAME=Fixture", "GIT_COMMITTER_EMAIL=fixture@example.test")
		if b, e := c.CombinedOutput(); e != nil {
			t.Fatalf("%s: %v", b, e)
		}
	}
	git("init", "-q")
	for name, data := range map[string]string{
		"go.mod":                 "module example.net/sdk\n\ngo " + verGo + "\n\nrequire " + dep + " " + depVer + "\n",
		"sdk.go":                 "package sdk\nimport \"example.org/dep\"\nconst Value=dep.Value\n",
		"tools/testdata/gate.go": "package gate_test\nimport(\"testing\";\"example.net/sdk\")\nfunc TestX(t *testing.T){if sdk.Value!=42 {t.Fatal()}}\n",
	} {
		if err = write(filepath.Join(dir, name), []byte(data)); err != nil {
			t.Fatal(err)
		}
	}
	git("add", ".")
	git("commit", "-qm", "missing production checksum")
	pol := []byte(`{"module":"example.net/sdk","roles":{".":"sdk"},"fixtures":{".":"tools/testdata/gate.go"}}`)
	s, err := newSandbox(ctx, t.TempDir(), bin)
	if err != nil {
		t.Fatal(err)
	}
	checked, err := plan.Check(dir, pol, plan.Request{Version: "v0.1.0", Targets: []string{"."}})
	if err != nil {
		t.Fatal(err)
	}
	bind, err := s.evidenceBinding(ctx, checked)
	if err != nil {
		t.Fatal(err)
	}
	e := externalEvidence{Schema: 1, Scope: "public-sumdb-external-consumer-evidence", Binding: bind, Entries: []externalEntry{{Target: ".", Path: dep, Version: depVer, Hash: h}, {Target: ".", Path: dep, Version: depVer + "/go.mod", Hash: mh}}}
	data, err := evidenceBytes(e)
	if err != nil {
		t.Fatal(err)
	}
	req := Request{Version: "v0.1.0", TrustFixtures: true, GoBinary: bin, Evidence: data, EvidenceSHA256: evidenceDigest(data)}
	if _, err = Run(ctx, dir, pol, req); err == nil {
		t.Fatal("fixture archive evidence licensed an unpinned source dependency")
	}
	// Now a real source archive checksum but a missing required mod checksum:
	// metadata may be used while resolving, but the final source tidy still
	// requires its authentic checksum in the module's own frozen go.sum.
	if err = write(filepath.Join(dir, "go.sum"), []byte(dep+" "+depVer+" "+h+"\n")); err != nil {
		t.Fatal(err)
	}
	git("add", "go.sum")
	git("commit", "-qm", "zip only")
	checked, err = plan.Check(dir, pol, plan.Request{Version: "v0.1.0", Targets: []string{"."}})
	if err != nil {
		t.Fatal(err)
	}
	e.Binding, err = s.evidenceBinding(ctx, checked)
	if err != nil {
		t.Fatal(err)
	}
	e.Entries = e.Entries[1:]
	data, err = evidenceBytes(e)
	if err != nil {
		t.Fatal(err)
	}
	req.Evidence, req.EvidenceSHA256 = data, evidenceDigest(data)
	if _, err = Run(ctx, dir, pol, req); err == nil || !strings.Contains(err.Error(), "missing or differing tracked external checksum") {
		t.Fatalf("missing production metadata was not rejected by tidy: %v", err)
	}
	// With both real source hashes committed, canonical evidence can be empty.
	if err = write(filepath.Join(dir, "go.sum"), []byte(dep+" "+depVer+" "+h+"\n"+dep+" "+depVer+"/go.mod "+mh+"\n")); err != nil {
		t.Fatal(err)
	}
	git("add", "go.sum")
	git("commit", "-qm", "complete source checksums")
	checked, err = plan.Check(dir, pol, plan.Request{Version: "v0.1.0", Targets: []string{"."}})
	if err != nil {
		t.Fatal(err)
	}
	e.Binding, err = s.evidenceBinding(ctx, checked)
	if err != nil {
		t.Fatal(err)
	}
	e.Entries = []externalEntry{}
	data, err = evidenceBytes(e)
	if err != nil {
		t.Fatal(err)
	}
	req.Evidence, req.EvidenceSHA256 = data, evidenceDigest(data)
	report, err := Run(ctx, dir, pol, req)
	if err != nil || len(report.Targets) != 1 || report.Targets[0].Tests != 1 {
		t.Fatalf("complete source failed %+v %v", report, err)
	}
}
