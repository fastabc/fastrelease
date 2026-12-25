package releasecontrol

import (
	"encoding/base64"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/mod/sumdb/dirhash"
)

func testCohortSum(modPath, ver, modContent string) string {
	h, err := dirhash.Hash1([]string{"go.mod"}, func(string) (io.ReadCloser, error) {
		return io.NopCloser(strings.NewReader(modContent)), nil
	})
	if err != nil {
		panic(err)
	}
	z := "h1:" + base64.StdEncoding.EncodeToString(make([]byte, 32))
	return modPath + " " + ver + " " + z + "\n" + modPath + " " + ver + "/go.mod " + h + "\n"
}

func putJSON(t *testing.T, name string, value any) {
	t.Helper()
	b, e := json.Marshal(value)
	if e != nil {
		t.Fatal(e)
	}
	write(t, name, string(b))
}
func TestStageManifestSelection(t *testing.T) {
	f := newFixture(t)
	policy := filepath.Join(t.TempDir(), "policy")
	write(t, policy, `{"module":"github.com/example/kit","roles":{".":"sdk","a":"sdk","b":"cli"}}`)
	for _, v := range []struct{ d, dep string }{{"a", ""}, {"b", "/a"}} {
		write(t, filepath.Join(f.d, v.d, "go.mod"), "module github.com/example/kit/"+v.d+"\n\ngo 1.25.0\n\nrequire github.com/example/kit"+v.dep+" v0.0.1\n")
	}
	f.git("add", ".")
	f.git("commit", "-qm", "initial manifests")
	ss := []stageSpec{{Commit: f.git("rev-parse", "HEAD"), Targets: []string{"."}}}
	rootMod, err := os.ReadFile(filepath.Join(f.d, "go.mod"))
	if err != nil {
		t.Fatal(err)
	}
	upMod := map[string]string{"a": string(rootMod)}
	upPath := map[string]string{"a": "github.com/example/kit", "b": "github.com/example/kit/a"}
	for _, d := range []string{"a", "b"} {
		rel := d + "/go.mod"
		sumRel := d + "/go.sum"
		p := filepath.Join(f.d, rel)
		b, e := os.ReadFile(p)
		if e != nil {
			t.Fatal(e)
		}
		updated := strings.ReplaceAll(string(b), "v0.0.1", "v0.1.0")
		write(t, p, updated)
		if d == "a" {
			upMod["b"] = updated
		}
		write(t, filepath.Join(f.d, sumRel), testCohortSum(upPath[d], "v0.1.0", upMod[d]))
		f.git("add", rel, sumRel)
		f.git("commit", "-qm", "pin "+d)
		ss = append(ss, stageSpec{f.git("rev-parse", "HEAD"), []string{d}, []string{rel, sumRel}})
	}
	spec := filepath.Join(t.TempDir(), "stages.json")
	putJSON(t, spec, ss)
	o := options{repo: f.d, ref: ss[2].Commit, version: "v0.1.0", policy: policy, stages: spec}
	r, e := inspect("status", o)
	if e != nil {
		t.Fatal(e)
	}
	if len(r.Targets) != 3 || r.Targets[0].Commit != ss[0].Commit || r.Targets[1].Commit != ss[1].Commit || r.Targets[2].Commit != ss[2].Commit {
		t.Fatal(r)
	}
	ss[1].Targets = []string{"b"}
	ss[2].Targets = []string{"a"}
	putJSON(t, spec, ss)
	if _, e = inspect("tag", o); e == nil {
		t.Fatal("accepted downstream before upstream")
	}
	write(t, spec, `[{"commit":"x","commit":"y","targets":["."]}]`)
	if _, e = readStages(spec); e == nil {
		t.Fatal("duplicate key accepted")
	}
}

func TestReadyPinsCannotSkipEarlierUpstream(t *testing.T) {
	f := newFixture(t)
	for _, v := range []struct{ d, dep string }{{"a", ""}, {"b", "/a"}} {
		write(t, filepath.Join(f.d, v.d, "go.mod"), "module github.com/example/kit/"+v.d+"\n\ngo 1.25.0\n\nrequire github.com/example/kit"+v.dep+" v0.1.0\n")
	}
	f.git("add", ".")
	f.git("commit", "-qm", "all pins prepared")
	a := f.git("rev-parse", "HEAD")
	f.git("commit", "--allow-empty", "-qm", "another signed candidate")
	b := f.git("rev-parse", "HEAD")
	raw := `{"module":"github.com/example/kit","roles":{".":"sdk","a":"sdk","b":"sdk"}}`
	p := filepath.Join(t.TempDir(), "policy.json")
	write(t, p, raw)
	spec := filepath.Join(t.TempDir(), "stages.json")
	putJSON(t, spec, []stageSpec{{Commit: a, Targets: []string{".", "b"}}, {Commit: b, Targets: []string{"a"}}})
	if _, e := inspect("status", options{repo: f.d, ref: b, policy: p, version: "v0.1.0", stages: spec}); e == nil || !strings.Contains(e.Error(), "later upstream") {
		t.Fatalf("unexpected dependency order result: %v", e)
	}
}

func TestApprovedGoModDoesNotAuthorizeOtherChanges(t *testing.T) {
	f := newFixture(t)
	before := "module github.com/example/kit/a\n\ngo 1.25.0\n\nrequire (\n github.com/example/kit v0.0.1\n example.com/library v1.0.0\n)\n"
	write(t, filepath.Join(f.d, "a/go.mod"), before)
	f.git("add", ".")
	f.git("commit", "-qm", "upstream source")
	a := f.git("rev-parse", "HEAD")
	for _, content := range []string{
		strings.ReplaceAll(before, "go 1.25.0", "go 1.26.0"),
		strings.ReplaceAll(before, "example.com/library v1.0.0", "example.com/library v1.1.0"),
		before + "\nexclude example.com/library v1.2.0\n",
	} {
		write(t, filepath.Join(f.d, "a/go.mod"), content)
		f.git("add", ".")
		f.git("commit", "-qm", "unapproved declaration")
		b := f.git("rev-parse", "HEAD")
		if e := stage(f.d, a, b, []string{"a/go.mod"}); e == nil {
			t.Fatal("approved filename allowed arbitrary manifest change")
		}
	}
	write(t, filepath.Join(f.d, "a/go.mod"), strings.ReplaceAll(before, "github.com/example/kit v0.0.1", "github.com/example/kit v0.1.0"))
	f.git("add", ".")
	f.git("commit", "-qm", "approved pin")
	b := f.git("rev-parse", "HEAD")
	if e := stage(f.d, a, b, []string{"a/go.mod"}); e != nil {
		t.Fatal(e)
	}
}
