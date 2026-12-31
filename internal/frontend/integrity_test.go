package frontend

import (
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestExternalArtifactIntegrity(t *testing.T) {
	d, cfg, m := fixture(t)
	s := strings.ReplaceAll(m["p/ui/package.json"], "workspace:*", "1.0.0")
	packed := archive(t, s, "", "")
	a, e := Tarball(d, "HEAD", cfg, "@demo/ui", packed)
	if e != nil {
		t.Fatal(e)
	}
	// Unchecked reports may measure bytes but must not claim an external match.
	assertEvidence := func(a Artifact, want string) {
		t.Helper()
		raw, e := json.Marshal(a)
		if e != nil {
			t.Fatal(e)
		}
		var evidence map[string]any
		if e = json.Unmarshal(raw, &evidence); e != nil {
			t.Fatal(e)
		}
		if want == "" {
			if _, exists := evidence["integrity_matched"]; exists {
				t.Fatal("unchecked report claimed match")
			}
			if _, exists := evidence["expected_integrity"]; exists {
				t.Fatal("unchecked report claimed expectation")
			}
			return
		}
		if evidence["integrity_matched"] != true || evidence["expected_integrity"] != want {
			t.Fatal("expected digest match not included in report")
		}
	}
	assertEvidence(a, "")
	raw, e := os.ReadFile(packed)
	if e != nil {
		t.Fatal(e)
	}
	sum := sha512.Sum512(raw)
	lock := "sha512-" + base64.StdEncoding.EncodeToString(sum[:])
	if e = a.CheckIntegrity(lock); e != nil {
		t.Fatal(e)
	}
	assertEvidence(a, lock)
	if e = a.CheckIntegrity(a.SHA256); e != nil {
		t.Fatal(e)
	}
	assertEvidence(a, a.SHA256)
	for _, v := range []string{"sha512-" + strings.Repeat("x", 88), strings.Repeat("0", 64), "", "sha512-", "junk"} {
		if a.CheckIntegrity(v) == nil {
			t.Fatalf("invalid expected integrity accepted: %s", v)
		}
		assertEvidence(a, "")
	}
	out := t.TempDir()
	put(t, out, "entry.js.gz", gz(t, []byte(entry)))
	put(t, out, "chunks/bridge.js.gz", gz(t, []byte(guard)))
	b, e := Dynamic(d, "HEAD", cfg, "@demo/ui", out)
	if e != nil {
		t.Fatal(e)
	}
	assertEvidence(b, "")
	if e = b.CheckIntegrity(b.SHA256); e != nil {
		t.Fatal(e)
	}
	assertEvidence(b, b.SHA256)
	if e = b.CheckIntegrity(lock); e == nil {
		t.Fatal("npm lock accepted for dynamic assets")
	}
	assertEvidence(b, "")
	put(t, out, "extra.css.gz", gz(t, []byte("/* extra */")))
	extra, e := Dynamic(d, "HEAD", cfg, "@demo/ui", out)
	if e != nil {
		t.Fatal(e)
	}
	if extra.CheckIntegrity(b.SHA256) == nil {
		t.Fatal("extra otherwise well-formed asset accepted against locked file set")
	}
	os.Remove(filepath.Join(out, "extra.css.gz"))
	put(t, out, "entry.js.gz", gz(t, []byte(entry+";/* changed */")))
	changed, e := Dynamic(d, "HEAD", cfg, "@demo/ui", out)
	if e != nil {
		t.Fatal(e)
	}
	if changed.CheckIntegrity(b.SHA256) == nil {
		t.Fatal("altered bytes passed independent lock")
	}
}
