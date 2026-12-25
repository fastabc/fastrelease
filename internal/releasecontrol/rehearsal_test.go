package releasecontrol

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func TestLocalApplyRehearsal(t *testing.T) {
	if _, e := exec.LookPath("ssh-keygen"); e != nil {
		t.Skip("OpenSSH unavailable")
	}
	var b bytes.Buffer
	if e := Run([]string{"rehearse", "--apply-local-fixture", "--repo", "/some/real/repo"}, &b, &b); e == nil {
		t.Fatal("rehearsal accepted an external checkout")
	}
	if e := Run([]string{"rehearse", "--apply-local-fixture"}, &b, &b); e != nil {
		t.Fatal(e)
	}
	var r rehearsalResult
	if e := json.Unmarshal(b.Bytes(), &r); e != nil {
		t.Fatal(e)
	}
	if !r.SignedCommit || r.SignedTags != 7 || r.MatchingRemoteTags != 7 || r.RecoveryReused != 7 || !r.ConflictRejected || len(r.Batches) != 3 || len(r.Batches[0]) != 2 || len(r.Batches[1]) != 3 || len(r.Batches[2]) != 2 {
		t.Fatalf("%+v", r)
	}
}
func TestLocalApplyAuthorizationAndRace(t *testing.T) {
	if _, e := exec.LookPath("ssh-keygen"); e != nil {
		t.Skip("OpenSSH unavailable")
	}
	r, e := initRehearsal()
	if e != nil {
		t.Fatal(e)
	}
	defer os.RemoveAll(r.root)
	if _, e = r.preview("tag", r.tags); e == nil {
		t.Fatal("oversized batch")
	}
	if _, e = r.preview("tag", []string{"v9.9.9"}); e == nil {
		t.Fatal("foreign tag")
	}
	p, e := r.preview("tag", r.tags[:2])
	if e != nil {
		t.Fatal(e)
	}
	if _, e = r.apply(p, p.digest(), false); e == nil {
		t.Fatal("missing gate accepted")
	}
	wrong := p
	wrong.Tags = []string{r.tags[0]}
	if _, e = r.apply(wrong, p.digest(), true); e == nil {
		t.Fatal("altered scope accepted")
	}
	for _, tag := range p.Tags {
		if local(r.work, tag).state != "absent" {
			t.Fatal("invalid apply touched tag")
		}
	}
	write(t, filepath.Join(r.work, "unexpected"), "dirty")
	if _, e = r.apply(p, p.digest(), true); e == nil {
		t.Fatal("dirty tree accepted")
	}
	if e = os.Remove(filepath.Join(r.work, "unexpected")); e != nil {
		t.Fatal(e)
	}
	if _, e = r.apply(p, p.digest(), true); e != nil {
		t.Fatal(e)
	}
	if _, e = r.apply(p, p.digest(), true); e != nil {
		t.Fatal(e)
	}
	push, e := r.preview("push", p.Tags)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = r.git("tag", "-fs", "-m", "changed candidate", "--", p.Tags[1], r.sha); e != nil {
		t.Fatal(e)
	}
	if _, e = r.apply(push, push.digest(), true); e == nil {
		t.Fatal("changed exact tag object accepted")
	}
	m, e := readRefs(r.bare, p.Tags, true)
	if e != nil {
		t.Fatal(e)
	}
	for _, tag := range p.Tags {
		if m[tag].state != "absent" {
			t.Fatal("drift caused partial push")
		}
	}
}

func TestLocalApplyQuietAtomicBatch(t *testing.T) {
	if _, e := exec.LookPath("ssh-keygen"); e != nil {
		t.Skip("OpenSSH unavailable")
	}
	r, e := initRehearsal()
	if e != nil {
		t.Fatal(e)
	}
	defer os.RemoveAll(r.root)
	// Only root v0.1.0 triggers a workflow; the six satellites are quiet.
	r.eventTags = map[string]bool{"v0.1.0": true}
	quiet := r.tags[1:] // 6 tags > 3
	// Mixing an event tag into a >3 batch must still be rejected.
	if _, e = r.preview("tag", append([]string{"v0.1.0"}, quiet[:3]...)); e == nil {
		t.Fatal("accepted >3 batch containing an event-triggering tag")
	}
	// Tagging and atomically pushing all 6 quiet tags in one push succeeds.
	tp, e := r.preview("tag", quiet)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = r.apply(tp, tp.digest(), true); e != nil {
		t.Fatal(e)
	}
	pp, e := r.preview("push", quiet)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = r.apply(pp, pp.digest(), true); e != nil {
		t.Fatal(e)
	}
	// Event-triggering root tag follows in its own batch.
	rt, e := r.preview("tag", []string{"v0.1.0"})
	if e != nil {
		t.Fatal(e)
	}
	if _, e = r.apply(rt, rt.digest(), true); e != nil {
		t.Fatal(e)
	}
	rp, e := r.preview("push", []string{"v0.1.0"})
	if e != nil {
		t.Fatal(e)
	}
	if _, e = r.apply(rp, rp.digest(), true); e != nil {
		t.Fatal(e)
	}
	m, e := readRefs(r.bare, r.tags, true)
	if e != nil {
		t.Fatal(e)
	}
	for _, tag := range r.tags {
		if m[tag].state != "present" || m[tag].commit != r.sha {
			t.Fatalf("missing remote tag %s: %+v", tag, m[tag])
		}
	}
}
