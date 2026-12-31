package apicheck

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"github.com/fastabc/fastrelease/internal/plan"
	"strings"
	"testing"
)

func TestAcceptOnlyExactReviewedDiff(t *testing.T) {
	oid := strings.Repeat("a", 40)
	digest := strings.Repeat("d", 64)
	r := Report{PolicySHA256: digest, BasePolicySHA256: digest, CandidateClosureSHA256: digest, BaselineClosureSHA256: digest, Go: "go1.26.0", Scope: "frozen-public-go-api-native", Tool: toolModule + "/cmd/apidiff@" + ToolVersion, GOOS: "darwin", GOARCH: "arm64", PolicyBlob: oid, Base: "v0.3.7", Version: "v0.4.0", Results: []Result{
		{Dir: ".", Module: "example.org/sdk", Baseline: oid, Candidate: strings.Repeat("b", 40), BaseVersion: "v0.3.7", CandidateVersion: "v0.4.0", Status: "checked", Changes: "Incompatible changes:\n- Removed", Compatible: false},
		{Dir: "wire", Module: "example.org/sdk/wire", Baseline: oid, Candidate: strings.Repeat("b", 40), BaseVersion: "v0.3.7", CandidateVersion: "v0.4.0", Status: "unchanged", Compatible: true},
	}}
	raw, e := json.MarshalIndent(r, "", "  ")
	if e != nil {
		t.Fatal(e)
	}
	sha := func(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }
	got, e := AcceptReview(r, ErrCompatibility, raw, sha(raw))
	if e != nil || got.Results[0].Compatible || got.ReviewedSHA256 != sha(raw) {
		t.Fatalf("%+v %v", got, e)
	}
	// A failed source loader cannot be waived even with the exact review.
	if _, e = AcceptReview(r, errors.New("source failure"), raw, sha(raw)); e == nil {
		t.Fatal("noncompat failure waived")
	}
	for _, change := range []func(*Report){
		func(m *Report) { m.Results[0].Changes += "\n- Extra" },
		func(m *Report) { m.Results = m.Results[:1] },
		func(m *Report) { m.Results[0].Changes = "" },
		func(m *Report) { m.Results[0].Candidate = strings.Repeat("c", 40) },
		func(m *Report) { m.Scope += "+skip-pin-only" },
		func(m *Report) { m.PolicyBlob = strings.Repeat("c", 40) },
		func(m *Report) { m.BasePolicySHA256 = strings.Repeat("c", 64) },
		func(m *Report) { m.Go = "go1.27.0" },
		func(m *Report) { m.CandidateClosureSHA256 = strings.Repeat("c", 64) },
		func(m *Report) { m.BaselineClosureSHA256 = strings.Repeat("c", 64) },
	} {
		bad := r
		bad.Results = append([]Result{}, r.Results...)
		change(&bad)
		if _, e = AcceptReview(bad, ErrCompatibility, raw, sha(raw)); e == nil {
			t.Fatal("review accepted a different report")
		}
	}
	if _, e = AcceptReview(r, ErrCompatibility, raw, strings.Repeat("0", 64)); e == nil {
		t.Fatal("digest mismatch accepted")
	}
}

func TestClosureFingerprintBindsUnselectedPredecessor(t *testing.T) {
	r := plan.Report{Commit: strings.Repeat("a", 40), Version: "v0.4.0", PolicySHA256: strings.Repeat("a", 64), Targets: []string{"child"}, Checked: []plan.Evidence{
		{Dir: ".", Commit: strings.Repeat("b", 40), Tag: "v0.4.0"},
		{Dir: "child", Commit: strings.Repeat("a", 40), Tag: "child/v0.4.0"},
	}}
	want, e := closureFingerprint(r)
	if e != nil {
		t.Fatal(e)
	}
	r.Checked[0], r.Checked[1] = r.Checked[1], r.Checked[0]
	if h, e := closureFingerprint(r); e != nil || h != want {
		t.Fatal("traversal order changed closure identity")
	}
	r.Checked[1].Commit = strings.Repeat("c", 40)
	if h, e := closureFingerprint(r); e != nil || h == want {
		t.Fatal("changed unselected predecessor escaped closure digest")
	}
}
