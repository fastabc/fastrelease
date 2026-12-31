package evidence

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

func TestCollectNeverInventsAttestations(t *testing.T) {
	p, b := sample()
	p.Lanes = p.Lanes[:1]
	r := b.Runs[0]
	for _, conclusion := range []string{"success", "cancelled", "failure", ""} {
		get := func(_ context.Context, endpoint string, dst any) error {
			switch v := dst.(type) {
			case *remoteRun:
				*v = remoteRun{r.ID, ghRepo{r.Repository}, ghRepo{r.HeadRepository}, r.Workflow, r.HeadSHA, "main", r.Event, r.Attempt, r.Status, conclusion}
			case *remotePage:
				j := r.Jobs[0]
				one := 1
				*v = remotePage{Total: &one, Jobs: []remoteJob{{ID: j.ID, RunID: r.ID, Attempt: r.Attempt, HeadSHA: r.HeadSHA, Name: j.Name, Status: j.Status, Conclusion: conclusion, Steps: j.Steps, RunnerID: json.RawMessage("null"), RunnerName: json.RawMessage("null")}}}
			default:
				t.Fatalf("unexpected GET: %s", endpoint)
			}
			return nil
		}
		v, err := collectGitHub(context.Background(), p, get)
		if err != nil {
			t.Fatal(err)
		}
		j := v.Runs[0].Jobs[0]
		if j.Checkouts != nil || j.Tests != nil || v.Runs[0].RefProof != refShort || v.Runs[0].RefAttestation != nil || j.RunnerAssignment != "unassigned" || v.Runs[0].Conclusion != conclusion {
			t.Fatalf("incorrect observation: %+v", v)
		}
		if _, err := Verify(p, v); err == nil {
			t.Fatal("metadata-only evidence unexpectedly passed")
		}
	}
	if got := assignment(remoteJob{}); got != "unknown" {
		t.Fatalf("missing runner fields: %s", got)
	}
	if got := assignment(remoteJob{RunnerID: json.RawMessage("0"), RunnerName: json.RawMessage(`"runner"`)}); got != "assigned" {
		t.Fatalf("runner classification: %s", got)
	}
}

func TestLiveMetadataIndependent(t *testing.T) {
	p, b := sample()
	p.Lanes = p.Lanes[:1]
	b.Runs = b.Runs[:1]
	r := &b.Runs[0]
	attestRef(&p, b, 0)
	for i := 0; i < 100; i++ {
		r.Jobs = append(r.Jobs, Job{ID: int64(900 + i), RunID: r.ID, Attempt: r.Attempt, Name: fmt.Sprintf("matrix-%d", i), Status: "completed", Conclusion: "success"})
	}
	r.TotalJobs = len(r.Jobs)
	for _, tc := range []string{"ok", "latest-changed", "remote-step-skipped", "bad-sha", "truncated", "page-repeat", "foreign-job", "wrong-head", "wrong-ref"} {
		t.Run(tc, func(t *testing.T) {
			reads, pages := 0, 0
			get := func(_ context.Context, endpoint string, dst any) error {
				switch g := dst.(type) {
				case *remoteRun:
					reads++
					if endpoint != "repos/org/iam/actions/runs/1" {
						t.Fatalf("unexpected endpoint %q", endpoint)
					}
					*g = remoteRun{r.ID, ghRepo{r.Repository}, ghRepo{r.HeadRepository}, r.Workflow, r.HeadSHA, "main", r.Event, r.Attempt, r.Status, r.Conclusion}
					if tc == "latest-changed" && reads == 2 {
						g.Attempt++
					}
					if tc == "wrong-head" {
						g.HeadRepo.Name = "fork/iam"
					}
					if tc == "wrong-ref" {
						g.HeadBranch = "another"
					}
				case *remotePage:
					pages++
					want := fmt.Sprintf("repos/org/iam/actions/runs/1/attempts/2/jobs?per_page=100&page=%d", pages)
					if endpoint != want {
						t.Fatal(endpoint)
					}
					g.Total = &r.TotalJobs
					list := r.Jobs[:100]
					if pages == 2 {
						list = r.Jobs[100:]
						if tc == "page-repeat" {
							list = r.Jobs[:1]
						}
					}
					if tc == "truncated" {
						list = list[:1]
					}
					for _, j := range list {
						v := remoteJob{ID: j.ID, RunID: j.RunID, Attempt: j.Attempt, HeadSHA: r.HeadSHA, Name: j.Name, Status: j.Status, Conclusion: j.Conclusion, Steps: append([]Result(nil), j.Steps...)}
						if tc == "remote-step-skipped" && len(v.Steps) > 0 {
							v.Steps[0].Conclusion = "skipped"
						}
						if tc == "bad-sha" {
							v.HeadSHA = strings.Repeat("e", 40)
						}
						if tc == "foreign-job" {
							v.RunID++
						}
						g.Jobs = append(g.Jobs, v)
					}
				default:
					t.Fatal("unknown API")
				}
				return nil
			}
			err := checkGitHub(context.Background(), p, b, get)
			if tc == "ok" {
				if err != nil || pages != 2 || reads != 2 {
					t.Fatalf("%v reads %d pages %d", err, reads, pages)
				}
			} else if err == nil {
				t.Fatal("unexpected pass")
			}
		})
	}
}
func TestBoundedGhOutput(t *testing.T) {
	var out boundedOutput
	if _, err := out.Write(make([]byte, maxInput+1)); err == nil || out.buf.Len() != 0 {
		t.Fatal("unbounded gh output")
	}
}

func attestRef(p *Policy, b Bundle, i int) {
	l := &p.Lanes[i]
	r := &b.Runs[i]
	a := RefAttestation{Repository: p.Repository, RunID: l.RunID, Attempt: l.Attempt, SHA: p.SHA, Ref: l.Ref, Workflow: l.Workflow, Event: l.Event}
	raw, _ := json.Marshal(a)
	l.RefAttestationSHA256 = fmt.Sprintf("%x", sha256.Sum256(raw))
	r.RefProof = refAttested
	r.RefAttestation = &a
}

func TestFullRefAttestationRequiredAndBound(t *testing.T) {
	p, b := sample()
	p.Lanes = p.Lanes[:1]
	b.Runs = b.Runs[:1]
	failGet := func(_ context.Context, _ string, _ any) error {
		t.Fatal("unqualified full-ref evidence must not query platform")
		return nil
	}
	if e := checkGitHub(context.Background(), p, b, failGet); e == nil {
		t.Fatal("legacy bundle promoted to full-ref proof")
	}
	b.Runs[0].RefProof = refShort
	if _, e := Verify(p, b); e == nil {
		t.Fatal("collected short-name observation accepted even with checkout/test facts")
	}
	attestRef(&p, b, 0)
	rep, e := Verify(p, b)
	if e != nil || rep.RefScope != "independently-pinned-supplied-full-ref-attestations" {
		t.Fatalf("valid attestation: %+v %v", rep, e)
	}
	// A tag and branch may have identical head_branch ("main"), same SHA,
	// same event and workflow. The independent evidence must distinguish them.
	p.Lanes[0].Ref = "refs/tags/main"
	b.Runs[0].Ref = p.Lanes[0].Ref
	if e := checkGitHub(context.Background(), p, b, failGet); e == nil {
		t.Fatal("branch attestation accepted as tag ref")
	}
	b.Runs[0].RefAttestation.Ref = p.Lanes[0].Ref
	if e := checkGitHub(context.Background(), p, b, failGet); e == nil {
		t.Fatal("modified full-ref evidence accepted without independent reviewed digest")
	}
}

func TestNumberedRepeatedNonRequiredSteps(t *testing.T) {
	p, b := sample()
	p.Lanes = p.Lanes[:1]
	b.Runs = b.Runs[:1]
	r := &b.Runs[0]
	j := &r.Jobs[0]
	j.Steps = []Result{
		{Number: 2, Name: "Run actions/setup-go@v7", Status: "completed", Conclusion: "success"},
		{Number: 3, Name: "Run actions/setup-go@v7", Status: "completed", Conclusion: "success"},
		{Number: 4, Name: "native", Status: "completed", Conclusion: "success"},
		{Number: 8, Name: "Post Run actions/setup-go@v7", Status: "completed", Conclusion: "success"},
		{Number: 9, Name: "Post Run actions/setup-go@v7", Status: "completed", Conclusion: "success"},
	}
	actual := append([]Result(nil), j.Steps...)
	get := func(_ context.Context, endpoint string, dst any) error {
		switch v := dst.(type) {
		case *remoteRun:
			*v = remoteRun{r.ID, ghRepo{r.Repository}, ghRepo{r.HeadRepository}, r.Workflow, r.HeadSHA, "main", r.Event, r.Attempt, r.Status, r.Conclusion}
		case *remotePage:
			one := 1
			*v = remotePage{Total: &one, Jobs: []remoteJob{{ID: j.ID, RunID: r.ID, Attempt: r.Attempt, HeadSHA: r.HeadSHA, Name: j.Name, Status: j.Status, Conclusion: j.Conclusion, Steps: actual, RunnerID: json.RawMessage("1"), RunnerName: json.RawMessage(`"runner"`)}}}
		default:
			t.Fatalf("unexpected API request %s", endpoint)
		}
		return nil
	}
	collected, err := collectGitHub(context.Background(), p, get)
	if err != nil || !matchSteps(collected.Runs[0].Jobs[0].Steps, actual) {
		t.Fatalf("collection lost ordered duplicate steps: %v %+v", err, collected)
	}
	if _, err := Verify(p, collected); err == nil {
		t.Fatal("collector draft promoted to complete evidence")
	}
	attestRef(&p, b, 0)
	if err := checkGitHub(context.Background(), p, b, get); err != nil {
		t.Fatal(err)
	}
	// Numbered evidence is the complete list, not a list of display names:
	// changing a non-required duplicate, removing one or renumbering cannot pass.
	for _, mut := range []func([]Result) []Result{
		func(s []Result) []Result { s[0].Number = 1; return s },
		func(s []Result) []Result { return s[1:] },
		func(s []Result) []Result { s[0].Conclusion = "skipped"; return s },
		func(s []Result) []Result {
			for i := range s {
				s[i].Number = 0
			}
			return s
		},
	} {
		j.Steps = mut(append([]Result(nil), actual...))
		if err := checkGitHub(context.Background(), p, b, get); err == nil {
			t.Fatal("accepted changed numbered or ambiguous legacy step observations")
		}
	}
	j.Steps = append([]Result(nil), actual...)
	// A duplicated required business step is still ambiguous, even if it has
	// its own distinct ordinal.
	actual[1].Name = "native"
	if _, err := collectGitHub(context.Background(), p, get); err == nil {
		t.Fatal("collected ambiguous duplicate required name")
	}
}

func TestStepNumbersRejectAmbiguity(t *testing.T) {
	a := Result{Number: 1, Name: "setup"}
	b := Result{Number: 2, Name: "setup"}
	for _, list := range [][]Result{
		{{Name: "setup"}, {Name: "setup"}},
		{a, {Number: 1, Name: "other"}},
		{b, a},
		{a, {Name: "missing-number"}},
		{{Number: -1, Name: "negative"}},
	} {
		if err := verifySteps(nil, list, false); err == nil {
			t.Fatalf("accepted invalid numbered steps %+v", list)
		}
	}
	if err := verifySteps([]string{"setup"}, []Result{a, b}, false); err == nil {
		t.Fatal("required duplicate accepted")
	}
	if err := verifySteps(nil, []Result{a, b}, false); err != nil {
		t.Fatal(err)
	}
	if !matchSteps([]Result{{Name: "setup"}, {Name: "build"}}, []Result{{Number: 1, Name: "setup"}, {Number: 2, Name: "other"}, {Number: 3, Name: "build"}}) {
		t.Fatal("unambiguous legacy subset no longer matches")
	}
}
