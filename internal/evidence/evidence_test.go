package evidence

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func sample() (Policy, Bundle) {
	sha := strings.Repeat("a", 40)
	side := Checkout{"org/ui", strings.Repeat("b", 40)}
	p := Policy{Schema: 1, Repository: "org/iam", SHA: sha}
	b := Bundle{Schema: 1}
	for i, s := range []string{"push", "workflow_dispatch"} {
		id := int64(i + 1)
		name := []string{"linux", "windows"}[i]
		step := Result{Number: 1, Name: "native", Status: "completed", Conclusion: "success"}
		assertion := Result{Name: "login-and-proof", Status: "completed", Conclusion: "success"}
		l := Lane{ID: name, RunID: id, Attempt: 2, Workflow: ".github/workflows/ci.yml", Event: s, Ref: "refs/heads/main", Jobs: []RequiredJob{{name, []string{step.Name}, []string{assertion.Name}, []Checkout{side}}}}
		j := Job{ID: id + 10, RunID: id, Attempt: 2, Name: name, Status: "completed", Conclusion: "success", Steps: []Result{step, {Number: 2, Name: "conditionally irrelevant", Status: "completed", Conclusion: "skipped"}}, Tests: []Result{assertion}, Checkouts: []Checkout{{p.Repository, sha}, side}}
		r := ObservedRun{ID: id, Repository: p.Repository, HeadRepository: p.Repository, Workflow: l.Workflow, Event: s, Ref: l.Ref, RequestedSHA: sha, HeadSHA: sha, Attempt: 2, LatestAttempt: 2, Status: "completed", Conclusion: "success", TotalJobs: 1, Jobs: []Job{j}}
		p.Lanes = append(p.Lanes, l)
		b.Runs = append(b.Runs, r)
		attestRef(&p, b, i)
	}
	return p, b
}
func TestPinnedSupplement(t *testing.T) {
	p, b := sample()
	r, err := Verify(p, b)
	if err != nil || len(r.Runs) != 2 || r.RequiredJobs != 2 || r.RequiredSteps != 2 || r.RequiredTests != 2 || r.Scope != "supplied-ci-observations-only" || r.RefScope != "independently-pinned-supplied-full-ref-attestations" {
		t.Fatalf("%+v: %v", r, err)
	}
}
func TestReject(t *testing.T) {
	for name, mut := range map[string]func(*Policy, *Bundle){
		"schema":                   func(p *Policy, b *Bundle) { b.Schema++ },
		"unpinned SHA":             func(p *Policy, b *Bundle) { p.SHA = "main" },
		"unspecified lane":         func(p *Policy, b *Bundle) { p.Lanes = nil; b.Runs = nil },
		"extra lane":               func(p *Policy, b *Bundle) { b.Runs = append(b.Runs, b.Runs[0]) },
		"duplicate lane":           func(p *Policy, b *Bundle) { p.Lanes[1].ID = p.Lanes[0].ID },
		"duplicate run":            func(p *Policy, b *Bundle) { b.Runs[1] = b.Runs[0] },
		"different SHA supplement": func(p *Policy, b *Bundle) { b.Runs[1].HeadSHA = strings.Repeat("b", 40) },
		"requested SHA":            func(p *Policy, b *Bundle) { b.Runs[1].RequestedSHA = "" },
		"foreign repo":             func(p *Policy, b *Bundle) { b.Runs[0].Repository = "other/iam" },
		"fork head":                func(p *Policy, b *Bundle) { b.Runs[0].HeadRepository = "fork/iam" },
		"foreign workflow":         func(p *Policy, b *Bundle) { b.Runs[0].Workflow = ".github/workflows/fake.yml" },
		"foreign ref":              func(p *Policy, b *Bundle) { b.Runs[0].Ref = "refs/tags/main" },
		"event":                    func(p *Policy, b *Bundle) { b.Runs[0].Event = "pull_request" },
		"run cancelled":            func(p *Policy, b *Bundle) { b.Runs[0].Conclusion = "cancelled" },
		"run pending":              func(p *Policy, b *Bundle) { b.Runs[0].Status = "in_progress" },
		"rerun attempted":          func(p *Policy, b *Bundle) { b.Runs[0].LatestAttempt++ },
		"attempt not approved":     func(p *Policy, b *Bundle) { b.Runs[0].Attempt--; b.Runs[0].LatestAttempt-- },
		"pagination":               func(p *Policy, b *Bundle) { b.Runs[0].TotalJobs++ },
		"partial attempt":          func(p *Policy, b *Bundle) { b.Runs[0].Jobs[0].Attempt-- },
		"job from different run":   func(p *Policy, b *Bundle) { b.Runs[0].Jobs[0].RunID++ },
		"duplicate job": func(p *Policy, b *Bundle) {
			r := &b.Runs[0]
			j := r.Jobs[0]
			j.ID += 100
			r.Jobs = append(r.Jobs, j)
			r.TotalJobs++
		},
		"job id reuse":            func(p *Policy, b *Bundle) { b.Runs[1].Jobs[0].ID = b.Runs[0].Jobs[0].ID },
		"job skipped":             func(p *Policy, b *Bundle) { b.Runs[0].Jobs[0].Conclusion = "skipped" },
		"step skipped":            func(p *Policy, b *Bundle) { b.Runs[0].Jobs[0].Steps[0].Conclusion = "skipped" },
		"duplicate step":          func(p *Policy, b *Bundle) { j := &b.Runs[0].Jobs[0]; j.Steps = append(j.Steps, j.Steps[0]) },
		"missing step":            func(p *Policy, b *Bundle) { b.Runs[0].Jobs[0].Steps = nil },
		"no step required":        func(p *Policy, b *Bundle) { p.Lanes[0].Jobs[0].Steps = nil },
		"checkout HEAD mismatch":  func(p *Policy, b *Bundle) { b.Runs[1].Jobs[0].Checkouts[0].SHA = strings.Repeat("c", 40) },
		"peer missing":            func(p *Policy, b *Bundle) { j := &b.Runs[0].Jobs[0]; j.Checkouts = j.Checkouts[:1] },
		"duplicated checkout":     func(p *Policy, b *Bundle) { j := &b.Runs[0].Jobs[0]; j.Checkouts = append(j.Checkouts, j.Checkouts[0]) },
		"native test did not run": func(p *Policy, b *Bundle) { b.Runs[0].Jobs[0].Tests = nil },
		"native test skipped":     func(p *Policy, b *Bundle) { b.Runs[0].Jobs[0].Tests[0].Conclusion = "skipped" }} {
		t.Run(name, func(t *testing.T) {
			p, b := sample()
			mut(&p, &b)
			if _, e := Verify(p, b); e == nil {
				t.Fatal("accepted invalid evidence")
			}
		})
	}
}
func TestStrictCLI(t *testing.T) {
	p, b := sample()
	dir := t.TempDir()
	write := func(n string, v any) string {
		f := filepath.Join(dir, n)
		buf, e := json.Marshal(v)
		if e != nil {
			t.Fatal(e)
		}
		if e = os.WriteFile(f, buf, 0600); e != nil {
			t.Fatal(e)
		}
		return f
	}
	pp := write("policy", p)
	bb := write("bundle", b)
	var out bytes.Buffer
	if err := Run([]string{"--policy", pp, "--evidence", bb}, &out); err != nil || !strings.Contains(out.String(), "supplied-ci-observations-only") {
		t.Fatalf("%v %s", err, &out)
	}
	for _, raw := range []string{`{"schema":2,"schema":1}`, `{"SCHEMA":1}`, `{"unknown":1}`, `{"schema":1} null`, strings.Repeat("[", 35) + strings.Repeat("]", 35)} {
		var q Policy
		if e := decodeJSON([]byte(raw), &q); e == nil {
			t.Errorf("accepted %q", raw)
		}
	}
}

func TestSyntheticPush(t *testing.T) {
	args := []string{"--policy", "testdata/sample-push.policy.json", "--evidence", "testdata/sample-push.evidence.json"}
	scope := "supplied-ci-observations-only"
	var out bytes.Buffer
	if err := Run(args, &out); err != nil {
		t.Fatal(err)
	}
	var r Report
	if err := json.Unmarshal(out.Bytes(), &r); err != nil {
		t.Fatal(err)
	}
	if r.Scope != scope || r.Repository != "example/sdk" || r.SHA != "a1b2c3d4e5f60718293a4b5c6d7e8f9012345678" || len(r.Runs) != 1 || r.Runs[0] != 1000000001 || r.RequiredJobs != 9 || r.RequiredSteps != 19 || r.RequiredTests != 0 {
		t.Fatalf("incorrect historical evidence: %+v", r)
	}
	t.Log(out.String())
}
