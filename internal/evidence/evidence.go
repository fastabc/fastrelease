// Package evidence verifies an explicitly selected set of CI observations. Its
// input is not authenticated: the caller must obtain every observation from a
// trusted collector and independently bind checkout/test facts to the job.
package evidence

import (
	"fmt"
	"path"
	"regexp"
	"strings"
)

// Policy pins each run and attempt independently. Supplementary lanes are
// explicit, not inferred from job names or whichever run is most recent.
type Policy struct {
	Schema     int    `json:"schema"`
	Repository string `json:"repository"`
	SHA        string `json:"sha"`
	Lanes      []Lane `json:"lanes"`
}
type Lane struct {
	ID       string        `json:"id"`
	RunID    int64         `json:"run_id"`
	Attempt  int           `json:"attempt"`
	Workflow string        `json:"workflow"`
	Event    string        `json:"event"`
	Ref      string        `json:"ref"`
	Jobs     []RequiredJob `json:"jobs"`
}
type RequiredJob struct {
	Name  string     `json:"name"`
	Steps []string   `json:"steps"`
	Tests []string   `json:"tests,omitempty"`
	Peers []Checkout `json:"peers,omitempty"`
}
type Checkout struct {
	Repository string `json:"repository"`
	SHA        string `json:"sha"`
}
type Bundle struct {
	Schema int           `json:"schema"`
	Runs   []ObservedRun `json:"runs"`
}
type ObservedRun struct {
	ID             int64  `json:"id"`
	Repository     string `json:"repository"`
	HeadRepository string `json:"head_repository"`
	Workflow       string `json:"workflow"`
	Event          string `json:"event"`
	Ref            string `json:"ref"`
	RequestedSHA   string `json:"requested_sha"`
	HeadSHA        string `json:"head_sha"`
	Attempt        int    `json:"attempt"`
	LatestAttempt  int    `json:"latest_attempt"`
	Status         string `json:"status"`
	Conclusion     string `json:"conclusion"`
	TotalJobs      int    `json:"total_jobs"`
	Jobs           []Job  `json:"jobs"`
}
type Job struct {
	ID         int64      `json:"id"`
	RunID      int64      `json:"run_id"`
	Attempt    int        `json:"attempt"`
	Name       string     `json:"name"`
	Status     string     `json:"status"`
	Conclusion string     `json:"conclusion"`
	Steps      []Result   `json:"steps"`
	Tests      []Result   `json:"tests,omitempty"`
	Checkouts  []Checkout `json:"checkouts"`
}
type Result struct {
	Name       string `json:"name"`
	Status     string `json:"status"`
	Conclusion string `json:"conclusion"`
}
type Report struct {
	Scope         string  `json:"scope"`
	Repository    string  `json:"repository"`
	SHA           string  `json:"sha"`
	Runs          []int64 `json:"run_ids"`
	RequiredJobs  int     `json:"required_jobs"`
	RequiredSteps int     `json:"required_steps"`
	RequiredTests int     `json:"required_tests"`
}

var shaRE = regexp.MustCompile(`^[a-f0-9]{40}$`)
var repoRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]*/[A-Za-z0-9][A-Za-z0-9_.-]*$`)

func validName(s string) bool {
	return s != "" && strings.TrimSpace(s) == s && !strings.ContainsAny(s, "\r\n\x00")
}
func complete(status, conclusion string) bool {
	return status == "completed" && conclusion == "success"
}
func validWorkflow(s string) bool {
	return strings.HasPrefix(s, ".github/workflows/") && path.Dir(s) == ".github/workflows" && path.Clean(s) == s && validName(s) && (strings.HasSuffix(s, ".yml") || strings.HasSuffix(s, ".yaml"))
}
func verifyResults(want []string, got []Result) error {
	seen := map[string]Result{}
	for _, r := range got {
		if !validName(r.Name) {
			return fmt.Errorf("empty/invalid observation name")
		}
		if _, ok := seen[r.Name]; ok {
			return fmt.Errorf("duplicate observation %q", r.Name)
		}
		seen[r.Name] = r
	}
	required := map[string]bool{}
	for _, n := range want {
		if !validName(n) || required[n] {
			return fmt.Errorf("empty/duplicate required name %q", n)
		}
		required[n] = true
		r, ok := seen[n]
		if !ok || !complete(r.Status, r.Conclusion) {
			return fmt.Errorf("required %q missing or not successful", n)
		}
	}
	return nil
}
func verifyCheckouts(primary Checkout, peers, got []Checkout) error {
	req := map[string]string{primary.Repository: primary.SHA}
	for _, c := range peers {
		if !repoRE.MatchString(c.Repository) || !shaRE.MatchString(c.SHA) || req[c.Repository] != "" {
			return fmt.Errorf("invalid or duplicate peer checkout %q", c.Repository)
		}
		req[c.Repository] = c.SHA
	}
	found := map[string]bool{}
	for _, c := range got {
		if !repoRE.MatchString(c.Repository) || !shaRE.MatchString(c.SHA) || found[c.Repository] {
			return fmt.Errorf("invalid/duplicate checkout %q", c.Repository)
		}
		found[c.Repository] = true
		if expected := req[c.Repository]; expected != c.SHA {
			return fmt.Errorf("undeclared or mismatched checkout %q", c.Repository)
		}
	}
	if len(found) != len(req) {
		return fmt.Errorf("missing checkout observation")
	}
	return nil
}

// Verify compares facts, not permissions. A successful report neither queries
// GitHub nor authorizes a write. All evidence must describe the latest attempt
// of each pinned run at collection time; no merging across retries or commits.
func Verify(p Policy, b Bundle) (Report, error) {
	var zero Report
	if p.Schema != 1 || b.Schema != 1 || !repoRE.MatchString(p.Repository) || !shaRE.MatchString(p.SHA) || len(p.Lanes) == 0 {
		return zero, fmt.Errorf("invalid policy/bundle schema, repository, SHA or lanes")
	}
	if len(b.Runs) != len(p.Lanes) {
		return zero, fmt.Errorf("run set differs from policy")
	}
	runs := map[int64]ObservedRun{}
	for _, r := range b.Runs {
		if _, ok := runs[r.ID]; ok || r.ID <= 0 {
			return zero, fmt.Errorf("invalid/duplicate run ID")
		}
		runs[r.ID] = r
	}
	names := map[string]bool{}
	usedRuns := map[int64]bool{}
	jobIDs := map[int64]bool{}
	rep := Report{Scope: "supplied-ci-observations-only", Repository: p.Repository, SHA: p.SHA}
	for _, l := range p.Lanes {
		if !validName(l.ID) || names[l.ID] || l.RunID <= 0 || usedRuns[l.RunID] || l.Attempt <= 0 || !validWorkflow(l.Workflow) || !validName(l.Event) || !strings.HasPrefix(l.Ref, "refs/") || len(l.Ref) <= 5 || !validName(l.Ref) || len(l.Jobs) == 0 {
			return zero, fmt.Errorf("invalid/duplicate policy lane %q", l.ID)
		}
		names[l.ID] = true
		usedRuns[l.RunID] = true
		r, ok := runs[l.RunID]
		if !ok || r.Repository != p.Repository || r.HeadRepository != p.Repository || r.HeadSHA != p.SHA || r.RequestedSHA != p.SHA || r.Attempt != l.Attempt || r.LatestAttempt != r.Attempt || r.Workflow != l.Workflow || r.Event != l.Event || r.Ref != l.Ref {
			return zero, fmt.Errorf("lane %q: run source, requested SHA, ref, or latest attempt mismatch", l.ID)
		}
		if !complete(r.Status, r.Conclusion) || r.TotalJobs != len(r.Jobs) || r.TotalJobs < 1 {
			return zero, fmt.Errorf("lane %q: incomplete run or incomplete jobs page set", l.ID)
		}
		jobs := map[string]Job{}
		for _, j := range r.Jobs {
			if _, ok := jobs[j.Name]; ok || !validName(j.Name) || j.ID <= 0 || jobIDs[j.ID] || j.RunID != r.ID || j.Attempt != r.Attempt {
				return zero, fmt.Errorf("lane %q: duplicate/foreign job or stale attempt", l.ID)
			}
			jobs[j.Name] = j
			jobIDs[j.ID] = true
		}
		wants := map[string]bool{}
		for _, w := range l.Jobs {
			if !validName(w.Name) || wants[w.Name] || len(w.Steps) == 0 {
				return zero, fmt.Errorf("lane %q: duplicate or underspecified required job %q", l.ID, w.Name)
			}
			wants[w.Name] = true
			j, ok := jobs[w.Name]
			if !ok || !complete(j.Status, j.Conclusion) {
				return zero, fmt.Errorf("lane %q: job %q missing or not successful", l.ID, w.Name)
			}
			if err := verifyCheckouts(Checkout{p.Repository, p.SHA}, w.Peers, j.Checkouts); err != nil {
				return zero, fmt.Errorf("job %q: %w", w.Name, err)
			}
			if err := verifyResults(w.Steps, j.Steps); err != nil {
				return zero, fmt.Errorf("job %q steps: %w", w.Name, err)
			}
			if err := verifyResults(w.Tests, j.Tests); err != nil {
				return zero, fmt.Errorf("job %q tests: %w", w.Name, err)
			}
			rep.RequiredJobs++
			rep.RequiredSteps += len(w.Steps)
			rep.RequiredTests += len(w.Tests)
		}
		rep.Runs = append(rep.Runs, r.ID)
	}
	return rep, nil
}
