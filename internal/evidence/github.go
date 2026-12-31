package evidence

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
)

// GitHub's jobs API reports runner steps, not test events or the SHA actually
// checked out by a step. Those fields must remain independently attested.
type remoteRun struct {
	ID         int64  `json:"id"`
	Repo       ghRepo `json:"repository"`
	HeadRepo   ghRepo `json:"head_repository"`
	Path       string `json:"path"`
	HeadSHA    string `json:"head_sha"`
	HeadBranch string `json:"head_branch"`
	Event      string `json:"event"`
	Attempt    int    `json:"run_attempt"`
	Status     string `json:"status"`
	Conclusion string `json:"conclusion"`
}
type ghRepo struct {
	Name string `json:"full_name"`
}
type remoteJob struct {
	ID         int64           `json:"id"`
	RunID      int64           `json:"run_id"`
	Attempt    int             `json:"run_attempt"`
	HeadSHA    string          `json:"head_sha"`
	Name       string          `json:"name"`
	Status     string          `json:"status"`
	Conclusion string          `json:"conclusion"`
	Steps      []Result        `json:"steps"`
	RunnerID   json.RawMessage `json:"runner_id"`
	RunnerName json.RawMessage `json:"runner_name"`
}
type remotePage struct {
	Total *int        `json:"total_count"`
	Jobs  []remoteJob `json:"jobs"`
}
type readAPI func(context.Context, string, any) error

// collectGitHub is metadata collection, not Verify. Checkout and test
// attestations are intentionally absent: Actions' jobs API cannot prove them.
// A pending or unsuccessful run is observable, but is not passing evidence.
func collectGitHub(ctx context.Context, p Policy, get readAPI) (Bundle, error) {
	if p.Schema != 1 || !repoRE.MatchString(p.Repository) || !shaRE.MatchString(p.SHA) || len(p.Lanes) < 1 || len(p.Lanes) > 100 {
		return Bundle{}, fmt.Errorf("invalid collection policy identity or lane count")
	}
	laneNames := map[string]bool{}
	runIDs := map[int64]bool{}
	shortRefs := map[int64]string{}
	for _, l := range p.Lanes {
		short, ok := shortRef(l.Ref)
		if !ok || !validName(l.ID) || laneNames[l.ID] || l.RunID <= 0 || runIDs[l.RunID] || l.Attempt <= 0 || !validWorkflow(l.Workflow) || !validName(l.Event) || len(l.Jobs) == 0 {
			return Bundle{}, fmt.Errorf("invalid collection lane %q", l.ID)
		}
		laneNames[l.ID], runIDs[l.RunID], shortRefs[l.RunID] = true, true, short
	}
	b := Bundle{Schema: 1, Runs: []ObservedRun{}}
	allJobIDs := map[int64]bool{}
	for _, l := range p.Lanes {
		base := fmt.Sprintf("repos/%s/actions/runs/%d", p.Repository, l.RunID)
		readRun := func() (remoteRun, error) {
			var g remoteRun
			if err := get(ctx, base, &g); err != nil {
				return g, err
			}
			if g.ID != l.RunID || g.Repo.Name != p.Repository || g.HeadRepo.Name != p.Repository || g.HeadSHA != p.SHA || g.Path != l.Workflow || g.Event != l.Event || g.HeadBranch != shortRefs[l.RunID] || g.Attempt != l.Attempt {
				return g, fmt.Errorf("run %d: GitHub metadata mismatch or attempt changed", l.RunID)
			}
			return g, nil
		}
		g, err := readRun()
		if err != nil {
			return Bundle{}, err
		}
		// The API exposes a short ref. Mark the full ref as policy-derived,
		// never invent an independent workflow event attestation.
		r := ObservedRun{RefProof: refShort, ID: g.ID, Repository: g.Repo.Name, HeadRepository: g.HeadRepo.Name, Workflow: g.Path, Event: g.Event, Ref: l.Ref, RequestedSHA: p.SHA, HeadSHA: g.HeadSHA, Attempt: g.Attempt, LatestAttempt: g.Attempt, Status: g.Status, Conclusion: g.Conclusion, Jobs: []Job{}}
		names := map[string]bool{}
		requiredSteps := map[string][]string{}
		for _, j := range l.Jobs {
			if _, dup := requiredSteps[j.Name]; dup {
				return Bundle{}, fmt.Errorf("duplicate required job %q", j.Name)
			}
			requiredSteps[j.Name] = j.Steps
		}
		for pg := 1; ; pg++ {
			var page remotePage
			if err := get(ctx, fmt.Sprintf("%s/attempts/%d/jobs?per_page=100&page=%d", base, r.Attempt, pg), &page); err != nil {
				return Bundle{}, err
			}
			if page.Total == nil || page.Jobs == nil {
				return Bundle{}, fmt.Errorf("run %d: missing GitHub jobs count or list", r.ID)
			}
			if pg == 1 {
				r.TotalJobs = *page.Total
			}
			if *page.Total != r.TotalJobs || *page.Total < 0 || *page.Total > 10000 || len(page.Jobs) > 100 || len(r.Jobs)+len(page.Jobs) > *page.Total {
				return Bundle{}, fmt.Errorf("run %d: incomplete/inconsistent GitHub jobs page %d", r.ID, pg)
			}
			for _, j := range page.Jobs {
				if j.ID <= 0 || allJobIDs[j.ID] || !validName(j.Name) || names[j.Name] || j.HeadSHA != r.HeadSHA || j.RunID != r.ID || j.Attempt != r.Attempt {
					return Bundle{}, fmt.Errorf("run %d: ambiguous, stale or mismatched GitHub job %d", r.ID, j.ID)
				}
				allJobIDs[j.ID], names[j.Name] = true, true
				if err := verifySteps(requiredSteps[j.Name], j.Steps, false); err != nil {
					return Bundle{}, fmt.Errorf("job %d: ambiguous GitHub steps: %w", j.ID, err)
				}
				r.Jobs = append(r.Jobs, Job{ID: j.ID, RunID: j.RunID, Attempt: j.Attempt, Name: j.Name, Status: j.Status, Conclusion: j.Conclusion, Steps: j.Steps, RunnerAssignment: assignment(j)})
			}
			if len(r.Jobs) == r.TotalJobs {
				break
			}
			if len(page.Jobs) != 100 {
				return Bundle{}, fmt.Errorf("run %d: truncated GitHub jobs page %d", r.ID, pg)
			}
		}
		after, err := readRun()
		if err != nil {
			return Bundle{}, err
		}
		if after != g {
			return Bundle{}, fmt.Errorf("run %d: GitHub observation changed while collecting jobs", r.ID)
		}
		b.Runs = append(b.Runs, r)
	}
	raw, err := json.Marshal(b)
	if err != nil || len(raw) > maxInput {
		return Bundle{}, fmt.Errorf("CI observations exceed %d bytes", maxInput)
	}
	return b, nil
}

// Never report an unassigned runner when fields are missing or malformed.
// The observation alone does not establish a resource timeout or waive a job.
func assignment(j remoteJob) string {
	var id *int64
	var name *string
	if len(j.RunnerID) == 0 || len(j.RunnerName) == 0 || json.Unmarshal(j.RunnerID, &id) != nil || json.Unmarshal(j.RunnerName, &name) != nil || (id != nil && *id < 0) {
		return "unknown"
	}
	if (id != nil && *id > 0) || (name != nil && *name != "") {
		return "assigned"
	}
	return "unassigned"
}

func checkGitHub(ctx context.Context, p Policy, b Bundle, get readAPI) (Report, error) {
	rep, err := Verify(p, b)
	if err != nil {
		return Report{}, err
	}
	live, err := collectGitHub(ctx, p, get)
	if err != nil {
		return Report{}, err
	}
	for _, r := range b.Runs {
		at := slices.IndexFunc(live.Runs, func(g ObservedRun) bool { return g.ID == r.ID })
		if at < 0 {
			return Report{}, fmt.Errorf("run %d: GitHub metadata unavailable", r.ID)
		}
		g := live.Runs[at]
		if r.Status != g.Status || r.Conclusion != g.Conclusion || r.TotalJobs != g.TotalJobs {
			return Report{}, fmt.Errorf("run %d: GitHub metadata or jobs count differs", r.ID)
		}
		actual := map[int64]Job{}
		for _, j := range g.Jobs {
			actual[j.ID] = j
		}
		for _, j := range r.Jobs {
			v, ok := actual[j.ID]
			if !ok || v.Name != j.Name || v.Status != j.Status || v.Conclusion != j.Conclusion || (j.RunnerAssignment != "" && j.RunnerAssignment != v.RunnerAssignment) {
				return Report{}, fmt.Errorf("run %d: ambiguous, stale or mismatched GitHub job %d", r.ID, j.ID)
			}
			if !slices.Equal(j.Steps, v.Steps) {
				return Report{}, fmt.Errorf("job %d: GitHub step identities/order differ", j.ID)
			}
		}
	}
	rep.Scope = "github-metadata-and-supplied-checkout-tests"
	return rep, nil
}
