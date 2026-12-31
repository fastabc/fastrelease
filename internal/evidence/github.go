package evidence

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"slices"
	"strings"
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
		short, ok := strings.CutPrefix(l.Ref, "refs/heads/")
		if !ok {
			short, ok = strings.CutPrefix(l.Ref, "refs/tags/")
		}
		if !ok || !validName(short) || !validName(l.ID) || laneNames[l.ID] || l.RunID <= 0 || runIDs[l.RunID] || l.Attempt <= 0 || !validWorkflow(l.Workflow) || !validName(l.Event) || len(l.Jobs) == 0 {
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

func checkGitHub(ctx context.Context, p Policy, b Bundle, get readAPI) error {
	// Independently validate the supplied checkout/test facts first.
	rep, err := Verify(p, b)
	if err != nil {
		return err
	}
	if rep.RefScope != "independently-pinned-supplied-full-ref-attestations" {
		return fmt.Errorf("live CI evidence requires independently pinned full-ref event attestations; GitHub head_branch does not distinguish branch and tag namespace")
	}
	live, err := collectGitHub(ctx, p, get)
	if err != nil {
		return err
	}
	for _, r := range b.Runs {
		at := slices.IndexFunc(live.Runs, func(g ObservedRun) bool { return g.ID == r.ID })
		if at < 0 {
			return fmt.Errorf("run %d: GitHub metadata unavailable", r.ID)
		}
		g := live.Runs[at]
		if r.Status != g.Status || r.Conclusion != g.Conclusion || r.TotalJobs != g.TotalJobs {
			return fmt.Errorf("run %d: GitHub metadata or jobs count differs", r.ID)
		}
		actual := map[int64]Job{}
		for _, j := range g.Jobs {
			actual[j.ID] = j
		}
		for _, j := range r.Jobs {
			v, ok := actual[j.ID]
			if !ok || v.Name != j.Name || v.Status != j.Status || v.Conclusion != j.Conclusion || (j.RunnerAssignment != "" && j.RunnerAssignment != v.RunnerAssignment) {
				return fmt.Errorf("run %d: ambiguous, stale or mismatched GitHub job %d", r.ID, j.ID)
			}
			if !matchSteps(j.Steps, v.Steps) {
				return fmt.Errorf("job %d: GitHub step identities/order differ or legacy display names are ambiguous", j.ID)
			}
		}
	}
	return nil
}

// A numbered observation is the complete ordered step list. Legacy records
// did not store ordinals, and may corroborate their supplied ordered subset
// only if every remote display name is unique. Never guess which duplicate
// an old record meant.
func matchSteps(observed, actual []Result) bool {
	if len(observed) > 0 && observed[0].Number > 0 {
		return slices.Equal(observed, actual)
	}
	unique := map[string]bool{}
	for _, s := range actual {
		if unique[s.Name] {
			return false
		}
		unique[s.Name] = true
	}
	i := 0
	for _, s := range actual {
		s.Number = 0
		if i < len(observed) && observed[i] == s {
			i++
		}
	}
	return i == len(observed)
}

// No consumer-originated URL, hostname, command, method or arguments are
// accepted. Only GETs on a pinned github.com run and its job pages are made.
func ghGet(ctx context.Context, endpoint string, v any) error {
	cmd := exec.CommandContext(ctx, "gh", "api", "--hostname", "github.com", "--method", "GET", endpoint)
	cmd.Env = append(os.Environ(), "GH_PROMPT_DISABLED=1")
	var out boundedOutput
	cmd.Stdout = &out
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("read GitHub Actions evidence for %s: %w", endpoint, err)
	}
	return json.Unmarshal(out.buf.Bytes(), v)
}

type boundedOutput struct{ buf bytes.Buffer }

func (w *boundedOutput) Write(b []byte) (int, error) {
	if len(b) > maxInput-w.buf.Len() {
		return 0, fmt.Errorf("GitHub response exceeds %d bytes", maxInput)
	}
	return w.buf.Write(b)
}
