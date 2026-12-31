// Package evidence verifies an explicitly selected set of CI observations. Its
// input is not authenticated: the caller must obtain every observation from a
// trusted collector and independently bind checkout/test facts to the job.
package evidence

import (
	"crypto/sha256"
	"encoding/json"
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
	ID       string `json:"id"`
	RunID    int64  `json:"run_id"`
	Attempt  int    `json:"attempt"`
	Workflow string `json:"workflow"`
	Event    string `json:"event"`
	Ref      string `json:"ref"`
	// Independently reviewed normalized full-ref event observation. Never
	// derive this digest from the collector's policy-derived short ref.
	RefAttestationSHA256 string        `json:"ref_attestation_sha256,omitempty"`
	Jobs                 []RequiredJob `json:"jobs"`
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
	ID             int64           `json:"id"`
	Repository     string          `json:"repository"`
	HeadRepository string          `json:"head_repository"`
	Workflow       string          `json:"workflow"`
	Event          string          `json:"event"`
	Ref            string          `json:"ref"`
	RefProof       string          `json:"ref_proof,omitempty"`
	RefAttestation *RefAttestation `json:"ref_attestation,omitempty"`
	RequestedSHA   string          `json:"requested_sha"`
	HeadSHA        string          `json:"head_sha"`
	Attempt        int             `json:"attempt"`
	LatestAttempt  int             `json:"latest_attempt"`
	Status         string          `json:"status"`
	Conclusion     string          `json:"conclusion"`
	TotalJobs      int             `json:"total_jobs"`
	Jobs           []Job           `json:"jobs"`
}

// RefAttestation records a caller-reviewed workflow event observation, not a
// fact inferred from head_branch. The reviewed policy pins the digest of this
// normalized object independently of the observations bundle.
type RefAttestation struct {
	Repository string `json:"repository"`
	RunID      int64  `json:"run_id"`
	Attempt    int    `json:"attempt"`
	SHA        string `json:"sha"`
	Ref        string `json:"ref"`
	Workflow   string `json:"workflow"`
	Event      string `json:"event"`
}

const (
	refShort    = "policy-ref-short-name-corroborated"
	refAttested = "supplied-full-ref-attestation"
)

type Job struct {
	ID               int64      `json:"id"`
	RunID            int64      `json:"run_id"`
	Attempt          int        `json:"attempt"`
	Name             string     `json:"name"`
	Status           string     `json:"status"`
	Conclusion       string     `json:"conclusion"`
	Steps            []Result   `json:"steps"`
	Tests            []Result   `json:"tests,omitempty"`
	Checkouts        []Checkout `json:"checkouts"`
	RunnerAssignment string     `json:"runner_assignment,omitempty"`
}
type Result struct {
	// GitHub step ordinals are optional only for legacy, unambiguous
	// observations. Test case identities still use names, not step numbers.
	Number     int    `json:"number,omitempty"`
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
	RefScope      string  `json:"ref_scope"`
}

var shaRE = regexp.MustCompile(`^[a-f0-9]{40}$`)
var sha256RE = regexp.MustCompile(`^[a-f0-9]{64}$`)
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
		if !validName(r.Name) || r.Number != 0 {
			return fmt.Errorf("invalid test observation name or unexpected step number")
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

// verifySteps preserves actual step identity/order when GitHub supplies
// numbered steps. Setup/post actions can have duplicate display names;
// required steps must remain uniquely identifiable by their reviewed name.
func verifySteps(want []string, got []Result, requireSuccess bool) error {
	required := map[string]bool{}
	for _, n := range want {
		if !validName(n) || required[n] {
			return fmt.Errorf("empty/duplicate required step %q", n)
		}
		required[n] = true
	}
	numbered := len(got) > 0 && got[0].Number > 0
	seen := map[string]Result{}
	prior := 0
	for _, s := range got {
		if !validName(s.Name) || s.Number < 0 || (numbered != (s.Number > 0)) {
			return fmt.Errorf("invalid step name or mixed/missing step numbering")
		}
		if numbered {
			if s.Number <= prior {
				return fmt.Errorf("duplicate or out-of-order step number %d", s.Number)
			}
			prior = s.Number
		}
		if _, duplicate := seen[s.Name]; duplicate && (!numbered || required[s.Name]) {
			return fmt.Errorf("ambiguous step display name %q", s.Name)
		}
		seen[s.Name] = s
	}
	if requireSuccess {
		for n := range required {
			s, ok := seen[n]
			if !ok || !complete(s.Status, s.Conclusion) {
				return fmt.Errorf("required %q missing or not successful", n)
			}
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

// Require an independently pinned attestation for new collector bundles and
// live verification: the platform's short head_branch is insufficient to
// distinguish identically named branch/tag push events, even at the same SHA.
func verifyRefAttestation(p Policy, l Lane, r ObservedRun) (bool, error) {
	if r.RefProof == "" && r.RefAttestation == nil && l.RefAttestationSHA256 == "" {
		// Legacy offline bundles contained only a supplied full ref. Do not
		// silently upgrade those facts to independent event evidence.
		return false, nil
	}
	if r.RefProof != refAttested || r.RefAttestation == nil || !sha256RE.MatchString(l.RefAttestationSHA256) {
		return false, fmt.Errorf("lane %q requires independent full-ref event attestation; GitHub metadata confirms only short ref name", l.ID)
	}
	if !strings.HasPrefix(l.Ref, "refs/heads/") && !strings.HasPrefix(l.Ref, "refs/tags/") {
		return false, fmt.Errorf("lane %q: unsupported full-ref event namespace", l.ID)
	}
	a := *r.RefAttestation
	want := RefAttestation{Repository: p.Repository, RunID: l.RunID, Attempt: l.Attempt, SHA: p.SHA, Ref: l.Ref, Workflow: l.Workflow, Event: l.Event}
	if a != want {
		return false, fmt.Errorf("lane %q: independently supplied ref attestation identity mismatch", l.ID)
	}
	raw, _ := json.Marshal(a)
	if fmt.Sprintf("%x", sha256.Sum256(raw)) != l.RefAttestationSHA256 {
		return false, fmt.Errorf("lane %q: ref attestation differs from reviewed policy digest", l.ID)
	}
	return true, nil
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
	attested := 0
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
		hasAttestation, err := verifyRefAttestation(p, l, r)
		if err != nil {
			return zero, err
		}
		if hasAttestation {
			attested++
		}
		if !complete(r.Status, r.Conclusion) || r.TotalJobs != len(r.Jobs) || r.TotalJobs < 1 {
			return zero, fmt.Errorf("lane %q: incomplete run or incomplete jobs page set", l.ID)
		}
		jobs := map[string]Job{}
		for _, j := range r.Jobs {
			if _, ok := jobs[j.Name]; ok || !validName(j.Name) || j.ID <= 0 || jobIDs[j.ID] || j.RunID != r.ID || j.Attempt != r.Attempt || (j.RunnerAssignment != "" && j.RunnerAssignment != "assigned" && j.RunnerAssignment != "unassigned" && j.RunnerAssignment != "unknown") {
				return zero, fmt.Errorf("lane %q: duplicate/foreign job or stale attempt", l.ID)
			}
			if err := verifySteps(nil, j.Steps, false); err != nil {
				return zero, fmt.Errorf("job %q: %w", j.Name, err)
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
			if err := verifySteps(w.Steps, j.Steps, true); err != nil {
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
	switch attested {
	case 0:
		rep.RefScope = "legacy-supplied-full-ref-unverified"
	case len(p.Lanes):
		rep.RefScope = "independently-pinned-supplied-full-ref-attestations"
	default:
		rep.RefScope = "mixed-legacy-and-independently-pinned-full-ref-attestations"
	}
	return rep, nil
}
