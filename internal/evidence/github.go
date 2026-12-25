package evidence

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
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
	ID         int64    `json:"id"`
	RunID      int64    `json:"run_id"`
	Attempt    int      `json:"run_attempt"`
	HeadSHA    string   `json:"head_sha"`
	Name       string   `json:"name"`
	Status     string   `json:"status"`
	Conclusion string   `json:"conclusion"`
	Steps      []Result `json:"steps"`
}
type remotePage struct {
	Total int         `json:"total_count"`
	Jobs  []remoteJob `json:"jobs"`
}
type readAPI func(context.Context, string, any) error

func checkGitHub(ctx context.Context, p Policy, b Bundle, get readAPI) error {
	// Validate before deriving any endpoint from caller-provided data.
	if _, err := Verify(p, b); err != nil {
		return err
	}
	for _, r := range b.Runs {
		base := fmt.Sprintf("repos/%s/actions/runs/%d", p.Repository, r.ID)
		verifyRun := func() error {
			var g remoteRun
			if err := get(ctx, base, &g); err != nil {
				return err
			}
			short, ok := strings.CutPrefix(r.Ref, "refs/heads/")
			if !ok {
				short, ok = strings.CutPrefix(r.Ref, "refs/tags/")
			}
			if !ok {
				return fmt.Errorf("GitHub metadata verification only supports branch/tag full refs")
			}
			if g.ID != r.ID || g.Repo.Name != r.Repository || g.HeadRepo.Name != r.HeadRepository || g.HeadSHA != r.HeadSHA || g.Path != r.Workflow || g.Event != r.Event || g.HeadBranch != short || g.Attempt != r.Attempt || g.Status != r.Status || g.Conclusion != r.Conclusion {
				return fmt.Errorf("run %d: GitHub metadata mismatch or attempt changed", r.ID)
			}
			return nil
		}
		if err := verifyRun(); err != nil {
			return err
		}
		expect := map[int64]Job{}
		for _, j := range r.Jobs {
			expect[j.ID] = j
		}
		for pg := 1; len(expect) > 0; pg++ {
			var page remotePage
			if err := get(ctx, fmt.Sprintf("%s/attempts/%d/jobs?per_page=100&page=%d", base, r.Attempt, pg), &page); err != nil {
				return err
			}
			if page.Total != r.TotalJobs || len(page.Jobs) == 0 || len(page.Jobs) > 100 || len(page.Jobs) > len(expect) {
				return fmt.Errorf("run %d: incomplete/inconsistent GitHub jobs page %d", r.ID, pg)
			}
			for _, j := range page.Jobs {
				local, ok := expect[j.ID]
				if !ok || j.HeadSHA != r.HeadSHA || j.RunID != r.ID || j.Attempt != r.Attempt || j.Name != local.Name || j.Status != local.Status || j.Conclusion != local.Conclusion {
					return fmt.Errorf("run %d: ambiguous, stale or mismatched GitHub job %d", r.ID, j.ID)
				}
				delete(expect, j.ID)
				observed := map[string]Result{}
				for _, s := range j.Steps {
					if _, ok := observed[s.Name]; ok {
						return fmt.Errorf("job %d: ambiguous GitHub step %q", j.ID, s.Name)
					}
					observed[s.Name] = s
				}
				for _, s := range local.Steps {
					v, ok := observed[s.Name]
					if !ok || v != s {
						return fmt.Errorf("job %d: GitHub step %q differs", j.ID, s.Name)
					}
				}
			}
			if len(expect) > 0 && len(page.Jobs) < 100 {
				return fmt.Errorf("run %d: truncated GitHub jobs page %d", r.ID, pg)
			}
		}
		if err := verifyRun(); err != nil {
			return err
		}
	}
	return nil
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
