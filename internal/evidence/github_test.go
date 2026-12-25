package evidence

import (
	"context"
	"fmt"
	"strings"
	"testing"
)

func TestLiveMetadataIndependent(t *testing.T) {
	p, b := sample()
	p.Lanes = p.Lanes[:1]
	b.Runs = b.Runs[:1]
	r := &b.Runs[0]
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
					g.Total = r.TotalJobs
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
						v := remoteJob{j.ID, j.RunID, j.Attempt, r.HeadSHA, j.Name, j.Status, j.Conclusion, append([]Result(nil), j.Steps...)}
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
