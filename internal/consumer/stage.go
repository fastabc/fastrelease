package consumer

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/fastabc/fastrelease/internal/inventory"
	"github.com/fastabc/fastrelease/internal/plan"
	"golang.org/x/mod/module"
)

func assertUntaggedCandidates(repo string, checked plan.Report) error {
	for _, ev := range checked.Checked {
		_, found, err := inventory.ResolveRefOptional(repo, "refs/tags/"+ev.Tag)
		if err != nil {
			return err
		}
		if found {
			return fmt.Errorf("%s: formal candidate already has tag %s; qualify published or explicit staged source instead", ev.Dir, ev.Tag)
		}
	}
	return nil
}

var stageObject = regexp.MustCompile(`^(?:[a-f0-9]{40}|[a-f0-9]{64})$`)
var gitHubPart = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]*$`)

// A missing local tag alone does not prove a staged module is unreleased.
// Never synthesize a selected candidate at a version already visible on the
// public Git source. Missing predecessors fail earlier in plan.Check.
func (s sandbox) assertPublicUntagged(ctx context.Context, root string, checked plan.Report) error {
	if module.MatchPrefixPatterns(s.private, root) {
		return errors.New("private module cannot use a public staged release check")
	}
	origin, ok := publicGitHubOrigin(root)
	if !ok {
		return errors.New("public release source must be an explicit public GitHub module")
	}
	var refs []string
	wanted := map[string]string{}
	for _, ev := range checked.Checked {
		ref := "refs/tags/" + ev.Tag
		if ev.SourceKind != plan.SourceCandidate && ev.SourceKind != plan.SourcePublished {
			return errors.New("invalid staged source identity")
		}
		refs = append(refs, ref)
		wanted[ref] = ev.SourceKind
	}
	if len(refs) == 0 {
		return errors.New("missing staged closure")
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	args := []string{"-c", "credential.helper=", "-c", "http.followRedirects=false", "ls-remote", "--refs", "--", origin}
	args = append(args, refs...)
	cmd := exec.CommandContext(ctx, "git", args...)
	cmd.Dir = s.dir
	cmd.WaitDelay = 5 * time.Second
	cmd.Env = []string{
		"PATH=" + os.Getenv("PATH"),
		"HOME=" + filepath.Join(s.dir, "home"),
		"USERPROFILE=" + filepath.Join(s.dir, "home"),
		"GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=" + os.DevNull,
		"GIT_TERMINAL_PROMPT=0", "GIT_ALLOW_PROTOCOL=https", "GIT_PROTOCOL_FROM_USER=0", "GIT_CEILING_DIRECTORIES=" + s.dir,
		"GIT_NO_REPLACE_OBJECTS=1", "GIT_ASKPASS=",
	}
	for _, k := range []string{"SYSTEMROOT", "WINDIR", "TMPDIR", "TMP", "TEMP", "COMSPEC", "PATHEXT"} {
		if v, ok := os.LookupEnv(k); ok {
			cmd.Env = append(cmd.Env, k+"="+v)
		}
	}
	out, err := cmd.Output()
	if err != nil {
		return errors.New("could not verify selected staged tag absence in the public Git source")
	}
	return checkStageRefs(out, wanted)
}

func publicGitHubOrigin(root string) (string, bool) {
	prefix, _, ok := module.SplitPathVersion(root)
	parts := strings.Split(prefix, "/")
	if !ok || len(parts) != 3 || parts[0] != "github.com" || !gitHubPart.MatchString(parts[1]) || !gitHubPart.MatchString(parts[2]) || strings.HasSuffix(parts[2], ".git") {
		return "", false
	}
	return "https://github.com/" + parts[1] + "/" + parts[2] + ".git", true
}

func checkStageRefs(raw []byte, wanted map[string]string) error {
	seen := map[string]bool{}
	for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) != 2 || !stageObject.MatchString(fields[0]) || wanted[fields[1]] == "" || seen[fields[1]] {
			return errors.New("unexpected or ambiguous public staged Git ref response")
		}
		if wanted[fields[1]] == plan.SourceCandidate {
			return errors.New("staged candidate tag already exists in the public Git source; fetch and verify that immutable tag")
		}
		seen[fields[1]] = true
	}
	for ref, kind := range wanted {
		if kind == plan.SourcePublished && !seen[ref] {
			return errors.New("staged published predecessor tag missing from public Git source")
		}
	}
	return nil
}
