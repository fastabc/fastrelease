// The only executable write adapter is the self-contained synthetic rehearsal.
// Its paths, signing key, tags and gate evidence are generated internally; it
// cannot be pointed at a checkout, real remote or public Release API.
package releasecontrol

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

const fixturePrincipal = "fastrelease-rehearsal@example.invalid"

type rehearsal struct {
	root, work, bare, trust, sha string
	tags                         []string
	eventTags                    map[string]bool
	env                          []string
}
type fixturePreview struct {
	Scope   string   `json:"scope"`
	Action  string   `json:"action"`
	Commit  string   `json:"commit"`
	Tags    []string `json:"tags"`
	Objects []string `json:"objects,omitempty"`
}

func (p fixturePreview) digest() string {
	b, _ := json.Marshal(p)
	return fmt.Sprintf("%x", sha256.Sum256(b))
}

type rehearsalResult struct {
	Scope              string     `json:"scope"`
	SignedCommit       bool       `json:"signed_commit"`
	Batches            [][]string `json:"batches"`
	SignedTags         int        `json:"signed_tags"`
	MatchingRemoteTags int        `json:"matching_bare_tags"`
	RecoveryReused     int        `json:"recovery_reused_tags"`
	ConflictRejected   bool       `json:"conflict_rejected"`
}

func (r *rehearsal) cmd(exe string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, exe, args...)
	cmd.Dir = r.root
	cmd.Env = r.env
	b, e := cmd.Output()
	if e != nil {
		return nil, errors.New("isolated rehearsal command failed")
	}
	return b, nil
}
func (r *rehearsal) git(args ...string) ([]byte, error) {
	return r.cmd("git", append([]string{"--no-replace-objects", "-C", r.work, "-c", "core.hooksPath=" + filepath.Join(r.root, "empty")}, args...)...)
}
func initRehearsal() (*rehearsal, error) {
	root, e := os.MkdirTemp("", "fastrelease-rehearsal-")
	if e != nil {
		return nil, e
	}
	done := false
	defer func() {
		if !done {
			os.RemoveAll(root)
		}
	}()
	r := &rehearsal{root: root, work: filepath.Join(root, "work"), bare: filepath.Join(root, "remote.git"), trust: filepath.Join(root, "allowed-signers"), tags: []string{"v0.1.0", "wire/v0.1.0", "a/v0.1.0", "b/v0.1.0", "c/v0.1.0", "d/v0.1.0", "e/v0.1.0"}, eventTags: map[string]bool{}}
	for _, t := range r.tags {
		r.eventTags[t] = true
	}
	empty := filepath.Join(root, "empty")
	for _, dir := range []string{r.work, empty} {
		if e := os.Mkdir(dir, 0700); e != nil {
			return nil, e
		}
	}
	r.env = []string{"PATH=" + os.Getenv("PATH"), "SYSTEMROOT=" + os.Getenv("SYSTEMROOT"), "HOME=" + root, "XDG_CONFIG_HOME=" + root, "USERPROFILE=" + root, "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=" + os.DevNull, "GIT_TEMPLATE_DIR=" + empty, "GIT_TERMINAL_PROMPT=0", "GIT_ALLOW_PROTOCOL=file", "GIT_NO_LAZY_FETCH=1", "LC_ALL=C"}
	if _, e = r.cmd("git", "init", "-q", "--template="+empty, "--bare", r.bare); e != nil {
		return nil, e
	}
	if _, e = r.git("init", "-q", "--template="+empty); e != nil {
		return nil, e
	}
	key := filepath.Join(root, "test-key")
	if _, e = r.cmd("ssh-keygen", "-q", "-t", "ed25519", "-f", key, "-N", ""); e != nil {
		return nil, e
	}
	pub, e := os.ReadFile(key + ".pub")
	if e != nil {
		return nil, e
	}
	if e = os.WriteFile(r.trust, append([]byte(fixturePrincipal+" "), pub...), 0600); e != nil {
		return nil, e
	}
	for k, v := range map[string]string{"user.name": "FastRelease Rehearsal", "user.email": fixturePrincipal, "gpg.format": "ssh", "user.signingkey": key, "commit.gpgSign": "true", "tag.gpgSign": "true"} {
		if _, e = r.git("config", "--local", k, v); e != nil {
			return nil, e
		}
	}
	if _, e = r.git("commit", "--allow-empty", "-qS", "-m", "isolated synthetic candidate"); e != nil {
		return nil, e
	}
	b, e := r.git("rev-parse", "--verify", "HEAD")
	if e != nil {
		return nil, e
	}
	r.sha = strings.TrimSpace(string(b))
	if !oidRE.MatchString(r.sha) || signature(r.work, "commit", r.sha, r.trust, fixturePrincipal) != "verified_ssh" {
		return nil, errors.New("test candidate signature is not verified")
	}
	done = true
	return r, nil
}
func (r *rehearsal) preview(action string, tags []string) (fixturePreview, error) {
	p := fixturePreview{Scope: "synthetic-local-only", Action: action, Commit: r.sha, Tags: slices.Clone(tags)}
	hasEvent := slices.ContainsFunc(tags, func(tag string) bool { return r.eventTags[tag] })
	if action != "tag" && action != "push" || len(tags) == 0 || (hasEvent && len(tags) > 3) {
		return p, errors.New("invalid isolated action or batch size")
	}
	seen := map[string]bool{}
	for _, tag := range tags {
		if seen[tag] || !slices.Contains(r.tags, tag) {
			return p, errors.New("unapproved fixture tag")
		}
		seen[tag] = true
		if action == "push" {
			l := local(r.work, tag)
			if l.state != "annotated" || l.commit != r.sha || signature(r.work, "tag", l.object, r.trust, fixturePrincipal) != "verified_ssh" {
				return p, errors.New("push requires exact signed fixture tags")
			}
			p.Objects = append(p.Objects, l.object)
		}
	}
	return p, nil
}

// apply mutates only the freshly generated fixture. The synthetic scope is
// deliberately not convertible to a production approval. Revalidation occurs
// immediately before mutation; no push uses force or a symbolic ref as source.
func (r *rehearsal) apply(p fixturePreview, approved string, syntheticGates bool) (int, error) {
	if !syntheticGates || p.Scope != "synthetic-local-only" || p.digest() != approved || p.Commit != r.sha {
		return 0, errors.New("synthetic action authorization or gates missing")
	}
	fresh, e := r.preview(p.Action, p.Tags)
	if e != nil || fresh.digest() != approved {
		return 0, errors.New("candidate or tag object changed since preview")
	}
	b, e := r.git("rev-parse", "--verify", "HEAD")
	if e != nil || strings.TrimSpace(string(b)) != r.sha || signature(r.work, "commit", r.sha, r.trust, fixturePrincipal) != "verified_ssh" {
		return 0, errors.New("candidate identity or signature changed")
	}
	status, e := r.git("status", "--porcelain", "--untracked-files=all")
	if e != nil || len(status) != 0 {
		return 0, errors.New("dirty synthetic candidate")
	}
	before, e := readRefs(r.bare, p.Tags, true)
	if e != nil {
		return 0, e
	}
	reused := 0
	var missing []int
	for i, tag := range p.Tags {
		l := local(r.work, tag)
		rr := before[tag]
		if l.state != "absent" && (l.state != "annotated" || l.commit != p.Commit || signature(r.work, "tag", l.object, r.trust, fixturePrincipal) != "verified_ssh") {
			return 0, errors.New("local tag conflict")
		}
		if rr.state != "absent" && (rr.state != "present" || l.state != "annotated" || rr.commit != p.Commit || rr.object != l.object) {
			return 0, errors.New("remote tag conflict")
		}
		switch p.Action {
		case "tag":
			if rr.state != "absent" && l.state == "absent" {
				return 0, errors.New("remote tag needs adoption")
			}
			if l.state == "absent" {
				missing = append(missing, i)
			} else {
				reused++
			}
		case "push":
			if l.object != p.Objects[i] {
				return 0, errors.New("local tag object changed")
			}
			if rr.state == "absent" {
				missing = append(missing, i)
			} else {
				reused++
			}
		}
	}
	if p.Action == "tag" {
		for _, i := range missing {
			tag := p.Tags[i]
			if _, e = r.git("tag", "-s", "-m", "isolated release "+tag, "--", tag, p.Commit); e != nil {
				return reused, e
			}
			l := local(r.work, tag)
			if l.state != "annotated" || l.commit != p.Commit || signature(r.work, "tag", l.object, r.trust, fixturePrincipal) != "verified_ssh" {
				return reused, errors.New("created tag failed readback")
			}
		}
		return reused, nil
	}
	var refs []string
	for _, i := range missing {
		refs = append(refs, p.Objects[i]+":refs/tags/"+p.Tags[i])
	}
	if len(refs) > 0 {
		// A nonzero/timeout push can still have committed. Re-read every exact ref
		// rather than claim rollback or create replacement objects.
		_, e = r.git(append([]string{"push", "--atomic", "--no-follow-tags", "--", r.bare}, refs...)...)
	}
	after, readErr := readRefs(r.bare, p.Tags, true)
	if readErr != nil {
		return reused, errors.New("push outcome unknown: readback failed")
	}
	for i, tag := range p.Tags {
		a := after[tag]
		if a.state != "present" || a.object != p.Objects[i] || a.commit != p.Commit {
			if e != nil {
				return reused, errors.New("push incomplete: replan missing objects")
			}
			return reused, errors.New("push readback mismatch")
		}
	}
	return reused, nil
}
func runRehearsal(w io.Writer) error {
	r, e := initRehearsal()
	if e != nil {
		return e
	}
	defer os.RemoveAll(r.root)
	result := rehearsalResult{Scope: "synthetic-local-only; no production approval or CI/consumer evidence", SignedCommit: true, Batches: [][]string{r.tags[:2], r.tags[2:5], r.tags[5:]}}
	for _, tags := range result.Batches {
		t, e := r.preview("tag", tags)
		if e != nil {
			return e
		}
		if _, e = r.apply(t, t.digest(), true); e != nil {
			return e
		}
		result.SignedTags += len(tags)
		p, e := r.preview("push", tags)
		if e != nil {
			return e
		}
		if _, e = r.apply(p, p.digest(), true); e != nil {
			return e
		}
		result.MatchingRemoteTags += len(tags)
		n, e := r.apply(p, p.digest(), true)
		if e != nil || n != len(tags) {
			return errors.New("fixture recovery did not reuse exact objects")
		}
		result.RecoveryReused += n
	}
	// Deliberately make a second local annotated object with the same peeled
	// commit. The fixture's remote already has the original object.
	tag := r.tags[0]
	if _, e = r.git("tag", "-fs", "-m", "synthetic competing annotation", "--", tag, r.sha); e != nil {
		return e
	}
	p, e := r.preview("push", []string{tag})
	if e != nil {
		return e
	}
	if _, e = r.apply(p, p.digest(), true); e == nil {
		return errors.New("fixture allowed conflicting remote tag")
	}
	result.ConflictRejected = true
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(result)
}
