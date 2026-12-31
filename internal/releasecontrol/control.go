// Package releasecontrol compares immutable Git objects. Its reports describe
// evidence, never confer authority to create tags, push refs or publish releases.
package releasecontrol

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/fastabc/fastrelease/internal/githubapi"
	"github.com/fastabc/fastrelease/internal/inventory"
	"github.com/fastabc/fastrelease/internal/plan"
)

var oidRE = regexp.MustCompile("^(?:[0-9a-f]{40}|[0-9a-f]{64})$")
var slugRE = regexp.MustCompile("^[A-Za-z0-9][A-Za-z0-9-]*/[A-Za-z0-9][A-Za-z0-9_.-]*$")

type State struct {
	Dir             string `json:"dir"`
	Tag             string `json:"tag"`
	Commit          string `json:"commit"`
	CommitSignature string `json:"commit_signature"`
	LocalOID        string `json:"local_tag_oid,omitempty"`
	LocalCommit     string `json:"local_peeled_commit,omitempty"`
	LocalState      string `json:"local_state"`
	TagSignature    string `json:"tag_signature"`
	RemoteState     string `json:"remote_state"`
	RemoteOID       string `json:"remote_tag_oid,omitempty"`
	RemoteCommit    string `json:"remote_peeled_commit,omitempty"`
	CI              string `json:"same_sha_ci"`
	Upstream        string `json:"upstream_consumption"`
	Next            string `json:"next"`
}
type Report struct {
	Action         string     `json:"action"`
	Scope          string     `json:"scope"`
	Repository     string     `json:"repository"`
	Origin         string     `json:"origin_identity"`
	PolicySHA256   string     `json:"policy_sha256"`
	PolicyBlob     string     `json:"policy_blob,omitempty"`
	Binding        string     `json:"preview_sha256"`
	Channel        string     `json:"channel"`
	Release        string     `json:"github_release_readback"`
	ReleaseTitle   string     `json:"expected_release_title,omitempty"`
	ReleaseAssets  string     `json:"github_release_assets,omitempty"`
	ReleaseLatest  string     `json:"github_release_latest,omitempty"`
	RemoteProvider string     `json:"remote_provider,omitempty"`
	Publishable    bool       `json:"authorized_to_write"`
	Gates          []string   `json:"required_gates,omitempty"`
	Targets        []State    `json:"targets"`
	Batches        [][]string `json:"ordered_tag_batches"`
}
type options struct {
	repo, ref, version, tag, policy, signers, principal, base string
	policyPath, policyRef                                     string
	stages                                                    string
	releaseTarget, releaseTitle                               string
	releaseAssets, releaseLatest                              string
	targets                                                   []string
	sshConfig, notes                                          string
	baseTargets, changes                                      []string
	remote                                                    bool
	authenticated                                             bool
}
type observation struct{ state, object, commit string }

func git(repo string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "git", append([]string{"--no-replace-objects", "-C", repo}, args...)...)
	env := slices.DeleteFunc(os.Environ(), func(v string) bool { return strings.HasPrefix(strings.ToUpper(v), "GIT_") })
	cmd.Env = append(env, "GIT_NO_LAZY_FETCH=1", "GIT_TERMINAL_PROMPT=0", "GIT_OPTIONAL_LOCKS=0")
	out, err := cmd.Output()
	if err != nil {
		return nil, errors.New("Git object or repository unavailable")
	}
	return out, nil
}
func identity(s string) string {
	s = strings.TrimSuffix(s, ".git")
	for _, prefix := range []string{"https://github.com/", "ssh://git@github.com/", "git@github.com:"} {
		if v, ok := strings.CutPrefix(s, prefix); ok && slugRE.MatchString(v) {
			return strings.ToLower(v)
		}
	}
	return ""
}
func repoOrigin(repo, slug, config string) string {
	for _, args := range [][]string{{"remote", "get-url", "--all", "origin"}, {"remote", "get-url", "--push", "--all", "origin"}} {
		out, err := git(repo, args...)
		if err != nil {
			return "unavailable"
		}
		for _, u := range strings.Split(strings.TrimSpace(string(out)), "\n") {
			if aliasIdentity(u, config) != slug {
				return "mismatch_or_unverified_alias"
			}
		}
	}
	return "matched"
}
func local(repo, tag string) observation {
	ref := "refs/tags/" + tag
	raw, err := git(repo, "for-each-ref", "--format=%(refname) %(objectname) %(objecttype)", ref)
	if err != nil {
		return observation{state: "unknown"}
	}
	for _, line := range strings.Split(string(raw), "\n") {
		f := strings.Fields(line)
		if len(f) != 3 || f[0] != ref {
			continue
		}
		if !oidRE.MatchString(f[1]) {
			return observation{state: "unknown"}
		}
		if f[2] == "commit" {
			return observation{"lightweight", f[1], f[1]}
		}
		if f[2] != "tag" {
			return observation{"not_commit_tag", f[1], ""}
		}
		data, err := boundedObject(repo, "tag", f[1])
		if err != nil {
			return observation{"unknown", f[1], ""}
		}
		// A trusted annotated tag under the wrong ref is not a trusted release.
		hdr, _, ok := strings.Cut(string(data), "\n\n")
		h := strings.Split(hdr, "\n")
		if !ok || len(h) < 3 || !strings.HasPrefix(h[0], "object ") || h[1] != "type commit" || h[2] != "tag "+tag || !oidRE.MatchString(strings.TrimPrefix(h[0], "object ")) {
			return observation{"invalid_tag_header", f[1], ""}
		}
		id := strings.TrimPrefix(h[0], "object ")
		return observation{"annotated", f[1], id}
	}
	return observation{state: "absent"}
}

// readRefs is deliberately isolated from the target repository and user Git
// configuration: no rewrite, helper or remote command selected by a checkout.
func readRefs(endpoint string, tags []string, localFixture bool) (map[string]observation, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	argv := []string{"-c", "credential.helper=", "-c", "http.followRedirects=false", "ls-remote", "--", endpoint}
	for _, t := range tags {
		argv = append(argv, "refs/tags/"+t, "refs/tags/"+t+"^{}")
	}
	cmd := exec.CommandContext(ctx, "git", argv...)
	dir, err := os.MkdirTemp("", "fastrelease-read-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(dir)
	cmd.Dir = dir
	protocol := "https"
	if localFixture {
		protocol = "file"
	}
	cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "SYSTEMROOT=" + os.Getenv("SYSTEMROOT"), "HOME=" + dir, "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=" + os.DevNull, "GIT_CEILING_DIRECTORIES=" + filepath.Dir(dir), "GIT_PROTOCOL_FROM_USER=0", "GIT_ALLOW_PROTOCOL=" + protocol, "GIT_TERMINAL_PROMPT=0", "LC_ALL=C"}
	raw, err := cmd.Output()
	if err != nil {
		return nil, errors.New("remote readback unavailable")
	}
	m := make(map[string]observation, len(tags))
	for _, t := range tags {
		m[t] = observation{state: "absent"}
	}
	for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		if line == "" {
			continue
		}
		f := strings.Fields(line)
		if len(f) != 2 || !oidRE.MatchString(f[0]) {
			return nil, errors.New("invalid remote response")
		}
		name, ok := strings.CutPrefix(f[1], "refs/tags/")
		if !ok {
			return nil, errors.New("invalid remote ref")
		}
		name, peel := strings.CutSuffix(name, "^{}")
		o, ok := m[name]
		if !ok {
			return nil, errors.New("unexpected remote ref")
		}
		o.state = "present"
		if peel {
			if o.commit != "" {
				return nil, errors.New("duplicate peeled ref")
			}
			o.commit = f[0]
		} else {
			if o.object != "" {
				return nil, errors.New("duplicate remote ref")
			}
			o.object = f[0]
		}
		m[name] = o
	}
	for t, o := range m {
		if o.state == "present" && o.object == "" {
			return nil, errors.New("peeled ref without object")
		}
		if o.state == "present" && o.commit == "" {
			o.state = "unpeeled"
			m[t] = o
		}
	}
	return m, nil
}
func evaluate(t State) string {
	if t.LocalState == "unknown" || t.RemoteState == "unknown" {
		return "readback_required"
	}
	if t.LocalState != "absent" && (t.LocalState != "annotated" || t.LocalCommit != t.Commit) {
		return "stop_local_conflict"
	}
	if t.RemoteState == "unpeeled" || (t.RemoteState == "present" && (t.RemoteCommit != t.Commit || (t.LocalOID != "" && t.RemoteOID != t.LocalOID))) {
		return "stop_remote_conflict"
	}
	if t.RemoteState == "not_read" {
		return "read_remote_before_deciding"
	}
	if t.RemoteState == "present" && t.LocalState == "absent" {
		return "verify_remote_object_before_adoption"
	}
	if t.CommitSignature != "verified_ssh" {
		return "verify_commit_signature"
	}
	if t.LocalState == "absent" {
		return "collect_gates_before_signed_tag"
	}
	if t.TagSignature != "verified_ssh" {
		return "verify_tag_signature"
	}
	if t.RemoteState == "absent" {
		return "collect_gates_before_pushing_exact_object"
	}
	return "tag_matches_verify_consumer_ci_and_release"
}
func stage(repo, base, head string, changes []string) error {
	if !oidRE.MatchString(base) || base == head {
		return errors.New("base commit must be a distinct full commit ID")
	}
	if _, err := git(repo, "merge-base", "--is-ancestor", base, head); err != nil {
		return errors.New("base is not an available ancestor")
	}
	allow := map[string]bool{}
	for _, f := range changes {
		if (filepath.Base(f) != "go.mod" && filepath.Base(f) != "go.sum") || filepath.ToSlash(filepath.Clean(f)) != f || strings.HasPrefix(f, "../") || filepath.IsAbs(f) || strings.ContainsAny(f, "\\:\x00") {
			return errors.New("only exact repository-relative Go manifest paths may change")
		}
		allow[f] = true
	}
	raw, err := git(repo, "diff", "--no-ext-diff", "--no-textconv", "--no-renames", "--name-only", "-z", base, head, "--")
	if err != nil {
		return err
	}
	var changed []string
	for _, f := range bytes.Split(raw, []byte{0}) {
		if len(f) == 0 {
			continue
		}
		if !allow[string(f)] {
			return errors.New("staged candidate changed files outside approved manifests")
		}
		changed = append(changed, string(f))
	}
	if len(changed) == 0 {
		return nil
	}
	return verifyManifestTransitions(repo, base, head, changed)
}
func inspect(action string, o options) (Report, error) {
	var r Report
	commit, err := inventory.Resolve(o.repo, o.ref)
	if err != nil {
		return r, err
	}
	o.ref = commit
	policyRef := o.policyRef
	if policyRef == "" && o.policyPath != "" {
		policyRef = o.ref
	}
	raw, meta, err := inventory.LoadPolicy(o.repo, o.policy, o.policyPath, policyRef)
	if err != nil || raw == nil {
		if err != nil {
			return r, err
		}
		return r, errors.New("cannot read reviewed policy")
	}
	if o.tag != "" {
		dir, v, err := plan.ParseTag(raw, o.tag)
		if err != nil {
			return r, err
		}
		if len(o.targets) != 0 || (o.version != "" && o.version != v) {
			return r, errors.New("--tag determines target and version")
		}
		o.targets = []string{dir}
		o.version = v
	}
	if o.version == "auto" {
		if action != "status" {
			return r, errors.New("--version auto is only permitted for read-only status previews")
		}
		resolved, err := plan.ResolveVersion(o.repo, o.ref, raw, o.version)
		if err != nil {
			return r, err
		}
		o.version = resolved
	}
	s, err := inventory.Read(o.repo, o.ref)
	if err != nil {
		return r, err
	}
	p, err := plan.BuildSelected(s, raw, o.version, o.targets)
	if err != nil {
		return r, err
	}
	slug := ""
	for _, m := range s.Modules {
		if m.Dir == "." {
			parts := strings.Split(m.Path, "/")
			if len(parts) >= 3 && parts[0] == "github.com" && slugRE.MatchString(parts[1]+"/"+parts[2]) {
				slug = strings.ToLower(parts[1] + "/" + parts[2])
			}
		}
	}
	if slug == "" {
		return r, errors.New("no GitHub repository identity from root Go module")
	}
	if (o.signers == "") != (o.principal == "") {
		return r, errors.New("--allowed-signers and --principal must be supplied together")
	}
	r = Report{Action: action, Scope: "read-only-preview", Repository: slug, Origin: repoOrigin(o.repo, slug, o.sshConfig), PolicySHA256: p.PolicySHA256, PolicyBlob: meta.Blob, Gates: p.Gates, Channel: "git-tags", Release: "not_read", Targets: []State{}, Batches: [][]string{}}
	noteDigest := ""
	if o.notes != "" {
		if action != "publish" {
			return r, errors.New("--release-notes is only for GitHub publish previews")
		}
		b, e := smallFile(o.notes, 1<<20)
		if e != nil {
			return r, errors.New("cannot read reviewed release notes")
		}
		noteDigest = fmt.Sprintf("%x", sha256.Sum256(b))
	}
	releaseTag := ""
	title := o.releaseTitle
	var expectedAssets []expectedAsset
	if o.authenticated && !o.remote {
		return r, errors.New("--github-authenticated requires --remote-readback")
	}
	if o.releaseLatest != "" && o.releaseLatest != "true" && o.releaseLatest != "false" {
		return r, errors.New("--release-latest must be true or false")
	}
	if action == "publish" {
		if o.releaseAssets != "" {
			expectedAssets, err = readAssetPolicy(o.releaseAssets)
			if err != nil {
				return r, err
			}
			r.ReleaseAssets = "not_read"
		}
		if o.releaseLatest != "" {
			r.ReleaseLatest = "not_read"
		}
		if o.releaseTarget == "" {
			o.releaseTarget = "."
		}
		var pol struct {
			Roles map[string]string `json:"roles"`
		}
		if err := json.Unmarshal(raw, &pol); err != nil {
			return r, err
		}
		role := pol.Roles[o.releaseTarget]
		if (role != "sdk" || o.releaseTarget != ".") && role != "cli" {
			return r, errors.New("GitHub page requires root SDK or reviewed CLI target")
		}
		for _, batch := range p.ReleaseBatches {
			for _, t := range batch {
				if t.Dir == o.releaseTarget {
					releaseTag = t.Tag
				}
			}
		}
		if releaseTag == "" {
			return r, errors.New("release target is outside selected closure")
		}
		if title == "" {
			title = defaultReleaseTitle(releaseTag, role)
		}
		r.ReleaseTitle = title
		r.Channel = "github-release:" + role
	} else if title != "" || o.releaseTarget != "" || o.releaseAssets != "" || o.releaseLatest != "" {
		return r, errors.New("release page options require publish")
	}

	baseDirs := map[string]bool{}
	var stageCriteria any
	stageCommits := map[string]string{}
	batches := p.ReleaseBatches
	if o.stages != "" {
		if o.base != "" || len(o.baseTargets)+len(o.changes) > 0 {
			return r, errors.New("choose --stages or --base-commit, not both")
		}
		specs, e := readStages(o.stages)
		if e != nil {
			return r, e
		}
		stageCriteria = specs
		stageCommits, batches, e = freezeStages(o, raw, p, specs)
		if e != nil {
			return r, e
		}
	}
	if o.base != "" || len(o.baseTargets) > 0 || len(o.changes) > 0 {
		if p.SameCommit {
			return r, errors.New("policy requires one commit; staged base is forbidden")
		}
		if o.base == "" || len(o.baseTargets) == 0 {
			return r, errors.New("staged plans require --base-commit and --base-target")
		}
		if err := stage(o.repo, o.base, p.Commit, o.changes); err != nil {
			return r, err
		}
		baseSnap, e := inventory.Read(o.repo, o.base)
		if e != nil {
			return r, e
		}
		bp, e := plan.BuildSelected(baseSnap, raw, o.version, o.targets)
		if e != nil {
			return r, e
		}
		if len(bp.Layers) == 0 || len(p.Layers) == 0 {
			return r, errors.New("missing candidate layers")
		}
		// Staged upstreams may only be independent roots with the same identity in both graphs.
		for _, d := range o.baseTargets {
			if baseDirs[d] || !slices.ContainsFunc(bp.Layers[0], func(t plan.Target) bool { return t.Dir == d }) || !slices.ContainsFunc(p.Layers[0], func(t plan.Target) bool { return t.Dir == d }) {
				return r, errors.New("base target must be a unique independent upstream in both candidates")
			}
			baseDirs[d] = true
		}
	}
	if len(baseDirs) > 0 {
		stageCriteria = []any{o.base, slices.Sorted(slices.Values(o.baseTargets)), slices.Sorted(slices.Values(o.changes))}
		batches = splitBatches(batches, baseDirs)
	}
	signatures := map[string]string{}
	var tags []string
	for _, layer := range batches {
		events := 0
		for _, t := range layer {
			if t.Event {
				events++
			}
		}
		if events > 0 && len(layer) > 3 {
			return r, errors.New("more than three tags in an event-triggering push")
		}
		var batch []string
		for _, t := range layer {
			sha := p.Commit
			if stageCommits[t.Dir] != "" {
				sha = stageCommits[t.Dir]
			}
			if baseDirs[t.Dir] {
				sha = o.base
			}
			batch = append(batch, t.Tag)
			tags = append(tags, t.Tag)
			l := local(o.repo, t.Tag)
			if _, ok := signatures[sha]; !ok {
				signatures[sha] = signature(o.repo, "commit", sha, o.signers, o.principal)
			}
			sig := "not_applicable"
			if l.state == "annotated" {
				sig = signature(o.repo, "tag", l.object, o.signers, o.principal)
			}
			r.Targets = append(r.Targets, State{Dir: t.Dir, Tag: t.Tag, Commit: sha, CommitSignature: signatures[sha], LocalState: l.state, LocalOID: l.object, LocalCommit: l.commit, TagSignature: sig, RemoteState: "not_read", CI: "not_verified", Upstream: "not_verified"})
		}
		if len(batch) > 0 {
			r.Batches = append(r.Batches, batch)
		}
	}
	var remote map[string]observation
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	client := &http.Client{Timeout: 12 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	get := publicGet(client)
	if o.remote {
		r.RemoteProvider = "github_public_https"
		if o.authenticated {
			r.RemoteProvider = "github_authenticated_api"
			get = githubapi.Get
		}
	}
	if o.remote && r.Origin == "matched" {
		if o.authenticated {
			remote, _ = authenticatedRefs(ctx, get, slug, tags)
		} else {
			remote, _ = readRefs("https://github.com/"+slug+".git", tags, false)
		}
	}
	if action == "publish" && o.remote {
		r.Release = "unknown"
		if expectedAssets != nil {
			r.ReleaseAssets = "unknown"
		}
		if o.releaseLatest != "" {
			r.ReleaseLatest = "unknown"
		}
		if remote != nil {
			r.Release, r.ReleaseAssets, r.ReleaseLatest = releaseReadback(ctx, get, slug, releaseTag, title, path.Base(releaseTag), noteDigest, expectedAssets, o.releaseLatest)
		}
	}
	for i := range r.Targets {
		t := &r.Targets[i]
		if o.remote {
			t.RemoteState = "unknown"
			if x, ok := remote[t.Tag]; ok {
				t.RemoteState = x.state
				t.RemoteOID = x.object
				t.RemoteCommit = x.commit
			}
		}
		t.Next = evaluate(*t)
	}
	// Stable candidate binding deliberately excludes observed state: an object
	// appearing during a retry changes evidence, not the intended operation.
	type target struct{ Tag, Commit string }
	var bound []target
	for _, t := range r.Targets {
		bound = append(bound, target{t.Tag, t.Commit})
	}
	digest, _ := json.Marshal([]any{r.Repository, r.PolicySHA256, r.Action, r.Channel, bound, r.Batches, stageCriteria, releaseTag, title, noteDigest, expectedAssets, o.releaseLatest})
	r.Binding = fmt.Sprintf("%x", sha256.Sum256(digest))
	return r, nil
}
func Run(args []string, w, stderr io.Writer) error {
	if len(args) > 0 && args[0] == "rehearse" {
		if len(args) != 2 || args[1] != "--apply-local-fixture" {
			return errors.New("rehearse requires --apply-local-fixture and never accepts repository or remote arguments")
		}
		return runRehearsal(w)
	}

	if len(args) == 0 || !slices.Contains([]string{"status", "tag", "push", "publish"}, args[0]) {
		return errors.New("unknown release control action")
	}
	f := flag.NewFlagSet(args[0], flag.ContinueOnError)
	f.SetOutput(stderr)
	var o options
	f.StringVar(&o.repo, "repo", ".", "Git checkout")
	f.StringVar(&o.ref, "ref", "HEAD", "candidate revision")
	f.StringVar(&o.version, "version", "", "canonical v-prefixed version (or auto for status)")
	f.StringVar(&o.tag, "tag", "", "derive release target and version from a release tag name")
	f.StringVar(&o.policy, "policy", "", "reviewed Go role policy")
	f.StringVar(&o.policyPath, "policy-path", "", "reviewed policy file inside a frozen commit of --repo")
	f.StringVar(&o.policyRef, "policy-ref", "", "commit holding --policy-path (default HEAD)")
	f.BoolVar(&o.remote, "remote-readback", false, "read public GitHub refs over HTTPS (no checkout credentials)")
	f.BoolVar(&o.authenticated, "github-authenticated", false, "explicit GET-only gh readback, including private GitHub repositories")
	f.StringVar(&o.signers, "allowed-signers", "", "trusted OpenSSH allowed signers file")
	f.StringVar(&o.principal, "principal", "", "expected SSH signing principal")
	f.StringVar(&o.releaseTarget, "release-target", "", "publish preview: root SDK directory or CLI directory")
	f.StringVar(&o.releaseTitle, "release-title", "", "exact expected public Release title")
	f.StringVar(&o.releaseAssets, "release-assets", "", "reviewed JSON {schema:1,assets:[{name,sha256,size}]} (explicit empty array for asset-free SDK)")
	f.StringVar(&o.releaseLatest, "release-latest", "", "expected Latest status, true or false")
	f.Func("target", "select a release directory and source closure (repeat)", func(v string) error { o.targets = append(o.targets, v); return nil })
	f.StringVar(&o.sshConfig, "ssh-config", "", "optional declarative OpenSSH config for origin alias identity; complex configs fail closed")
	f.StringVar(&o.notes, "release-notes", "", "reviewed expected GitHub SDK release body, compared byte-for-byte")
	f.StringVar(&o.stages, "stages", "", "reviewed JSON array of {commit,targets,allow_changes} in publication order")
	f.StringVar(&o.base, "base-commit", "", "full upstream commit for staged candidates")
	f.Func("base-target", "independent upstream directory (repeat)", func(s string) error { o.baseTargets = append(o.baseTargets, s); return nil })
	f.Func("allow-change", "exact intermediate go.mod/go.sum path (repeat)", func(s string) error { o.changes = append(o.changes, s); return nil })
	if err := f.Parse(args[1:]); err != nil {
		return err
	}
	if f.NArg() != 0 || (o.version == "" && o.tag == "") || (o.policy == "" && o.policyPath == "") {
		return errors.New("release preview requires --version or --tag, --policy or --policy-path, and no positional arguments")
	}
	r, err := inspect(args[0], o)
	if err != nil {
		return err
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(r)
}
