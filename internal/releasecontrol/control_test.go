package releasecontrol

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"testing"
)

type fixture struct {
	t   *testing.T
	d   string
	env []string
}

func write(t *testing.T, p, s string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(s), 0600); err != nil {
		t.Fatal(err)
	}
}
func (f fixture) call(exe string, args ...string) string {
	f.t.Helper()
	cmd := exec.Command(exe, args...)
	cmd.Dir = f.d
	cmd.Env = f.env
	b, e := cmd.CombinedOutput()
	if e != nil {
		f.t.Fatalf("%s %q: %v: %s", exe, args, e, b)
	}
	return strings.TrimSpace(string(b))
}
func (f fixture) git(args ...string) string { f.t.Helper(); return f.call("git", args...) }
func newFixture(t *testing.T) fixture {
	t.Helper()
	tmp := t.TempDir()
	d := filepath.Join(tmp, "repo")
	if err := os.Mkdir(d, 0700); err != nil {
		t.Fatal(err)
	}
	f := fixture{t, d, append(os.Environ(), "HOME="+tmp, "GIT_CONFIG_GLOBAL="+os.DevNull, "GIT_CONFIG_NOSYSTEM=1", "GIT_TERMINAL_PROMPT=0")}
	f.git("init", "-q")
	f.git("config", "user.email", "dev@example.test")
	f.git("config", "user.name", "Example")
	f.git("config", "commit.gpgSign", "false")
	f.git("config", "tag.gpgSign", "false")
	write(t, filepath.Join(d, "go.mod"), "module github.com/example/kit\n\ngo 1.25.0\n")
	f.git("add", "go.mod")
	f.git("commit", "-qm", "base")
	return f
}
func TestBareRecoveryAndSignatures(t *testing.T) {
	if _, err := exec.LookPath("ssh-keygen"); err != nil {
		t.Skip("OpenSSH required for signature fixture")
	}
	f := newFixture(t)
	key := filepath.Join(filepath.Dir(f.d), "id_ed25519")
	f.call("ssh-keygen", "-q", "-t", "ed25519", "-f", key, "-N", "")
	pub, err := os.ReadFile(key + ".pub")
	if err != nil {
		t.Fatal(err)
	}
	trust := key + ".allowed"
	write(t, trust, "reviewer@example.test "+string(pub))
	f.git("config", "gpg.format", "ssh")
	f.git("config", "user.signingkey", key)
	f.git("commit", "--allow-empty", "-qS", "-m", "candidate")
	id := f.git("rev-parse", "HEAD")
	if got := signature(f.d, "commit", id, trust, "reviewer@example.test"); got != "verified_ssh" {
		t.Fatal(got)
	}
	if got := signature(f.d, "commit", id, trust, "other@example.test"); got != "untrusted_or_invalid" {
		t.Fatal(got)
	}
	base := f.git("rev-parse", "HEAD^")
	if got := signature(f.d, "commit", base, trust, "reviewer@example.test"); got != "unsigned" {
		t.Fatal(got)
	}
	tag := "v0.1.0"
	f.git("tag", "-s", tag, "-m", "candidate")
	o := local(f.d, tag)
	if o.state != "annotated" || o.commit != id || signature(f.d, "tag", o.object, trust, "reviewer@example.test") != "verified_ssh" {
		t.Fatalf("signed tag: %+v", o)
	}
	f.git("update-ref", "refs/tags/wrong", o.object)
	if wrong := local(f.d, "wrong"); wrong.state != "invalid_tag_header" {
		t.Fatal(wrong)
	}
	remote := filepath.Join(filepath.Dir(f.d), "remote.git")
	f.git("init", "-q", "--bare", remote)
	sample := State{Tag: tag, Commit: id, LocalState: o.state, LocalOID: o.object, LocalCommit: o.commit, CommitSignature: "verified_ssh", TagSignature: "verified_ssh"}
	read := func() observation {
		t.Helper()
		m, e := readRefs(remote, []string{tag}, true)
		if e != nil {
			t.Fatal(e)
		}
		return m[tag]
	}
	observe := func(s State, x observation) string {
		s.RemoteState = x.state
		s.RemoteOID = x.object
		s.RemoteCommit = x.commit
		return evaluate(s)
	}
	if got := observe(sample, read()); got != "collect_gates_before_pushing_exact_object" {
		t.Fatal(got)
	}
	ref := "refs/tags/" + tag
	f.git("push", "--atomic", "--no-follow-tags", remote, ref+":"+ref)
	for range 2 {
		if got := observe(sample, read()); got != "tag_matches_verify_consumer_ci_and_release" {
			t.Fatal(got)
		}
	}
	// Same commit, independently annotated object is NOT resumable.
	f.git("tag", "-fs", tag, "-m", "different message")
	sample.LocalOID = local(f.d, tag).object
	if got := observe(sample, read()); got != "stop_remote_conflict" {
		t.Fatal(got)
	}
	sample.LocalOID = ""
	sample.LocalCommit = ""
	sample.LocalState = "absent"
	if got := observe(sample, read()); got != "verify_remote_object_before_adoption" {
		t.Fatal(got)
	}
	if _, e := readRefs(filepath.Join(filepath.Dir(f.d), "not-a-repo"), []string{tag}, true); e == nil {
		t.Fatal("unavailable remote accepted as missing")
	}
	f.git("tag", "light")
	if l := local(f.d, "light"); l.state != "lightweight" {
		t.Fatal(l)
	}
	if local(f.d, "missing").state != "absent" {
		t.Fatal("expected confirmed local absence")
	}
}
func TestPreviewBatchesStagingAndGuardrails(t *testing.T) {
	f := newFixture(t)
	roles := []string{`".":"sdk"`}
	for _, d := range []string{"a", "b", "c", "d", "e"} {
		write(t, filepath.Join(f.d, d, "go.mod"), "module github.com/example/kit/"+d+"\n\ngo 1.25.0\n\nrequire github.com/example/kit v0.0.1\n")
		roles = append(roles, fmt.Sprintf("%q:%q", d, "sdk"))
	}
	policy := filepath.Join(filepath.Dir(f.d), "policy.json")
	js := `{"module":"github.com/example/kit","roles":{` + strings.Join(roles, ",") + `}}`
	write(t, policy, js)
	f.git("add", ".")
	f.git("commit", "-qm", "modules")
	base := f.git("rev-parse", "HEAD")
	write(t, filepath.Join(f.d, "a", "go.mod"), "module github.com/example/kit/a\n\ngo 1.25.0\n\nrequire github.com/example/kit v0.1.0\n")
	f.git("add", "a/go.mod")
	f.git("commit", "-qm", "pin")
	o := options{repo: f.d, ref: "HEAD", policy: policy, version: "v0.1.0", base: base, baseTargets: []string{"."}, changes: []string{"a/go.mod"}}
	r, e := inspect("push", o)
	if e != nil {
		t.Fatal(e)
	}
	if got := r.Batches; len(got) != 3 || len(got[0]) != 1 || len(got[1]) != 3 || len(got[2]) != 2 {
		t.Fatal(got)
	}
	if r.Publishable || r.Targets[0].Commit != base || r.Targets[1].Commit != f.git("rev-parse", "HEAD") || r.Targets[0].RemoteState != "not_read" {
		t.Fatalf("%+v", r)
	}
	r2, e := inspect("push", o)
	if e != nil || !reflect.DeepEqual(r, r2) {
		t.Fatal("non-deterministic preview", e)
	}
	r3, e := inspect("tag", o)
	if e != nil || r3.Binding == r.Binding {
		t.Fatal("operations not bound separately", e)
	}
	write(t, policy, strings.TrimSuffix(js, "}")+`,"same_commit":true}`)
	if _, e = inspect("tag", o); e == nil {
		t.Fatal("same_commit policy accepted staging")
	}
	write(t, policy, js)
	o.changes = nil
	if _, e = inspect("tag", o); e == nil {
		t.Fatal("unapproved manifest change passed")
	}
	o.changes = []string{"a/go.mod"}
	write(t, filepath.Join(f.d, "new.go"), "package kit\n")
	f.git("add", ".")
	f.git("commit", "-qm", "drift")
	if _, e = inspect("tag", o); e == nil {
		t.Fatal("source drift passed")
	}
	before := f.git("for-each-ref", "--format=%(refname):%(objectname)")
	for _, action := range []string{"tag", "push", "publish"} {
		var out, er bytes.Buffer
		args := []string{action, "--repo", f.d, "--ref", base, "--policy", policy, "--version", "v0.1.0"}
		if e := Run(append(slices.Clone(args), "--apply"), &out, &er); e == nil {
			t.Fatal("apply unexpectedly accepted")
		}
		if e := Run(args, &out, &er); e != nil {
			t.Fatal(e)
		}
	}
	if after := f.git("for-each-ref", "--format=%(refname):%(objectname)"); after != before {
		t.Fatal("preview changed refs")
	}
	// Quiet atomic batching + committed --policy-path preview.
	polQuiet := `{"module":"github.com/example/kit","roles":{` + strings.Join(roles, ",") + `},"same_commit":true,"release_order":"root-last","tag_event_patterns":["v*"]}`
	write(t, filepath.Join(f.d, "tools/policy.json"), polQuiet)
	f.git("add", "tools/policy.json")
	f.git("commit", "-qm", "committed-policy")
	qSHA := f.git("rev-parse", "HEAD")
	// Mutating worktree copy must not affect --policy-path.
	write(t, filepath.Join(f.d, "tools/policy.json"), "{invalid")
	rq, e := inspect("status", options{repo: f.d, ref: qSHA, policyPath: "tools/policy.json", version: "v0.1.0"})
	if e != nil {
		t.Fatal(e)
	}
	if len(rq.Batches) != 2 || len(rq.Batches[0]) != 5 || len(rq.Batches[1]) != 1 || rq.Batches[1][0] != "v0.1.0" || rq.PolicyBlob == "" {
		t.Fatalf("unexpected quiet/policy-path preview: %+v", rq)
	}
	// --tag derives target/version for status; --version auto works for status only.
	rt, e := inspect("status", options{repo: f.d, ref: qSHA, policyPath: "tools/policy.json", tag: "a/v0.1.0"})
	if e != nil || len(rt.Targets) != 1 || rt.Targets[0].Dir != "a" || rt.Targets[0].Tag != "a/v0.1.0" {
		t.Fatalf("status --tag failed: %+v %v", rt, e)
	}
	if _, e := inspect("status", options{repo: f.d, ref: qSHA, policyPath: "tools/policy.json", tag: "a/v0.1.0", targets: []string{"."}}); e == nil {
		t.Fatal("status --tag with --target unexpectedly accepted")
	}
	ra, e := inspect("status", options{repo: f.d, ref: qSHA, policyPath: "tools/policy.json", version: "auto"})
	if e != nil || len(ra.Batches) != 2 || !strings.HasSuffix(ra.Batches[1][0], "-candidate.0") {
		t.Fatalf("status --version auto failed: %+v %v", ra, e)
	}
	for _, action := range []string{"tag", "push", "publish"} {
		if _, e := inspect(action, options{repo: f.d, ref: qSHA, policyPath: "tools/policy.json", version: "auto"}); e == nil {
			t.Fatalf("%s --version auto unexpectedly accepted", action)
		}
	}
}
func TestOriginAliasAndSplitPush(t *testing.T) {
	f := newFixture(t)
	cfg := filepath.Join(filepath.Dir(f.d), "ssh_config")
	write(t, cfg, "Host code-acme\n  HostName github.com\nHost *\n  User git\n")
	f.git("remote", "add", "origin", "git@code-acme:example/kit.git")
	if repoOrigin(f.d, "example/kit", cfg) != "matched" {
		t.Fatal("verified alias rejected")
	}
	if repoOrigin(f.d, "example/kit", "") == "matched" {
		t.Fatal("unchecked alias accepted")
	}
	f.git("remote", "set-url", "--push", "origin", "https://github.com/other/kit.git")
	if repoOrigin(f.d, "example/kit", cfg) == "matched" {
		t.Fatal("split push accepted")
	}
	write(t, cfg, "Match exec touch something\nHost code-acme\n  HostName github.com\n")
	if githubAlias(cfg, "code-acme") {
		t.Fatal("unsupported config accepted")
	}
}
func TestReleaseChannelResponse(t *testing.T) {
	if runtime.GOOS == "js" {
		t.Skip("HTTP fixture unsupported")
	}
	const ver = "v0.1.0"
	digest := fmt.Sprintf("%x", sha256.Sum256([]byte("one\ntwo")))
	for _, tc := range []struct {
		code               int
		body, digest, want string
	}{
		{200, `{"id":1,"tag_name":"v0.1.0","name":"v0.1.0 (SDK)","prerelease":false,"draft":false,"body":"one\ntwo"}`, digest, "metadata_and_notes_match"},
		{200, `{"id":1,"tag_name":"v0.1.0","name":"v0.1.0 (SDK)","prerelease":false,"draft":false,"body":"different"}`, digest, "notes_conflict"},
		{200, `{"id":1,"tag_name":"v0.1.0","name":"v0.1.0 (SDK)","prerelease":false,"draft":false,"body":"different"}`, "", "metadata_matches_notes_not_verified"},
		{200, `{"id":1,"tag_name":"v0.1.0","name":"v0.1.0 (CLI)","prerelease":false,"draft":false,"body":"notes"}`, digest, "metadata_conflict"},
		{200, `{"tag_name":"v0.1.0","name":"v0.1.0 (SDK)","prerelease":false,"draft":false,"body":"one\ntwo"}`, digest, "unknown"},
		{200, `{"id":0,"tag_name":"v0.1.0","name":"v0.1.0 (SDK)","prerelease":false,"draft":false,"body":"one\ntwo"}`, digest, "unknown"},
		{200, `{"id":-1,"tag_name":"v0.1.0","name":"v0.1.0 (SDK)","prerelease":false,"draft":false,"body":"one\ntwo"}`, "", "unknown"},
		{200, `{"tag_name":"v0.1.0"}`, digest, "unknown"}, {404, "", digest, "no_public_release_visible"}, {502, "", digest, "unknown"},
	} {
		sv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != "GET" {
				t.Error(r.Method)
			}
			w.WriteHeader(tc.code)
			fmt.Fprint(w, tc.body)
		}))
		get := func(ctx context.Context, endpoint string, dst any) error {
			return readGitHubURL(ctx, sv.Client(), sv.URL+"/"+endpoint, dst)
		}
		got, _, _ := releaseReadback(t.Context(), get, "example/kit", ver, ver+" (SDK)", ver, tc.digest, nil, "")
		sv.Close()
		if got != tc.want {
			t.Fatalf("%d got %s, want %s", tc.code, got, tc.want)
		}
	}
}
