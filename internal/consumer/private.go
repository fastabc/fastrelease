// Explicit private GitHub strategy. No automatic fallback from public proof.
package consumer

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/fastabc/fastrelease/internal/prospective"
	"github.com/fastabc/fastrelease/internal/releasecontrol"
	"golang.org/x/mod/module"
)

type PrivateOrigin struct {
	Repository, Commit, AllowedSigners, Principal string
}

var privateRepo = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9-]*/[a-zA-Z0-9][a-zA-Z0-9_.-]*$`)
var fullCommit = regexp.MustCompile(`^([a-f0-9]{40}|[a-f0-9]{64})$`)

func (p PrivateOrigin) validate(req Request, root string) error {
	if !req.Published || !req.Network || !req.TrustFixtures {
		return errors.New("private-origin requires published verify, network and trusted fixtures")
	}
	prefix, _, ok := module.SplitPathVersion(root)
	if !ok || !privateRepo.MatchString(p.Repository) || len(p.Repository) > 200 || strings.HasSuffix(p.Repository, ".git") || prefix != "github.com/"+p.Repository {
		return errors.New("private-origin requires an explicit GitHub owner/repository matching the policy module")
	}
	if !fullCommit.MatchString(p.Commit) || p.AllowedSigners == "" || p.Principal == "" || strings.ContainsAny(p.Principal, "\r\n\x00") {
		return errors.New("private-origin requires an exact source commit, SSH allowed-signers file and principal")
	}
	return nil
}

// Snapshot the operator's trust store outside the reviewed repository. An
// untrusted tag must not be able to nominate or replace its own signing key.
func (p PrivateOrigin) freezeTrust(repo, tmp string) (PrivateOrigin, error) {
	origin, e := filepath.Abs(repo)
	if e != nil {
		return p, e
	}
	origin, e = filepath.EvalSymlinks(origin)
	if e != nil {
		return p, e
	}
	supplied, e := filepath.Abs(p.AllowedSigners)
	if e != nil {
		return p, e
	}
	resolved, e := filepath.EvalSymlinks(supplied)
	if e != nil {
		return p, errors.New("private trust store unavailable")
	}
	for _, name := range []string{supplied, resolved} {
		rel, e := filepath.Rel(origin, name)
		if e == nil && filepath.IsLocal(rel) {
			return p, errors.New("private allowed signers must come from outside the candidate repository")
		}
	}
	st, e := os.Stat(resolved)
	if e != nil || !st.Mode().IsRegular() || st.Size() > 4<<20 {
		return p, errors.New("invalid private trust store file")
	}
	file, e := os.Open(resolved)
	if e != nil {
		return p, errors.New("cannot read private trust store")
	}
	defer file.Close()
	st, e = file.Stat()
	if e != nil || !st.Mode().IsRegular() || st.Size() > 4<<20 {
		return p, errors.New("invalid private trust store file")
	}
	raw, e := io.ReadAll(io.LimitReader(file, (4<<20)+1))
	if e != nil || len(raw) == 0 || len(raw) > 4<<20 {
		return p, errors.New("invalid private trust store")
	}
	p.AllowedSigners = filepath.Join(tmp, "private-allowed-signers")
	if e = write(p.AllowedSigners, raw); e != nil {
		return p, e
	}
	return p, nil
}

// Never pass the token as a CLI argument, in returned errors, or to fixture processes.
func privateToken() (string, error) {
	t := os.Getenv("GH_TOKEN")
	if t == "" {
		t = os.Getenv("GITHUB_TOKEN")
	}
	if t == "" || strings.ContainsAny(t, "\t \r\n\x00") {
		return "", errors.New("private-origin needs an authorized read-only GitHub token in GH_TOKEN or GITHUB_TOKEN")
	}
	return t, nil
}

func escapeTag(tag string) string {
	parts := strings.Split(tag, "/")
	for i := range parts {
		parts[i] = url.PathEscape(parts[i])
	}
	return strings.Join(parts, "/")
}

func privateAPI(ctx context.Context, client *http.Client, endpoint, token string, dst any) error {
	req, e := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if e != nil {
		return errors.New("invalid private origin request")
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("Cache-Control", "no-cache")
	res, e := client.Do(req)
	if e != nil {
		return errors.New("private origin unavailable")
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return fmt.Errorf("private origin readback HTTP %d", res.StatusCode)
	}
	data, e := io.ReadAll(io.LimitReader(res.Body, (1<<20)+1))
	if e != nil || len(data) > 1<<20 || json.Unmarshal(data, dst) != nil {
		return errors.New("invalid private origin response")
	}
	return nil
}

func (p PrivateOrigin) remoteTag(ctx context.Context, client *http.Client, token, tag, oid string) error {
	base := "https://api.github.com/repos/" + p.Repository
	var meta struct {
		FullName   string `json:"full_name"`
		Private    bool
		Visibility string
	}
	if e := privateAPI(ctx, client, base, token, &meta); e != nil {
		return e
	}
	if meta.FullName != p.Repository || !meta.Private || meta.Visibility != "private" {
		return errors.New("authenticated private repository identity/visibility mismatch")
	}
	var ref struct {
		Ref    string
		Object struct{ Type, SHA string }
	}
	// Tags are policy-derived Go module versions and directory names; escape each
	// path component individually so a repository name can never redirect a request.
	if e := privateAPI(ctx, client, base+"/git/ref/tags/"+escapeTag(tag), token, &ref); e != nil {
		return e
	}
	if ref.Ref != "refs/tags/"+tag || ref.Object.Type != "tag" || ref.Object.SHA != oid {
		return errors.New("remote private annotated tag object differs from verified local tag")
	}
	return nil
}

func (s sandbox) privateArchive(ctx context.Context, repo string, f frozen, ver string, p PrivateOrigin) (artifact, error) {
	if f.ev.Commit != p.Commit || !isSameRepo("github.com/"+p.Repository, f.mod.Path) {
		return artifact{}, errors.New("private source commit or module is outside authorized origin")
	}
	oid, e := releasecontrol.TrustedTag(repo, f.ev.Tag, p.Commit, p.AllowedSigners, p.Principal)
	if e != nil {
		return artifact{}, e
	}
	expected, e := prospective.ExpectedArchive(ctx, repo, p.Commit, f.mod.Dir, module.Version{Path: f.mod.Path, Version: ver})
	if e != nil {
		return artifact{}, e
	}
	token, e := privateToken()
	if e != nil {
		return artifact{}, e
	}
	c := &http.Client{Timeout: 25 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return p.withPrivateTag(ctx, c, token, f.ev.Tag, oid, func() (artifact, error) {
		return s.downloadPrivateArchive(ctx, f, ver, p, token, expected)
	})
}

// Go's Origin.Hash identifies the peeled commit, not the annotated tag
// object. Check the exact object before AND after the verified download so
// a replacement annotation on the same commit cannot pass.
func (p PrivateOrigin) withPrivateTag(ctx context.Context, c *http.Client, token, tag, oid string, download func() (artifact, error)) (artifact, error) {
	if e := p.remoteTag(ctx, c, token, tag, oid); e != nil {
		return artifact{}, e
	}
	a, e := download()
	if e != nil {
		return artifact{}, e
	}
	if e = p.remoteTag(ctx, c, token, tag, oid); e != nil {
		return artifact{}, fmt.Errorf("private post-download source readback: %w", e)
	}
	return a, nil
}

func (s sandbox) downloadPrivateArchive(ctx context.Context, f frozen, ver string, p PrivateOrigin, token string, expected prospective.Checksum) (artifact, error) {
	work, e := os.MkdirTemp(s.dir, "private-source-")
	if e != nil {
		return artifact{}, e
	}
	if e = write(filepath.Join(work, "go.mod"), []byte("module example.invalid/sourceproof\n\ngo 1.25.0\n")); e != nil {
		return artifact{}, e
	}
	cache := filepath.Join(work, "cache")
	root := "github.com/" + p.Repository
	bounded, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(bounded, s.gobin, "mod", "download", "-json", f.mod.Path+"@"+ver)
	cmd.Dir = work
	cmd.WaitDelay = 5 * time.Second
	cmd.Env = s.privateDownloadEnv(work, cache, root, token)
	// Do not forward git/go stderr or JSON errors from an authenticated operation.
	b, e := cmd.Output()
	if e != nil {
		return artifact{}, errors.New("authorized private direct download failed; no public fallback")
	}
	return checkPrivateDownload(b, cache, root, f, ver, expected)
}

func (s sandbox) privateDownloadEnv(work, cache, root, token string) []string {
	env := []string{
		"PATH=" + os.Getenv("PATH"), "HOME=" + work, "USERPROFILE=" + work,
		"GOWORK=off", "GOENV=off", "GOFLAGS=", "GOAUTH=off", "GOTOOLCHAIN=local", "GO111MODULE=on", "GOPROXY=direct", "GOMODCACHE=" + cache, "GOPATH=" + filepath.Join(work, "gopath"), "GOCACHE=" + s.build,
		"GOPRIVATE=" + root, "GONOPROXY=" + root, "GONOSUMDB=" + root, "GOSUMDB=sum.golang.org", "GOVCS=private:git,public:off", "GOINSECURE=", "TEST_TELEMETRY_DIR=" + filepath.Join(s.dir, "telemetry"),
		"GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=" + os.DevNull, "GIT_TERMINAL_PROMPT=0", "GIT_NO_REPLACE_OBJECTS=1", "GIT_ALLOW_PROTOCOL=https", "GIT_CEILING_DIRECTORIES=" + work,
		"GIT_CONFIG_COUNT=4", "GIT_CONFIG_KEY_0=http.https://" + root + ".extraHeader", "GIT_CONFIG_VALUE_0=Authorization: Basic " + base64.StdEncoding.EncodeToString([]byte("x-access-token:"+token)),
		"GIT_CONFIG_KEY_1=http.followRedirects", "GIT_CONFIG_VALUE_1=false", "GIT_CONFIG_KEY_2=credential.helper", "GIT_CONFIG_VALUE_2=", "GIT_CONFIG_KEY_3=init.templateDir", "GIT_CONFIG_VALUE_3=",
	}
	for _, key := range []string{"SYSTEMROOT", "WINDIR", "TMPDIR", "TMP", "TEMP", "COMSPEC", "PATHEXT"} {
		if v, ok := os.LookupEnv(key); ok {
			env = append(env, key+"="+v)
		}
	}
	return env
}
func checkPrivateDownload(b []byte, cache, root string, f frozen, ver string, sum prospective.Checksum) (artifact, error) {
	var a artifact
	var detail struct {
		Origin  struct{ VCS, URL, Subdir, Hash, Ref string }
		Replace *json.RawMessage
	}
	if json.Unmarshal(b, &a) != nil || json.Unmarshal(b, &detail) != nil || detail.Replace != nil {
		return artifact{}, errors.New("invalid private download identity")
	}
	if e := checkDownload(a, f.mod.Path, ver); e != nil {
		return artifact{}, e
	}
	d := f.mod.Dir
	if d == "." {
		d = ""
	}
	o := detail.Origin
	if o.VCS != "git" || o.URL != "https://"+root || o.Subdir != d || o.Hash != f.ev.Commit || o.Ref != "refs/tags/"+f.ev.Tag || a.Sum != sum.Sum || a.GoModSum != sum.GoModSum {
		return artifact{}, errors.New("private direct download differs from signed source, tag or canonical archive checksum")
	}
	cache, e := filepath.EvalSymlinks(cache)
	if e != nil {
		return artifact{}, e
	}
	for _, p := range []string{a.Zip, a.GoMod, a.Info} {
		dest, e := filepath.EvalSymlinks(p)
		if e != nil || !filepath.IsAbs(dest) {
			return artifact{}, errors.New("private direct artifact missing")
		}
		r, e := filepath.Rel(cache, dest)
		st, se := os.Stat(dest)
		if e != nil || !filepath.IsLocal(r) || se != nil || !st.Mode().IsRegular() {
			return artifact{}, errors.New("private direct artifact outside isolated cache")
		}
	}
	return a, nil
}

// All external sums used by the fixture are independently obtained in a clean
// cache with the public SumDB enabled. Private paths never enter this route.
func (s sandbox) verifyPrivateExternal(ctx context.Context, root string, actual ledger) error {
	work := filepath.Join(s.dir, "private-public-proof")
	return checkPrivateExternalLedger(root, s.private, actual, func(m module.Version) (artifact, error) {
		if e := write(filepath.Join(work, "go.mod"), []byte("module example.invalid/externalproof\n\ngo 1.25.0\n")); e != nil {
			return artifact{}, e
		}
		return s.publicEvidenceDownload(ctx, work, filepath.Join(work, "cache"), root, m.Path, m.Version)
	})
}

func checkPrivateExternalLedger(root, private string, actual ledger, obtain func(module.Version) (artifact, error)) error {
	mods := map[module.Version]bool{}
	keys := make([]string, 0, len(actual))
	for k := range actual {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	for _, k := range keys {
		p, v, _ := strings.Cut(k, " ")
		if isSameRepo(root, p) {
			continue
		}
		if isSameRepo(strings.ToLower(root), strings.ToLower(p)) || module.MatchPrefixPatterns(private, p) {
			return errors.New("private external module cannot use public authentication")
		}
		mv := module.Version{Path: p, Version: strings.TrimSuffix(v, "/go.mod")}
		if mods[mv] {
			continue
		}
		mods[mv] = true
		a, e := obtain(mv)
		if e != nil {
			return e
		}
		for key, want := range map[string]string{p + " " + mv.Version: a.Sum, p + " " + mv.Version + "/go.mod": a.GoModSum} {
			if got := actual[key]; got != "" && got != want {
				return errors.New("private consumer external dependency disagrees with public SumDB checksum")
			}
		}
	}
	return nil
}
