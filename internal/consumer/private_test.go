package consumer

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/fastabc/fastrelease/internal/prospective"
	"github.com/fastabc/fastrelease/internal/releasecontrol"
	"golang.org/x/mod/module"
)

const testPrivateRepo = "example/privatesdk"
const testPrivateRoot = "github.com/" + testPrivateRepo

type privateTransport func(*http.Request) (*http.Response, error)

func (f privateTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestPrivateRemoteProof(t *testing.T) {
	ctx := context.Background()
	p := PrivateOrigin{Repository: testPrivateRepo, Commit: strings.Repeat("c", 40), AllowedSigners: "fixture", Principal: "user@example.test"}
	req := Request{Published: true, Network: true, TrustFixtures: true, Version: "v0.1.0"}
	if e := p.validate(req, testPrivateRoot); e != nil {
		t.Fatal(e)
	}
	for _, bad := range []string{"github.com/example/other", testPrivateRoot + "more", testPrivateRoot + "/sub"} {
		if p.validate(req, bad) == nil {
			t.Fatal("accepted wrong policy root")
		}
	}
	req.Published = false
	if p.validate(req, testPrivateRoot) == nil {
		t.Fatal("private candidate fallback")
	}
	oid := strings.Repeat("a", 40)
	for _, tc := range []struct {
		visibility, repo, kind, id string
		ok                         bool
	}{
		{"private", testPrivateRepo, "tag", oid, true}, {"public", testPrivateRepo, "tag", oid, false}, {"private", "other/repo", "tag", oid, false}, {"private", testPrivateRepo, "commit", oid, false}, {"private", testPrivateRepo, "tag", strings.Repeat("b", 40), false},
	} {
		n := 0
		tr := privateTransport(func(r *http.Request) (*http.Response, error) {
			n++
			if r.Method != "GET" || r.URL.Host != "api.github.com" || r.Header.Get("Authorization") != "Bearer fake" {
				t.Fatal("unexpected request")
			}
			var j []byte
			switch r.URL.Path {
			case "/repos/" + testPrivateRepo:
				j, _ = json.Marshal(map[string]any{"visibility": tc.visibility, "private": true, "full_name": tc.repo})
			case "/repos/" + testPrivateRepo + "/git/ref/tags/sub/v0.1.0":
				j, _ = json.Marshal(map[string]any{"ref": "refs/tags/sub/v0.1.0", "object": map[string]string{"type": tc.kind, "sha": tc.id}})
			default:
				t.Fatalf("unexpected route %s", r.URL.Path)
			}
			return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(string(j)))}, nil
		})
		e := p.remoteTag(ctx, &http.Client{Transport: tr}, "fake", "sub/v0.1.0", oid)
		if (e == nil) != tc.ok || (tc.ok && n != 2) {
			t.Fatalf("remote proof %+v: %v", tc, e)
		}
	}
}

func TestPrivateGitDirectAndCanonicalArchive(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	repo := filepath.Join(tmp, "repo")
	os.Mkdir(repo, 0700)
	git := func(dir string, exe string, args ...string) string {
		t.Helper()
		cmd := exec.Command(exe, args...)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(), "HOME="+tmp, "USERPROFILE="+tmp, "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL="+os.DevNull, "GIT_TERMINAL_PROMPT=0")
		b, e := cmd.CombinedOutput()
		if e != nil {
			t.Fatalf("%s %v: %s (%v)", exe, args, b, e)
		}
		return strings.TrimSpace(string(b))
	}
	git(repo, "git", "init", "-q")
	key := filepath.Join(tmp, "test-key")
	git(tmp, "ssh-keygen", "-q", "-t", "ed25519", "-f", key, "-N", "")
	pub, e := os.ReadFile(key + ".pub")
	if e != nil {
		t.Fatal(e)
	}
	trust := filepath.Join(tmp, "allowed_signers")
	if e = write(trust, []byte("user@example.test "+string(pub))); e != nil {
		t.Fatal(e)
	}
	for k, v := range map[string]string{"user.name": "fixture", "user.email": "user@example.test", "user.signingkey": key, "gpg.format": "ssh"} {
		git(repo, "git", "config", k, v)
	}
	for n, b := range map[string]string{"go.mod": "module " + testPrivateRoot + "\n\ngo 1.25.0\n", "core.go": "package core\n", "sub/go.mod": "module " + testPrivateRoot + "/sub\n\ngo 1.25.0\n", "sub/pkg.go": "package sub\n", "LICENSE": "Example license\n"} {
		if e = write(filepath.Join(repo, n), []byte(b)); e != nil {
			t.Fatal(e)
		}
	}
	git(repo, "git", "add", ".")
	git(repo, "git", "commit", "-S", "-qm", "source")
	git(repo, "git", "tag", "-s", "sub/v0.1.0", "-m", "release")
	sha := git(repo, "git", "rev-parse", "HEAD")
	f := frozen{}
	f.mod.Dir = "sub"
	f.mod.Path = testPrivateRoot + "/sub"
	f.ev.Commit = sha
	f.ev.Tag = "sub/v0.1.0"
	if _, e = releasecontrol.TrustedTag(repo, f.ev.Tag, sha, trust, "user@example.test"); e != nil {
		t.Fatal(e)
	}
	for _, bad := range [][3]string{{f.ev.Tag, strings.Repeat("0", 40), "user@example.test"}, {f.ev.Tag, sha, "wrong@example.test"}, {"v0.1.0", sha, "user@example.test"}} {
		if _, e := releasecontrol.TrustedTag(repo, bad[0], bad[1], trust, bad[2]); e == nil {
			t.Fatal("mismatched source accepted")
		}
	}
	git(repo, "git", "tag", "v0.1.1")
	if _, e = releasecontrol.TrustedTag(repo, "v0.1.1", sha, trust, "user@example.test"); e == nil {
		t.Fatal("lightweight tag accepted")
	}

	work := filepath.Join(tmp, "work")
	if e = write(filepath.Join(work, "go.mod"), []byte("module example.invalid/resolver\n\ngo 1.25.0\n")); e != nil {
		t.Fatal(e)
	}
	cache := filepath.Join(work, "cache")
	t.Cleanup(func() { Cleanup(cache) })
	s := sandbox{dir: tmp, gobin: filepath.Join(runtime.GOROOT(), "bin", "go"), build: filepath.Join(tmp, "build")}
	if runtime.GOOS == "windows" {
		s.gobin += ".exe"
	}
	cmd := exec.Command(s.gobin, "mod", "download", "-json", f.mod.Path+"@v0.1.0")
	cmd.Dir = work
	env := s.privateDownloadEnv(work, cache, testPrivateRoot, "dummy-test-secret")
	// The file-only mapping exists only in this controlled test; the direct
	// resolver still records the canonical original Git URL and tag. No release
	// command accepts a mirror, an arbitrary Git config or caller-side rewrites.
	cmd.Env = append(env, "GIT_ALLOW_PROTOCOL=file", "GIT_CONFIG_COUNT=5", "GIT_CONFIG_KEY_4=url."+fileURL(repo)+".insteadOf", "GIT_CONFIG_VALUE_4=https://"+testPrivateRoot)
	b, e := cmd.CombinedOutput()
	if e != nil {
		t.Fatalf("controlled private direct download: %v %s", e, b)
	}
	sum, e := prospective.ExpectedArchive(ctx, repo, sha, f.mod.Dir, module.Version{Path: f.mod.Path, Version: "v0.1.0"})
	if e != nil {
		t.Fatal(e)
	}
	if _, e = checkPrivateDownload(b, cache, testPrivateRoot, f, "v0.1.0", sum); e != nil {
		t.Fatalf("canonical parity: %v %s", e, b)
	}
	for _, field := range []string{"URL", "Hash", "Ref", "Subdir", "VCS", "Sum", "GoModSum", "Zip", "Replace"} {
		var m map[string]any
		json.Unmarshal(b, &m)
		switch field {
		case "URL", "Hash", "Ref", "Subdir", "VCS":
			m["Origin"].(map[string]any)[field] = "wrong"
		case "Zip":
			m[field] = trust
		case "Replace":
			m[field] = map[string]string{"Path": "example.invalid/other"}
		default:
			m[field] = strings.ReplaceAll(sum.Sum, "h1:", "h1:B")
		}
		bad, _ := json.Marshal(m)
		if _, e = checkPrivateDownload(bad, cache, testPrivateRoot, f, "v0.1.0", sum); e == nil {
			t.Fatalf("accepted invalid %s", field)
		}
	}
}
func TestPrivateNeverSendsPrivateDependencyToPublicProof(t *testing.T) {
	// nil/empty sandbox would fail for any attempted process; an identity error
	// here proves rejection happens before a Go command can send a module name.
	s := sandbox{private: "corp.example/*"}
	for _, p := range []string{"corp.example/sdk", strings.ToUpper(testPrivateRoot) + "/nested"} {
		if e := s.verifyPrivateExternal(context.Background(), testPrivateRoot, ledger{p + " v0.1.0": "x"}); e == nil || !strings.Contains(e.Error(), "cannot use public") {
			t.Fatalf("wrong private guard: %v", e)
		}
	}
}
func TestPrivateProofDoesNotPassCredentialsToFixture(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell-only environment inspection")
	}
	for _, k := range []string{"GH_TOKEN", "GITHUB_TOKEN", "GIT_ASKPASS", "SSH_AUTH_SOCK", "GIT_CONFIG_COUNT", "GIT_CONFIG_KEY_0", "GIT_CONFIG_VALUE_0"} {
		t.Setenv(k, "DO-NOT-FORWARD")
	}
	tmp := t.TempDir()
	b := filepath.Join(tmp, "inspect")
	if e := os.WriteFile(b, []byte("#!/bin/sh\nenv\n"), 0700); e != nil {
		t.Fatal(e)
	}
	s := sandbox{dir: tmp, gobin: b}
	env, e := s.run(context.Background(), tmp, tmp, "file:///offline", "none", false, "env")
	if e != nil {
		t.Fatal(e)
	}
	if strings.Contains(string(env), "DO-NOT-FORWARD") || !strings.Contains(string(env), "GOVCS=*:off") {
		t.Fatal("fixture environment inherited credentials or VCS")
	}
}

func TestPrivateTrustStoreIsExternalAndFrozen(t *testing.T) {
	repo, operator, scratch := t.TempDir(), t.TempDir(), t.TempDir()
	inside := filepath.Join(repo, "chosen-signers")
	if e := write(inside, []byte("repository controls this")); e != nil {
		t.Fatal(e)
	}
	p := PrivateOrigin{AllowedSigners: inside}
	if _, e := p.freezeTrust(repo, scratch); e == nil {
		t.Fatal("candidate-provided trust accepted")
	}
	actual := filepath.Join(operator, "known-signers")
	if e := write(actual, []byte("operator trust")); e != nil {
		t.Fatal(e)
	}
	p.AllowedSigners = actual
	conf, e := p.freezeTrust(repo, scratch)
	if e != nil {
		t.Fatal(e)
	}
	if e = write(actual, []byte("subsequent change")); e != nil {
		t.Fatal(e)
	}
	data, e := os.ReadFile(conf.AllowedSigners)
	if e != nil || string(data) != "operator trust" {
		t.Fatal("trust snapshot changed")
	}
	symlink := filepath.Join(operator, "redirect")
	if os.Symlink(inside, symlink) == nil {
		p.AllowedSigners = symlink
		if _, e := p.freezeTrust(repo, scratch); e == nil {
			t.Fatal("candidate-controlled target accepted")
		}
	}
}

func TestPrivateConsumerRejectsExternalSumConflict(t *testing.T) {
	mod, ver := "example.org/public", "v1.2.3"
	actual := ledger{mod + " " + ver: "zip", mod + " " + ver + "/go.mod": "manifest", testPrivateRoot + " v0.1.0": "private"}
	for _, tc := range []struct {
		zip, mod string
		ok       bool
	}{{"zip", "manifest", true}, {"other", "manifest", false}, {"zip", "other", false}} {
		called := 0
		e := checkPrivateExternalLedger(testPrivateRoot, "", actual, func(m module.Version) (artifact, error) {
			called++
			if m.Path != mod || m.Version != ver {
				t.Fatalf("unexpected public lookup %s", m)
			}
			return artifact{Sum: tc.zip, GoModSum: tc.mod}, nil
		})
		if (e == nil) != tc.ok || called != 1 {
			t.Fatalf("external sum proof called=%d err=%v tc=%+v", called, e, tc)
		}
	}
}

func TestPrivateTagRecheckedAfterCanonicalDownload(t *testing.T) {
	ctx := context.Background()
	p := PrivateOrigin{Repository: testPrivateRepo, Commit: strings.Repeat("c", 40)}
	oid := strings.Repeat("a", 40)
	tag := "sub/v0.1.0"
	for _, tc := range []struct {
		name, secondID, visibility string
		response                   int
		ok                         bool
	}{
		{"stable", oid, "private", 200, true},
		{"same-commit-reannotated", strings.Repeat("b", 40), "private", 200, false},
		{"deleted", oid, "private", 404, false},
		{"visibility-changed", oid, "public", 200, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			readbacks, downloads := 0, 0
			c := &http.Client{Transport: privateTransport(func(r *http.Request) (*http.Response, error) {
				status := 200
				var j []byte
				if r.Header.Get("Cache-Control") != "no-cache" {
					t.Fatal("readback cache was not revalidated")
				}
				switch r.URL.Path {
				case "/repos/" + testPrivateRepo:
					visibility := "private"
					if downloads > 0 {
						visibility = tc.visibility
					}
					j, _ = json.Marshal(map[string]any{"private": visibility == "private", "visibility": visibility, "full_name": testPrivateRepo})
				case "/repos/" + testPrivateRepo + "/git/ref/tags/" + tag:
					readbacks++
					current := oid
					if downloads > 0 {
						current, status = tc.secondID, tc.response
					}
					j, _ = json.Marshal(map[string]any{"ref": "refs/tags/" + tag, "object": map[string]string{"type": "tag", "sha": current}})
				default:
					t.Fatal("unexpected readback")
				}
				return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(string(j)))}, nil
			})}
			a, e := p.withPrivateTag(ctx, c, "fake", tag, oid, func() (artifact, error) {
				if readbacks != 1 {
					t.Fatal("direct download started before verifying initial tag")
				}
				downloads++
				return artifact{Path: testPrivateRoot + "/sub"}, nil
			})
			if downloads != 1 || (e == nil) != tc.ok {
				t.Fatalf("download count=%d, error=%v", downloads, e)
			}
			if tc.ok && (readbacks != 2 || a.Path == "") {
				t.Fatal("successful artifact lacks second readback")
			}
			if !tc.ok && (a.Path != "" || !strings.Contains(e.Error(), "post-download")) {
				t.Fatalf("failed readback admitted artifact: %+v %v", a, e)
			}
		})
	}
}
