// Package consumer verifies an SDK by consuming it outside its source repository.
// The caller must trust the frozen Go sources/fixture; a temporary directory is
// isolation from release state and caches, not a sandbox for arbitrary Go code.
package consumer

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/fastabc/fastrelease/internal/inventory"
	"github.com/fastabc/fastrelease/internal/plan"
)

type Request struct {
	PolicyBlob                                 string
	Staged, Formal, TidyOnly                   bool
	PrivateOrigin                              *PrivateOrigin
	Ref, Version, GoBinary                     string
	Targets                                    []string
	Evidence                                   []byte
	EvidenceSHA256                             string
	Published, Network, TrustFixtures, MatchGo bool
}
type SourceEvidence struct {
	Module     string `json:"module"`
	Version    string `json:"version"`
	Tag        string `json:"tag"`
	Commit     string `json:"commit"`
	SourceKind string `json:"source_kind"`
	Sum        string `json:"sum"`
	GoModSum   string `json:"go_mod_sum"`
}
type TargetResult struct {
	Sources   []SourceEvidence `json:"sources,omitempty"`
	Directory string           `json:"directory"`
	Module    string           `json:"module"`
	Version   string           `json:"version"`
	Commit    string           `json:"commit"`
	Fixture   string           `json:"fixture_blob"`
	Go        string           `json:"go"`
	Tests     int              `json:"tests_passed"`
	Skipped   []string         `json:"tests_skipped,omitempty"`
	Sum       string           `json:"sum"`
	GoModSum  string           `json:"go_mod_sum"`
	// Scope is fixture-tests, or build-only-no-fixture for an explicit
	// build_only_targets entry: compiled and vetted imports, no tests run.
	Scope    string   `json:"scope"`
	Packages []string `json:"packages_built,omitempty"`
}
type Report struct {
	GOOS           string         `json:"goos"`
	GOARCH         string         `json:"goarch"`
	Scope          string         `json:"scope"`
	Version        string         `json:"version"`
	PolicySHA256   string         `json:"policy_sha256"`
	PolicyBlob     string         `json:"policy_blob,omitempty"`
	EvidenceSHA256 string         `json:"evidence_sha256,omitempty"`
	Targets        []TargetResult `json:"targets"`
}
type frozen struct {
	ev   plan.Evidence
	mod  inventory.Module
	tree inventory.Snapshot
}
type sandbox struct{ dir, gobin, cache, build, private, prefetchProxy string }
type policyBits struct {
	FixtureDirect map[string][]string `json:"fixture_direct_requires"`
	Fixtures      map[string]string   `json:"fixtures"`
	Roles         map[string]string   `json:"roles"`
	Module        string              `json:"module"`
	Forbid        map[string][]string `json:"forbid_requires"`
	BuildOnly     []string            `json:"build_only_targets"`
}

func Run(ctx context.Context, repo string, raw []byte, req Request) (out Report, err error) {
	if (len(req.Evidence) == 0) != (req.EvidenceSHA256 == "") {
		return out, errors.New("external evidence requires both data and independent digest")
	}
	if !req.TrustFixtures {
		return out, errors.New("running the committed fixture and its dependencies requires explicit trust")
	}
	if req.Version == "" {
		return out, errors.New("version required")
	}
	if req.Published && (!req.Network || req.Version == "v0.0.0" || strings.Contains(req.Version, "-testrelease")) {
		return out, errors.New("published verification requires an explicit public-network opt-in and a release version")
	}
	if req.Staged && (req.Published || !req.Network) {
		return out, errors.New("staged qualification requires explicit network for public predecessor verification and excludes published mode")
	}
	if req.TidyOnly && req.Published {
		return out, errors.New("tidy check requires a frozen candidate, not published consumer verification")
	}
	if !req.Published && !req.Staged && req.Network {
		return out, errors.New("candidate is strictly offline; do not specify network")
	}
	if req.MatchGo && len(req.Targets) > 0 {
		return out, errors.New("--match-go cannot be combined with --target")
	}
	var pol policyBits
	if err = json.Unmarshal(raw, &pol); err != nil {
		return out, err
	}
	if req.PrivateOrigin != nil {
		if err := req.PrivateOrigin.validate(req, pol.Module); err != nil {
			return out, err
		}
	}
	tmp, err := os.MkdirTemp("", "fastrelease-consumer-*")
	if err != nil {
		return out, err
	}
	defer Cleanup(tmp)
	if req.PrivateOrigin != nil {
		p, e := req.PrivateOrigin.freezeTrust(repo, tmp)
		if e != nil {
			return out, e
		}
		req.PrivateOrigin = &p
	}
	s, err := newSandbox(ctx, tmp, req.GoBinary)
	if err != nil {
		return out, err
	}
	if req.MatchGo {
		req.Targets, err = s.matchGoSelection(ctx, repo, raw, req.Ref, req.Version, req.Published, req.Staged)
		if err != nil {
			return out, err
		}
	}
	// All means all SDKs, never the CLI/application release channels.
	// plan.Check subsequently validates the complete policy and development graph.
	if len(req.Targets) == 0 {
		for dir, role := range pol.Roles {
			if role == "sdk" {
				req.Targets = append(req.Targets, dir)
			}
		}
		slices.Sort(req.Targets)
	}
	if len(req.Targets) == 0 {
		return out, errors.New("no Go SDK consumer targets")
	}
	checked, err := plan.Check(repo, raw, plan.Request{Ref: req.Ref, Version: req.Version, Targets: req.Targets, Published: req.Published, Staged: req.Staged, Strict: (req.Formal || req.TidyOnly) && !req.Published})
	if err != nil {
		return out, err
	}
	checked.PolicyBlob = req.PolicyBlob
	if req.Formal && !req.Published && !req.Staged && !req.TidyOnly {
		if err = assertUntaggedCandidates(repo, checked); err != nil {
			return out, err
		}
	}
	if req.Staged {
		if err = s.assertPublicUntagged(ctx, pol.Module, checked); err != nil {
			return out, err
		}
	}
	supplements := map[string]externalLedgers{}
	if len(req.Evidence) != 0 {
		binding, err := s.evidenceBinding(ctx, checked)
		if err != nil {
			return out, err
		}
		supplements, err = decodeExternalEvidence(req.Evidence, req.EvidenceSHA256, binding, pol.Module, s.private)
		if err != nil {
			return out, err
		}
	}
	out = Report{GOOS: runtime.GOOS, GOARCH: runtime.GOARCH, Scope: "local-file-proxy-candidate", Version: req.Version, PolicySHA256: checked.PolicySHA256, PolicyBlob: req.PolicyBlob, EvidenceSHA256: req.EvidenceSHA256, Targets: []TargetResult{}}
	if req.Published {
		out.Scope = "public-proxy-sumdb-and-direct-origin"
		if req.PrivateOrigin != nil {
			out.Scope = "private-signed-github-origin-and-canonical-archive"
		}
	}
	if req.Staged {
		out.Scope = "staged-frozen-candidate-and-public-tagged-predecessors"
	} else if req.Formal && !req.Published {
		out.Scope = "frozen-release-candidate"
	}
	if req.TidyOnly {
		out.Scope = "frozen-tidy-check"
	}
	byDir := map[string]frozen{}
	byPath := map[string]frozen{}
	trees := map[string]inventory.Snapshot{}
	for _, ev := range checked.Checked {
		if pol.Roles[ev.Dir] != "sdk" {
			return out, fmt.Errorf("%s: independent Go SDK verifier does not verify this role", ev.Dir)
		}

		snap, ok := trees[ev.Commit]
		if !ok {
			snap, err = inventory.Read(repo, ev.Commit)
			if err != nil {
				return out, err
			}
			trees[ev.Commit] = snap
		}
		for _, m := range snap.Modules {
			if m.Dir == ev.Dir {
				f := frozen{ev, m, snap}
				byDir[m.Dir] = f
				byPath[m.Path] = f
				break
			}
		}
	}
	for _, d := range checked.Targets {
		if !req.TidyOnly && byDir[d].ev.Fixture == "" && !slices.Contains(pol.BuildOnly, d) {
			return out, fmt.Errorf("%s: no trusted independent consumer fixture", d)
		}
	}
	source := map[string]string{}
	if !req.Published {
		for sha, tree := range trees {
			root := filepath.Join(tmp, sha)
			if err := Materialize(ctx, repo, root, tree); err != nil {
				return out, err
			}
			source[sha] = root
		}
	}
	pub := map[string]artifact{} // each path checked exactly once in separate, disposable public and direct caches
	for i, d := range checked.Targets {
		f := byDir[d]
		targetDir := filepath.Join(tmp, fmt.Sprintf("target-%d", i))
		var closure []frozen
		seen := map[string]bool{}
		var visit func(frozen) error
		visit = func(n frozen) error {
			if seen[n.mod.Path] {
				return nil
			}
			seen[n.mod.Path] = true
			for dep := range n.mod.Requires {
				v, ok := byPath[dep]
				if !ok {
					return fmt.Errorf("%s: missing frozen closure %s", d, dep)
				}
				if err := visit(v); err != nil {
					return err
				}
			}
			closure = append(closure, n)
			return nil
		}
		if err := visit(f); err != nil {
			return out, err
		}
		result, err := s.verify(ctx, repo, targetDir, source, closure, f, req, pol, pub, supplements[d])
		if err != nil {
			return out, fmt.Errorf("%s: %w", d, err)
		}
		out.Targets = append(out.Targets, result)
	}
	if req.Staged {
		if err = s.assertPublicUntagged(ctx, pol.Module, checked); err != nil {
			return out, err
		}
	}
	buildOnlyCount := 0
	for _, r := range out.Targets {
		if r.Scope == "build-only-no-fixture" {
			buildOnlyCount++
		}
	}
	if buildOnlyCount == len(out.Targets) && buildOnlyCount > 0 {
		out.Scope += "+build-only-no-fixture"
	} else if buildOnlyCount > 0 {
		out.Scope += "+mixed-build-only"
	}
	return out, nil
}

// Cleanup removes a tool-owned temporary tree, including read-only Go cache directories.
func Cleanup(dir string) {
	// The Go module cache uses read-only directories on POSIX.
	_ = filepath.WalkDir(dir, func(p string, d os.DirEntry, e error) error {
		if e == nil && d.IsDir() {
			_ = os.Chmod(p, 0700)
		}
		return nil
	})
	_ = os.RemoveAll(dir)
}
func newSandbox(ctx context.Context, tmp, bin string) (sandbox, error) {
	// Go uses a telemetry mode *file*. An isolated off-mode directory prevents
	// a detached telemetry process from recreating an already deleted scratch HOME.
	td := filepath.Join(tmp, "telemetry")
	if e := write(filepath.Join(td, "mode"), []byte("off\n")); e != nil {
		return sandbox{}, e
	}
	if bin == "" {
		bin = "go"
	}
	bin, err := exec.LookPath(bin)
	if err != nil {
		return sandbox{}, err
	}
	// Resolve shims once, before changing HOME. Only read Go's configuration.
	base := exec.CommandContext(ctx, bin, "env", "-json", "GOROOT", "GOMODCACHE", "GOPRIVATE", "GONOPROXY", "GONOSUMDB")
	base.Dir = tmp
	var inherited []string
	for _, kv := range os.Environ() {
		if !strings.HasPrefix(kv, "GOROOT=") {
			inherited = append(inherited, kv)
		}
	}
	base.Env = append(inherited, "TEST_TELEMETRY_DIR="+td, "GOWORK=off", "GOFLAGS=", "GOTOOLCHAIN=local", "GOPROXY=off")
	b, err := base.Output()
	if err != nil {
		return sandbox{}, err
	}
	var cfg struct{ GOROOT, GOMODCACHE, GOPRIVATE, GONOPROXY, GONOSUMDB string }
	if err = json.Unmarshal(b, &cfg); err != nil {
		return sandbox{}, err
	}
	exe := "go"
	if runtime.GOOS == "windows" {
		exe += ".exe"
	}
	s := sandbox{dir: tmp, gobin: filepath.Join(cfg.GOROOT, "bin", exe), cache: cfg.GOMODCACHE, build: filepath.Join(tmp, "build"), private: strings.Join([]string{cfg.GOPRIVATE, cfg.GONOPROXY, cfg.GONOSUMDB}, ",")}
	return s, nil
}

func (s sandbox) goVersion(ctx context.Context) (string, error) {
	b, err := s.run(ctx, s.dir, filepath.Join(s.dir, "envcache"), "off", "none", false, "env", "GOVERSION")
	if err != nil {
		return "", err
	}
	gov := strings.TrimSpace(string(b))
	if gov == "" {
		return "", errors.New("could not determine Go toolchain version")
	}
	return gov, nil
}

func (s sandbox) matchGoSelection(ctx context.Context, repo string, raw []byte, ref, version string, published, staged bool) ([]string, error) {
	if !published && !staged {
		if ref == "" {
			ref = "HEAD"
		}
		return s.matchGoSDKs(ctx, repo, ref, raw)
	}
	gov, err := s.goVersion(ctx)
	if err != nil {
		return nil, err
	}
	var pol policyBits
	if err = json.Unmarshal(raw, &pol); err != nil {
		return nil, err
	}
	var dirs []string
	for d, role := range pol.Roles {
		if role == "sdk" {
			dirs = append(dirs, d)
		}
	}
	slices.Sort(dirs)
	matrix, err := plan.GitHubMatrix(repo, raw, plan.MatrixRequest{Ref: ref, Version: version, Role: "sdk", GoFloor: gov, Published: published, Staged: staged, Targets: dirs})
	if err != nil {
		return nil, err
	}
	var targets []string
	for _, row := range matrix.Include {
		targets = append(targets, row.Module)
	}
	if len(targets) == 0 {
		return nil, fmt.Errorf("no SDK modules match Go floor %s", gov)
	}
	return targets, nil
}

func (s sandbox) matchGoSDKs(ctx context.Context, repo, ref string, raw []byte) ([]string, error) {
	gov, err := s.goVersion(ctx)
	if err != nil {
		return nil, err
	}
	snap, err := inventory.Read(repo, ref)
	if err != nil {
		return nil, err
	}
	desc, err := plan.Describe(snap, raw, "")
	if err != nil {
		return nil, err
	}
	var targets []string
	for _, m := range desc.Modules {
		if m.Role == "sdk" && plan.Floor(m.Go) == gov {
			targets = append(targets, m.Dir)
		}
	}
	slices.Sort(targets)
	if len(targets) == 0 {
		return nil, fmt.Errorf("no SDK modules match Go floor %s", gov)
	}
	return targets, nil
}
func (s sandbox) run(ctx context.Context, dir, cache, proxy, skip string, public bool, args ...string) ([]byte, error) {
	if public {
		bounded, cancel := context.WithTimeout(ctx, 2*time.Minute)
		defer cancel()
		ctx = bounded
	}
	cmd := exec.CommandContext(ctx, s.gobin, args...)
	cmd.WaitDelay = 5 * time.Second
	cmd.Dir = dir
	env := []string{"PATH=" + os.Getenv("PATH"), "GOWORK=off", "GOENV=off", "GOFLAGS=", "GOTOOLCHAIN=local", "GO111MODULE=on", "GOPROXY=" + proxy, "GOMODCACHE=" + cache, "GOPATH=" + filepath.Join(s.dir, "gopath"), "GOCACHE=" + s.build, "GOPRIVATE=", "GONOPROXY=none", "GONOSUMDB=" + skip, "GIT_TERMINAL_PROMPT=0", "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=" + os.DevNull, "GIT_ALLOW_PROTOCOL=https", "GIT_NO_REPLACE_OBJECTS=1", "HOME=" + filepath.Join(s.dir, "home"), "USERPROFILE=" + filepath.Join(s.dir, "home"), "TEST_TELEMETRY_DIR=" + filepath.Join(s.dir, "telemetry"), "GOINSECURE=", "GOVCS=*:off"}
	for _, k := range []string{"SYSTEMROOT", "WINDIR", "TMPDIR", "TMP", "TEMP", "COMSPEC", "PATHEXT", "SDKROOT", "DEVELOPER_DIR"} {
		if v, ok := os.LookupEnv(k); ok {
			env = append(env, k+"="+v)
		}
	}
	if public {
		env = append(env, "GOSUMDB=sum.golang.org", "GOVCS=*:git")
	} else {
		env = append(env, "GOSUMDB=sum.golang.org http://127.0.0.1:0")
	}
	cmd.Env = env
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	b, e := cmd.Output()
	if e != nil {
		return nil, goCommandError(args[0], ctx.Err(), e, stderr.String(), string(b))
	}
	return b, nil
}

// Preserve a reported integrity failure even when the per-route timeout
// fires at the same time. A timeout may authorize a transport fallback; an
// explicitly reported checksum/signature failure never does.
func goCommandError(command string, contextErr, processErr error, stderr, stdout string) error {
	if integrityFailure(strings.ToLower(stderr)) || integrityFailure(strings.ToLower(stdout)) {
		return fmt.Errorf("go %s: integrity verification failed", command)
	}
	if contextErr != nil {
		return fmt.Errorf("go %s: %w", command, contextErr)
	}
	msg := strings.TrimSpace(stderr)
	if msg == "" {
		msg = strings.TrimSpace(stdout)
	}
	if len(msg) > 2700 {
		msg = msg[:2700]
	}
	return fmt.Errorf("go %s: %w: %s", command, processErr, msg)
}

func fileURL(dir string) string {
	p := filepath.ToSlash(dir)
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	return strings.NewReplacer(",", "%2C", "|", "%7C").Replace((&url.URL{Scheme: "file", Path: p}).String())
}
