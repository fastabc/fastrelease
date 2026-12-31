package consumer

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"

	"github.com/fastabc/fastrelease/internal/inventory"
	"github.com/fastabc/fastrelease/internal/plan"
	"golang.org/x/mod/module"
)

const maxExternalEvidence = 4 << 20

// Evidence is supplemental public external evidence, not release provenance.
// Metadata may be needed transiently during source tidy; fixture archives
// must never be seeded into the source tidy ledger.
type externalEntry struct {
	Target  string `json:"target"`
	Path    string `json:"path"`
	Version string `json:"version"`
	Hash    string `json:"h1"`
}
type externalBinding struct {
	PolicyBlob   string          `json:"policy_blob,omitempty"`
	Commit       string          `json:"commit"`
	PolicySHA256 string          `json:"policy_sha256"`
	Version      string          `json:"version"`
	Go           string          `json:"go"`
	GOOS         string          `json:"goos"`
	GOARCH       string          `json:"goarch"`
	CGO          string          `json:"cgo"`
	Targets      []string        `json:"targets"`
	Closure      []plan.Evidence `json:"closure"`
}
type externalEvidence struct {
	Schema  int             `json:"schema"`
	Scope   string          `json:"scope"`
	Binding externalBinding `json:"binding"`
	Entries []externalEntry `json:"entries"`
}
type externalLedgers struct {
	metadata, fixture ledger
}

func (s sandbox) evidenceBinding(ctx context.Context, checked plan.Report) (externalBinding, error) {
	b, err := s.run(ctx, s.dir, filepath.Join(s.dir, "evidence-env"), "off", "none", false, "env", "-json", "GOVERSION", "CGO_ENABLED")
	if err != nil {
		return externalBinding{}, err
	}
	var env struct {
		GOVERSION, CGO_ENABLED string
	}
	if err := json.Unmarshal(b, &env); err != nil {
		return externalBinding{}, err
	}
	if env.GOVERSION == "" || (env.CGO_ENABLED != "0" && env.CGO_ENABLED != "1") {
		return externalBinding{}, errors.New("cannot determine evidence toolchain")
	}
	targets := slices.Clone(checked.Targets)
	slices.Sort(targets)
	targets = slices.Compact(targets)
	closure := slices.Clone(checked.Checked)
	slices.SortFunc(closure, func(a, b plan.Evidence) int { return strings.Compare(a.Dir, b.Dir) })
	return externalBinding{PolicyBlob: checked.PolicyBlob, Commit: checked.Commit, PolicySHA256: checked.PolicySHA256, Version: checked.Version,
		Go: env.GOVERSION, GOOS: runtime.GOOS, GOARCH: runtime.GOARCH, CGO: env.CGO_ENABLED, Targets: targets, Closure: closure}, nil
}
func evidenceBytes(e externalEvidence) ([]byte, error) {
	b, err := json.Marshal(e)
	if err != nil {
		return nil, err
	}
	if len(b) >= maxExternalEvidence {
		return nil, errors.New("external evidence exceeds size limit")
	}
	return append(b, '\n'), nil
}
func evidenceDigest(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}
func isSameRepo(root, p string) bool {
	prefix, _, ok := module.SplitPathVersion(root)
	return ok && (p == prefix || strings.HasPrefix(p, prefix+"/"))
}
func entryOrder(a, b externalEntry) int {
	if n := strings.Compare(a.Target, b.Target); n != 0 {
		return n
	}
	if n := strings.Compare(a.Path, b.Path); n != 0 {
		return n
	}
	return strings.Compare(a.Version, b.Version)
}

// Strict canonical form also prevents duplicate keys and unknown fields
// from being silently discarded by JSON decoding.
func decodeExternalEvidence(data []byte, digest string, want externalBinding, root, private string) (map[string]externalLedgers, error) {
	if len(data) == 0 || len(data) > maxExternalEvidence || len(digest) != 64 || evidenceDigest(data) != digest {
		return nil, errors.New("external evidence requires matching independent SHA-256 and bounded data")
	}
	var e externalEvidence
	if err := json.Unmarshal(data, &e); err != nil {
		return nil, fmt.Errorf("invalid external evidence: %w", err)
	}
	canonical, err := evidenceBytes(e)
	if err != nil || !bytes.Equal(canonical, data) || e.Schema != 1 || e.Scope != "public-sumdb-external-consumer-evidence" || e.Entries == nil {
		return nil, errors.New("invalid canonical external evidence")
	}
	b1, _ := json.Marshal(e.Binding)
	b2, _ := json.Marshal(want)
	if !bytes.Equal(b1, b2) {
		return nil, errors.New("external evidence binding mismatch (source, policy, version, targets or toolchain)")
	}
	result := map[string]externalLedgers{}
	for _, d := range want.Targets {
		result[d] = externalLedgers{metadata: ledger{}, fixture: ledger{}}
	}
	for i, x := range e.Entries {
		v := strings.TrimSuffix(x.Version, "/go.mod")
		l, ok := result[x.Target]
		if !ok || isSameRepo(root, x.Path) || module.MatchPrefixPatterns(private, x.Path) || module.Check(x.Path, v) != nil || module.CanonicalVersion(v) != v || !validHash(x.Hash) || (i > 0 && entryOrder(e.Entries[i-1], x) >= 0) {
			return nil, errors.New("external evidence contains invalid, duplicate, private or same-repository entry")
		}
		dest := l.fixture
		if strings.HasSuffix(x.Version, "/go.mod") {
			dest = l.metadata
		}
		if err := dest.add(x.Path, x.Version, x.Hash); err != nil {
			return nil, err
		}
	}
	return result, nil
}
func mergeExternal(dst, supplement ledger) error {
	for k, v := range supplement {
		if got := dst[k]; got != "" && got != v {
			return fmt.Errorf("external evidence conflicts with tracked checksum: %s", k)
		}
		dst[k] = v
	}
	return nil
}

// Only exact module identities observed in this target's fresh discovery
// cache are eligible. Do not scan the user's shared module cache.
func discoveredMetadata(cache, root string) ([]module.Version, error) {
	base := filepath.Join(cache, "cache", "download")
	var mods []module.Version
	err := filepath.WalkDir(base, func(p string, d fs.DirEntry, err error) error {
		if errors.Is(err, os.ErrNotExist) && p == base {
			return nil
		}
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		if !strings.HasSuffix(d.Name(), ".mod") || filepath.Base(filepath.Dir(p)) != "@v" {
			return nil
		}
		if !d.Type().IsRegular() {
			return errors.New("non-regular discovery module metadata")
		}
		rel, err := filepath.Rel(base, filepath.Dir(filepath.Dir(p)))
		if err != nil {
			return err
		}
		name, err := module.UnescapePath(filepath.ToSlash(rel))
		if err != nil {
			return err
		}
		v, err := module.UnescapeVersion(strings.TrimSuffix(d.Name(), ".mod"))
		if err != nil {
			return err
		}
		if err = module.Check(name, v); err != nil {
			return err
		}
		if !isSameRepo(root, name) {
			mods = append(mods, module.Version{Path: name, Version: v})
		}
		if len(mods) > 10000 {
			return errors.New("external evidence discovery exceeds module limit")
		}
		return nil
	})
	return mods, err
}

// Independently obtain a checksum under the normal public SumDB policy.
// Prefer direct VCS; use the official Go proxy on availability failure.
// Neither route uses the source go.sum, host cache, private identities or
// user proxy/SumDB overrides. The same trust checks apply to both routes.
func (s sandbox) publicEvidenceDownload(ctx context.Context, dir, cache, root, p, v string) (artifact, error) {
	return s.publicEvidenceDownloadWithHints(ctx, dir, cache, root, p, v, nil)
}

func (s sandbox) publicEvidenceDownloadWithHints(ctx context.Context, dir, cache, root, p, v string, hints evidenceRouteHints) (artifact, error) {
	// GitHub repository names are case-insensitive, even though module paths
	// are not. An alternate casing must not evade the caller's privacy guard.
	githubAliasPrivate := strings.HasPrefix(p, "github.com/") &&
		(isSameRepo(strings.ToLower(root), strings.ToLower(p)) ||
			module.MatchPrefixPatterns(strings.ToLower(s.private), strings.ToLower(p)))
	if githubAliasPrivate || isSameRepo(root, p) || module.MatchPrefixPatterns(s.private, p) || (module.Check(p, v) != nil || module.CanonicalVersion(v) != v) {
		return artifact{}, errors.New("private or same-repository module cannot be sent for external evidence")
	}
	return hints.download(ctx, p, func(attempt context.Context, route string) (artifact, error) {
		return s.downloadArtifactOnce(attempt, dir, cache, p, v, route)
	})
}

func buildEvidence(ctx context.Context, s sandbox, repo string, checked plan.Report, pol policyBits, snapshots map[string]inventory.Snapshot) ([]byte, error) {
	bind, err := s.evidenceBinding(ctx, checked)
	if err != nil {
		return nil, err
	}
	out := externalEvidence{Schema: 1, Scope: "public-sumdb-external-consumer-evidence", Binding: bind, Entries: []externalEntry{}}
	byPath := map[string]frozen{}
	for _, ev := range checked.Checked {
		tree, ok := snapshots[ev.Commit]
		if !ok {
			return nil, errors.New("missing evidence snapshot")
		}
		for _, m := range tree.Modules {
			if m.Dir == ev.Dir {
				byPath[m.Path] = frozen{ev: ev, mod: m, tree: tree}
				break
			}
		}
	}
	proofDir := filepath.Join(s.dir, "external-proof")
	if err = write(filepath.Join(proofDir, "go.mod"), []byte("module example.test/fastrelease-evidence\n\ngo 1.25.0\n")); err != nil {
		return nil, err
	}
	// The preceding ordinary prefetch has warmed normal proxy files. Prefer
	// those bytes during *discovery* to avoid repeatedly transferring large
	// dependency archives; fall back to the caller's regular routing. The
	// positive checksum proof still uses the separate public-only cache.
	proxyEnv, err := runPrefetchGo(ctx, s, s.dir, "env", "GOPROXY")
	if err != nil {
		return nil, err
	}
	discoveryProxy := fileURL(filepath.Join(s.cache, "cache", "download"))
	if fallback := strings.TrimSpace(string(proxyEnv)); fallback != "" {
		discoveryProxy += "," + fallback
	}
	verified := map[module.Version]artifact{}
	hints := evidenceRouteHints{}
	for i, d := range bind.Targets {
		var f frozen
		for _, v := range byPath {
			if v.mod.Dir == d {
				f = v
				break
			}
		}
		if f.mod.Path == "" {
			return nil, errors.New("missing evidence target")
		}
		var closure []frozen
		seen := map[string]bool{}
		paths := map[string]string{}
		var visit func(frozen) error
		visit = func(n frozen) error {
			if seen[n.mod.Path] {
				return nil
			}
			seen[n.mod.Path] = true
			for p := range n.mod.Requires {
				v, ok := byPath[p]
				if !ok {
					return errors.New("missing evidence closure")
				}
				if err := visit(v); err != nil {
					return err
				}
			}
			paths[n.mod.Path] = filepath.Base(n.ev.Tag)
			closure = append(closure, n)
			return nil
		}
		if err = visit(f); err != nil {
			return nil, err
		}
		tracked, err := collect(ctx, repo, closure, paths, pol.Module)
		if err != nil {
			return nil, err
		}
		// Materialize a fresh source tree and use a fresh discovery cache per
		// target so even transient versions (not retained by final MVS) are visible.
		tmp := filepath.Join(s.dir, fmt.Sprintf("evidence-discover-%d", i))
		src := filepath.Join(tmp, "src")
		if err = Materialize(ctx, repo, src, f.tree); err != nil {
			return nil, err
		}
		// Keep every known same-repository module local during discovery;
		// overwrite only the checked closure with its exact per-tag tree.
		// The independent consumer still rejects imports outside the closure.
		localDirs := map[string]string{}
		for _, m := range f.tree.Modules {
			localDirs[m.Path] = filepath.Join(src, filepath.FromSlash(m.Dir))
		}
		materialized := map[string]string{f.ev.Commit: src}
		for _, n := range closure {
			root := materialized[n.ev.Commit]
			if root == "" {
				root = filepath.Join(tmp, "src-"+n.ev.Commit)
				if err = Materialize(ctx, repo, root, n.tree); err != nil {
					return nil, err
				}
				materialized[n.ev.Commit] = root
			}
			localDirs[n.mod.Path] = filepath.Join(root, filepath.FromSlash(n.mod.Dir))
		}
		discovery := s
		discovery.cache = filepath.Join(tmp, "cache")
		discovery.prefetchProxy = discoveryProxy
		if err = prefetchModule(ctx, discovery, tmp, 1, src, f.mod, f.ev.Fixture, repo, localDirs, true, false, func(p string) bool { return isSameRepo(pol.Module, p) }, map[module.Version]bool{}); err != nil {
			return nil, fmt.Errorf("%s evidence discovery: %w", d, err)
		}
		mods, err := discoveredMetadata(discovery.cache, pol.Module)
		if err != nil {
			return nil, err
		}
		needed := map[string]module.Version{}
		for _, m := range mods {
			k := m.Path + " " + m.Version + "/go.mod"
			if tracked[k] == "" {
				needed[k] = m
			}
		}
		// ZIP checksums are admitted only from the independent consumer's own
		// final go.sum and never added to the source tidy ledger.
		b, err := os.ReadFile(filepath.Join(tmp, "consumer-1", "go.sum"))
		if err != nil && !os.IsNotExist(err) {
			return nil, err
		}
		consumer := ledger{}
		if err = consumer.parse(b, nil); err != nil {
			return nil, err
		}
		for k, h := range consumer {
			if h == tracked[k] {
				continue
			}
			p, v, _ := strings.Cut(k, " ")
			if isSameRepo(pol.Module, p) {
				continue
			}
			if tracked[k] != "" {
				return nil, fmt.Errorf("evidence discovery contradicts tracked checksum: %s", k)
			}
			needed[k] = module.Version{Path: p, Version: strings.TrimSuffix(v, "/go.mod")}
		}
		keys := make([]string, 0, len(needed))
		for k := range needed {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		for _, k := range keys {
			m := needed[k]
			a, ok := verified[m]
			if !ok {
				proofCache := filepath.Join(s.dir, "external-verified-cache")
				a, err = s.publicEvidenceDownloadWithHints(ctx, proofDir, proofCache, pol.Module, m.Path, m.Version, hints)
				if err != nil {
					return nil, err
				}
				verified[m] = a
				// Warm via Go from the independently authenticated file proxy,
				// avoiding a second VCS clone/ZIP transfer. Compare both sums
				// rather than trusting whatever was already in the host cache.
				warmed, err := s.downloadArtifact(ctx, proofDir, s.cache, m.Path, m.Version, fileURL(filepath.Join(proofCache, "cache", "download")))
				if err != nil {
					return nil, err
				}
				if warmed.Sum != a.Sum || warmed.GoModSum != a.GoModSum {
					return nil, errors.New("external evidence differs from warmed cache")
				}
			}
			p, v, _ := strings.Cut(k, " ")
			h := a.Sum
			if strings.HasSuffix(v, "/go.mod") {
				h = a.GoModSum
			}
			if got := consumer[k]; got != "" && got != h {
				return nil, fmt.Errorf("discovered consumer checksum contradicts public SumDB: %s", k)
			}
			out.Entries = append(out.Entries, externalEntry{Target: d, Path: p, Version: v, Hash: h})
		}
	}
	slices.SortFunc(out.Entries, entryOrder)
	return evidenceBytes(out)
}

// The caller chooses the output path; never replace a prior evidence file or
// follow a final symlink. The digest is returned only after a successful write.
func writeExternalEvidence(path string, b []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	_, werr := io.Copy(f, bytes.NewReader(b))
	cerr := f.Close()
	if err = errors.Join(werr, cerr); err != nil {
		_ = os.Remove(path)
	}
	return err
}
