// Package prospective predicts Go module checksums for a reviewed same-commit
// release cohort. It is strictly read-only with respect to the source repo:
// proposed go.sum bytes are a review artifact, not evidence of publication.
package prospective

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"

	"github.com/fastabc/fastrelease/internal/consumer"
	"github.com/fastabc/fastrelease/internal/inventory"
	"github.com/fastabc/fastrelease/internal/plan"
	"golang.org/x/mod/module"
	"golang.org/x/mod/sumdb/dirhash"
	modzip "golang.org/x/mod/zip"
)

const Scope = "prospective-same-commit-checksums"

type Request struct {
	Ref, Version string
}

type ModuleResult struct {
	Directory string `json:"directory"`
	Module    string `json:"module"`
	Version   string `json:"version"`
	Checksum
	GoSumPath           string   `json:"go_sum_path"`
	GoSumAdditions      []string `json:"go_sum_additions,omitempty"`
	ProposedGoSum       string   `json:"proposed_go_sum,omitempty"`
	BaseGoSumSHA256     string   `json:"base_go_sum_sha256"`
	ProposedGoSumSHA256 string   `json:"proposed_go_sum_sha256"`
	tree                string
}

type Report struct {
	Scope        string `json:"scope"`
	Commit       string `json:"commit"`
	SourceTree   string `json:"source_tree"`
	ProposedTree string `json:"proposed_tree"`
	PolicySHA256 string `json:"policy_sha256"`
	PolicyBlob   string `json:"policy_blob,omitempty"`
	Version      string `json:"version"`
	// Ready means no new internal checksum lines are necessary. It does not
	// attest strict consumer qualification, public tag availability or release.
	Ready   bool           `json:"ready"`
	Modules []ModuleResult `json:"modules"`
}

func digest(b []byte) string { return fmt.Sprintf("%x", sha256.Sum256(b)) }

// Git export-subst can inject commit IDs or refs into archive bytes, making
// a future commit's hash unknowable from its tree. Conservatively refuse any
// committed attribute declaration of export-subst, even in nested modules.
func rejectExportSubst(ctx context.Context, v *vcs, s inventory.Snapshot) error {
	names := []string{}
	for name := range s.Files {
		if path.Base(name) == ".gitattributes" {
			names = append(names, name)
		}
	}
	slices.Sort(names)
	for _, name := range names {
		b, err := v.git(ctx, nil, "cat-file", "blob", s.Files[name])
		if err != nil {
			return err
		}
		for _, line := range strings.Split(string(b), "\n") {
			line = strings.TrimSpace(line)
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			fields := strings.Fields(line)
			for _, field := range fields[1:] {
				attr := strings.TrimLeft(field, "-!")
				if attr == "export-subst" || strings.HasPrefix(attr, "export-subst=") {
					return fmt.Errorf("%s: export-subst is incompatible with prospective commit-independent sums", name)
				}
			}
		}
	}
	return nil
}

func regular(mode string) bool { return mode == "100644" || mode == "100755" }

func validChecksum(s string) bool {
	h, ok := strings.CutPrefix(s, "h1:")
	if !ok {
		return false
	}
	b, err := base64.StdEncoding.Strict().DecodeString(h)
	return err == nil && len(b) == 32 && base64.StdEncoding.EncodeToString(b) == h
}

type sumLedger map[module.Version]string

func parseSums(data []byte) (sumLedger, error) {
	l := sumLedger{}
	for _, line := range strings.Split(string(data), "\n") {
		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}
		if len(f) != 3 || !validChecksum(f[2]) || module.Check(f[0], strings.TrimSuffix(f[1], "/go.mod")) != nil {
			return nil, fmt.Errorf("invalid existing go.sum record")
		}
		key := module.Version{Path: f[0], Version: f[1]}
		if prev, ok := l[key]; ok && prev != f[2] {
			return nil, fmt.Errorf("conflicting committed go.sum records for %s %s", key.Path, key.Version)
		}
		l[key] = f[2]
	}
	return l, nil
}

func sumLines(l sumLedger) []string {
	keys := make([]module.Version, 0, len(l))
	for key := range l {
		keys = append(keys, key)
	}
	// Match cmd/go's go.sum ordering, including semver and /go.mod suffixes.
	module.Sort(keys)
	lines := make([]string, 0, len(keys))
	for _, key := range keys {
		lines = append(lines, key.Path+" "+key.Version+" "+l[key])
	}
	return lines
}

func proposeSums(m inventory.Module, current []byte, upstream map[string]ModuleResult) ([]byte, []string, error) {
	l, err := parseSums(current)
	if err != nil {
		return nil, nil, err
	}
	added := sumLedger{}
	ensure := func(key module.Version, expected string, required bool) error {
		if got, ok := l[key]; ok {
			if got != expected {
				return fmt.Errorf("committed checksum conflicts with expected frozen archive for %s %s", key.Path, key.Version)
			}
		} else if required {
			l[key], added[key] = expected, expected
		}
		return nil
	}
	for _, r := range m.Manifest.Require {
		name, pin := r.Mod.Path, r.Mod.Version
		if _, ok := m.Requires[name]; !ok {
			continue
		}
		up, ok := upstream[name]
		if !ok || up.Version != pin {
			return nil, nil, fmt.Errorf("missing exact prospective upstream %s %s", name, pin)
		}
		if err := ensure(module.Version{Path: name, Version: pin + "/go.mod"}, up.GoModSum, true); err != nil {
			return nil, nil, err
		}
		// Match the strict cohort policy: a /go.mod checksum for every
		// requirement, an archive hash for every direct requirement, and
		// verification of any already-recorded indirect archive checksum.
		if err := ensure(module.Version{Path: name, Version: pin}, up.Sum, !r.Indirect); err != nil {
			return nil, nil, err
		}
	}
	if len(added) == 0 {
		return current, nil, nil
	}
	return []byte(strings.Join(sumLines(l), "\n") + "\n"), sumLines(added), nil
}

func checkAbsentTags(repo string, targets [][]plan.Target) error {
	for _, layer := range targets {
		for _, target := range layer {
			_, exists, err := inventory.ResolveRefOptional(repo, "refs/tags/"+target.Tag)
			if err != nil {
				return err
			}
			if exists {
				return fmt.Errorf("%s: existing local release tag; prospective preparation cannot alter it", target.Tag)
			}
		}
	}
	return nil
}

// candidateParity verifies that the existing independent candidate archiver
// (frozen raw blob materialization + CreateFromDir) can consume the exact
// proposed tree. Git archive attributes, symlinks and other differences must
// not silently produce prospective checksums that candidate cannot validate.
// Materialize the repository once and reuse it for the entire release cohort.
func candidateParity(ctx context.Context, repo, tmp string, source inventory.Snapshot, modules []ModuleResult) error {
	root := filepath.Join(tmp, "candidate-parity")
	if err := os.Mkdir(root, 0700); err != nil {
		return err
	}
	if err := consumer.Materialize(ctx, repo, root, source); err != nil {
		return err
	}
	for _, m := range modules {
		if len(m.GoSumAdditions) > 0 {
			if err := os.WriteFile(filepath.Join(root, filepath.FromSlash(m.GoSumPath)), []byte(m.ProposedGoSum), 0600); err != nil {
				return err
			}
		}
		// Same root-LICENSE fallback as consumer.verify's candidate lane.
		if m.Directory != "." && source.Files[path.Join(m.Directory, "LICENSE")] == "" && source.Files["LICENSE"] != "" {
			b, err := os.ReadFile(filepath.Join(root, "LICENSE"))
			if err != nil {
				return err
			}
			if err := os.WriteFile(filepath.Join(root, filepath.FromSlash(m.Directory), "LICENSE"), b, 0600); err != nil {
				return err
			}
		}
	}
	for _, m := range modules {
		if err := ctx.Err(); err != nil {
			return err
		}
		z, err := os.CreateTemp(tmp, "candidate-parity-*.zip")
		if err != nil {
			return err
		}
		err = modzip.CreateFromDir(z, module.Version{Path: m.Module, Version: m.Version},
			filepath.Join(root, filepath.FromSlash(m.Directory)))
		closeErr := z.Close()
		var hash string
		if err == nil && closeErr == nil {
			hash, err = dirhash.HashZip(z.Name(), dirhash.Hash1)
		}
		removeErr := os.Remove(z.Name())
		if err != nil {
			return fmt.Errorf("%s: candidate archive parity: %w", m.Directory, err)
		}
		if closeErr != nil {
			return closeErr
		}
		if removeErr != nil {
			return removeErr
		}
		if hash != m.Sum {
			return fmt.Errorf("%s: canonical VCS archive differs from the current candidate archiver; check archive attributes and layout", m.Directory)
		}
	}
	return nil
}

// Prepare builds a hypothetical Git tree by applying ONLY reviewed missing
// same-repository checksum lines, in dependency order. All writes occur in a
// disposable object database. Existing conflicting hashes are hard failures
// rather than corrections; external checksums are neither invented nor fetched.
func Prepare(ctx context.Context, repo string, rawPolicy []byte, req Request) (Report, error) {
	if req.Version == "" || req.Version == "auto" {
		return Report{}, fmt.Errorf("prepare-checksums requires an explicit release version")
	}
	if req.Ref == "" {
		req.Ref = "HEAD"
	}
	s, err := inventory.Read(repo, req.Ref)
	if err != nil {
		return Report{}, err
	}
	p, err := plan.Build(s, rawPolicy, req.Version)
	if err != nil {
		return Report{}, err
	}
	if !p.SameCommit || len(p.Targets) == 0 {
		return Report{}, fmt.Errorf("prepare-checksums requires a nonempty same_commit release cohort")
	}
	if err := plan.ValidateReleaseManifests(s, rawPolicy, req.Version); err != nil {
		return Report{}, err
	}
	described, err := plan.Describe(s, rawPolicy, req.Version)
	if err != nil {
		return Report{}, err
	}
	if err := checkAbsentTags(repo, p.Layers); err != nil {
		return Report{}, err
	}
	mods := map[string]inventory.Module{}
	targetVersions := map[string]string{}
	for _, m := range described.Modules {
		mods[m.Dir] = m
		if plan.PublishableRole(m.Role) {
			targetVersions[m.Path] = path.Base(m.Tag)
		}
	}

	tmp, err := os.MkdirTemp("", "fastrelease-prospective-*")
	if err != nil {
		return Report{}, err
	}
	defer os.RemoveAll(tmp)
	v, err := newVCS(ctx, repo, tmp)
	if err != nil {
		return Report{}, err
	}
	if err := rejectExportSubst(ctx, v, s); err != nil {
		return Report{}, err
	}
	source, err := v.git(ctx, nil, "rev-parse", "--verify", s.Commit+"^{tree}")
	if err != nil {
		return Report{}, err
	}
	if _, err := v.git(ctx, nil, "read-tree", s.Commit); err != nil {
		return Report{}, err
	}
	tree, err := v.tree(ctx)
	if err != nil {
		return Report{}, err
	}
	if tree != strings.TrimSpace(string(source)) {
		return Report{}, fmt.Errorf("frozen source tree differs from temporary index")
	}
	out := Report{Scope: Scope, Commit: s.Commit, SourceTree: tree, PolicySHA256: p.PolicySHA256,
		Version: req.Version, Ready: true, Modules: []ModuleResult{}}
	upstream := map[string]ModuleResult{}
	for _, layer := range p.Layers {
		for _, target := range layer {
			m := mods[target.Dir]
			mv := module.Version{Path: m.Path, Version: targetVersions[m.Path]}
			sumPath := path.Join(m.Dir, "go.sum")
			current, mode, exists, err := v.treeFile(ctx, tree, sumPath)
			if err != nil {
				return Report{}, err
			}
			if exists && !regular(mode) {
				return Report{}, fmt.Errorf("%s: go.sum is not a regular file", m.Dir)
			}
			proposed, added, err := proposeSums(m, current, upstream)
			if err != nil {
				return Report{}, fmt.Errorf("%s: %w", m.Dir, err)
			}
			result := ModuleResult{Directory: m.Dir, Module: mv.Path, Version: mv.Version,
				GoSumPath: sumPath, GoSumAdditions: added, BaseGoSumSHA256: digest(current),
				ProposedGoSumSHA256: digest(proposed)}
			if len(added) > 0 {
				out.Ready = false
				result.ProposedGoSum = string(proposed)
				if err := v.setSum(ctx, sumPath, mode, proposed); err != nil {
					return Report{}, err
				}
				tree, err = v.tree(ctx)
				if err != nil {
					return Report{}, err
				}
			}
			result.Checksum, err = v.hashArchive(ctx, tree, m.Dir, mv)
			if err != nil {
				return Report{}, fmt.Errorf("%s: %w", m.Dir, err)
			}
			result.tree = tree
			upstream[m.Path] = result
			out.Modules = append(out.Modules, result)
		}
	}
	out.ProposedTree = tree

	// A nested module, export-ignore or other archive overlap must not cause
	// a downstream go.sum addition to change an already-hashed upstream
	// archive. Re-read the final hypothetical tree, never trust ordering alone.
	for _, result := range out.Modules {
		if result.tree == tree {
			continue
		}
		final, err := v.hashArchive(ctx, tree, result.Directory,
			module.Version{Path: result.Module, Version: result.Version})
		if err != nil {
			return Report{}, fmt.Errorf("%s: final prospective archive: %w", result.Directory, err)
		}
		if final != result.Checksum {
			return Report{}, fmt.Errorf("%s: upstream archive changed after downstream checksum additions (nested module/archive overlap)", result.Directory)
		}
	}
	if err := candidateParity(ctx, repo, tmp, s, out.Modules); err != nil {
		return Report{}, err
	}
	if err := checkAbsentTags(repo, p.Layers); err != nil {
		return Report{}, err
	}
	return out, nil
}

// ExpectedArchive computes the canonical Go zip and manifest checksums of an
// existing frozen source commit without any prospective overlays. It is useful
// for independent parity checks, not a substitute for proxy/SumDB provenance.
func ExpectedArchive(ctx context.Context, repo, ref, dir string, mv module.Version) (Checksum, error) {
	if ref == "" {
		ref = "HEAD"
	}
	s, err := inventory.Read(repo, ref)
	if err != nil {
		return Checksum{}, err
	}
	if !slices.ContainsFunc(s.Modules, func(m inventory.Module) bool { return m.Dir == dir && m.Path == mv.Path }) {
		return Checksum{}, fmt.Errorf("archive module identity not found in frozen source")
	}
	tmp, err := os.MkdirTemp("", "fastrelease-archive-parity-*")
	if err != nil {
		return Checksum{}, err
	}
	defer os.RemoveAll(tmp)
	v, err := newVCS(ctx, repo, tmp)
	if err != nil {
		return Checksum{}, err
	}
	// Unlike future-commit preparation, a frozen commit's export-subst content
	// could depend on decorations (refs) absent in this isolated Git store.
	// Refuse it as well rather than claim unreliable parity.
	if err := rejectExportSubst(ctx, v, s); err != nil {
		return Checksum{}, err
	}
	return v.hashArchive(ctx, s.Commit, dir, mv)
}
