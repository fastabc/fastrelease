package plan

import (
	"errors"
	"fmt"
	"slices"

	"github.com/fastabc/fastrelease/internal/inventory"
)

type Request struct {
	Ref, Version, Tag string
	Targets           []string
	Strict, Published bool
	// Staged validates frozen release-ready targets against their already-tagged
	// predecessors. It never treats an omitted dependency as an unpublished target.
	Staged bool
	// Internal baseline-inspection options for api-check and prefetch --base.
	// Never enabled by the strict/published `fastrelease check` CLI gate.
	AllowLegacySums       bool
	AllowNewTargets       bool
	AllowExtraPolicyRoles bool
}

const (
	SourceCandidate = "candidate"
	SourcePublished = "published-tag"
)

type Evidence struct {
	SourceKind string `json:"source_kind,omitempty"`
	Dir        string `json:"dir"`
	Tag        string `json:"tag,omitempty"`
	Commit     string `json:"commit"`
	Manifest   string `json:"go_mod_sha256"`
	Fixture    string `json:"fixture_blob,omitempty"`
}

type Report struct {
	Scope        string     `json:"scope"`
	Mode         string     `json:"mode"`
	Commit       string     `json:"inventory_commit"`
	PolicySHA256 string     `json:"policy_sha256"`
	PolicyBlob   string     `json:"policy_blob,omitempty"`
	Version      string     `json:"version,omitempty"`
	Targets      []string   `json:"targets"`
	Checked      []Evidence `json:"checked"`
}

func (r *Request) normalize(p policy) error {
	if r.Staged {
		if p.SameCommit || r.Published || r.Tag != "" || r.AllowLegacySums || r.AllowNewTargets || r.AllowExtraPolicyRoles {
			return errors.New("staged check requires a staged policy, exact version, and explicit candidate source")
		}
		r.Strict = true
	}
	if r.Published && r.Strict {
		return errors.New("choose either --strict or --published")
	}
	if r.Published && (r.Ref != "" || r.Tag != "") {
		return errors.New("--published uses exact local tags and cannot take --ref or --tag")
	}
	if r.Tag != "" {
		dir, v, err := p.parseTag(r.Tag)
		if err != nil {
			return err
		}
		if len(r.Targets) != 0 || (r.Version != "" && p.targetVersion(dir, r.Version) != v) {
			return errors.New("--tag determines target and version")
		}
		r.Targets = []string{dir}
		if r.Version == "" {
			r.Version = v
		}
		r.Strict = true
	}
	if r.Strict || r.Published || r.Version != "" {
		if err := releaseVersion(r.Version); err != nil {
			return err
		}
	}
	if r.AllowNewTargets && len(r.Targets) > 0 {
		filtered := make([]string, 0, len(r.Targets))
		for _, dir := range r.Targets {
			if role := p.Roles[dir]; role != "" && publishable(role) {
				filtered = append(filtered, dir)
			}
		}
		r.Targets = filtered
	} else {
		for _, dir := range r.Targets {
			if p.Roles[dir] == "" {
				return fmt.Errorf("unknown module target %q", dir)
			}
			if !publishable(p.Roles[dir]) {
				return fmt.Errorf("%s: %s module cannot be a release target", dir, p.Roles[dir])
			}
		}
	}
	if r.Published {
		if !publishable(p.Roles["."]) {
			return errors.New("published inventory requires a publishable root tag")
		}
		r.Ref = "refs/tags/" + p.targetVersion(".", r.Version)
	}
	if r.Ref == "" {
		r.Ref = "HEAD"
	}
	return nil
}

func Check(repo string, raw []byte, r Request) (Report, error) {
	p, err := parsePolicy(raw)
	if err != nil {
		return Report{}, err
	}
	if err := r.normalize(p); err != nil {
		return Report{}, err
	}
	// Several SDK tags often point to the same tree. Freeze each tag once,
	// then reuse its validated snapshot without consulting the worktree.
	cache := map[string]*graph{}
	rootCommit, err := inventory.Resolve(repo, r.Ref)
	if err != nil {
		return Report{}, err
	}
	load := func(ref string) (*graph, error) {
		sha, err := inventory.Resolve(repo, ref)
		if err != nil {
			return nil, err
		}
		if g := cache[sha]; g != nil {
			return g, nil
		}
		s, err := inventory.Read(repo, sha)
		if err != nil {
			return nil, err
		}
		// A previously published predecessor may predate modules first
		// introduced in this stage. Its own modules still need explicit roles.
		g, err := newGraphWithOptions(s, p, r.Version, r.AllowExtraPolicyRoles || (r.Staged && sha != rootCommit))
		if err != nil {
			return nil, err
		}
		if err := g.development(); err != nil {
			return nil, err
		}
		cache[sha] = g
		return g, nil
	}
	root, err := load(rootCommit)
	if err != nil {
		return Report{}, err
	}
	if len(r.Targets) == 0 && !r.AllowNewTargets {
		r.Targets = root.sdk
	} else if r.AllowNewTargets {
		present := make([]string, 0, len(r.Targets))
		for _, d := range r.Targets {
			if _, ok := root.byDir[d]; ok {
				present = append(present, d)
			}
		}
		r.Targets = present
	}
	if len(r.Targets) == 0 && (r.Strict || r.Published) && !r.AllowNewTargets {
		return Report{}, errors.New("no Go release targets in policy")
	}
	out := Report{Scope: "local-manifests-only", Mode: "development", Commit: root.Commit, PolicySHA256: p.digest, Version: r.Version, Targets: r.Targets}
	if r.Strict {
		out.Mode = "strict"
	}
	if r.Staged {
		out.Mode = "staged-local-tags-and-candidate"
	}
	if r.Published {
		out.Mode = "published-local-tags"
	}
	// Check each selected tag's own strict closure. Upstream modules also
	// need evidence from their own tags, which may be earlier commits.
	done, visiting := map[string]bool{}, map[string]bool{}
	source := map[string]*graph{} // snapshot that supplied each checked module
	kinds := map[string]string{}
	if len(slices.Compact(slices.Sorted(slices.Values(r.Targets)))) != len(r.Targets) {
		return Report{}, errors.New("duplicate target")
	}
	upstream := func(dir string) *graph {
		if g := source[dir]; g != nil {
			return g
		}
		return root
	}
	publishedCommit := ""
	if r.Published && p.SameCommit {
		publishedCommit = root.Commit
		// Check tag-commit coherence across the selected closure first so a
		// mixed-commit violation is reported before per-target fixture drift.
		for _, d := range root.closure(r.Targets) {
			if d == "." {
				continue
			}
			sha, err := inventory.Resolve(repo, "refs/tags/"+root.byDir[d].Tag)
			if err != nil {
				return Report{}, err
			}
			if sha != publishedCommit {
				return Report{}, fmt.Errorf("%s: same_commit policy requires one source commit", d)
			}
		}
	}
	var visit func(string) error
	visit = func(dir string) error {
		if done[dir] {
			return nil
		}
		if visiting[dir] {
			return fmt.Errorf("%s: dependency cycle across tags", dir)
		}
		visiting[dir] = true
		g := root
		if r.Staged {
			m, ok := root.byDir[dir]
			if !ok {
				return fmt.Errorf("%s: absent from frozen candidate inventory", dir)
			}
			commit, tagged, err := inventory.ResolveRefOptional(repo, "refs/tags/"+m.Tag)
			if err != nil {
				return err
			}
			if tagged {
				g, err = load(commit)
				if err != nil {
					return err
				}
				taggedMod, exists := g.byDir[dir]
				if !exists || taggedMod.Path != m.Path || taggedMod.Tag != m.Tag {
					return fmt.Errorf("%s: tagged module identity differs from candidate", dir)
				}
				ancestor, err := inventory.IsAncestor(repo, g.Commit, root.Commit)
				if err != nil {
					return err
				}
				if !ancestor {
					return fmt.Errorf("%s: tagged source is not an ancestor of candidate", dir)
				}
				kinds[dir] = SourcePublished
			} else {
				if !slices.Contains(r.Targets, dir) {
					return fmt.Errorf("%s: missing predecessor tag %s; explicitly select unpublished targets instead", dir, m.Tag)
				}
				kinds[dir] = SourceCandidate
			}
		}
		if r.Published && dir != "." {
			tagged, err := load("refs/tags/" + root.byDir[dir].Tag)
			if err != nil {
				return err
			}
			g = tagged
		}
		if r.Published && p.SameCommit {
			if publishedCommit == "" {
				publishedCommit = g.Commit
			} else if publishedCommit != g.Commit {
				return fmt.Errorf("%s: same_commit policy requires one source commit", dir)
			}
		}
		if r.Published {
			for _, d := range g.closure([]string{dir}) {
				if err := g.strict(g.byDir[d], r.Version); err != nil {
					return fmt.Errorf("%s: %w", g.byDir[dir].Tag, err)
				}
			}
		}
		for _, dep := range g.deps[dir] {
			if err := visit(dep); err != nil {
				return err
			}
			// A staged downstream tag must build on the upstream tag it pins.
			if r.Staged && kinds[dir] == SourcePublished && kinds[dep] != SourcePublished {
				return fmt.Errorf("%s: published source requires missing published predecessor %s", dir, dep)
			}
			if (r.Published || r.Staged) && !p.SameCommit && upstream(dep).Commit != g.Commit {
				ok, err := inventory.IsAncestor(repo, upstream(dep).Commit, g.Commit)
				if err != nil {
					return err
				}
				if !ok {
					return fmt.Errorf("%s: upstream %s tag commit %s is not an ancestor of %s", g.byDir[dir].Tag, dep, upstream(dep).Commit, g.Commit)
				}
			}
		}
		m := g.byDir[dir]
		if r.Strict && !r.Published {
			if err := g.strict(m, r.Version); err != nil {
				return err
			}
		}
		if (r.Strict || r.Published) && !r.AllowLegacySums {
			if err := g.cohortSums(repo, m, upstream); err != nil {
				if r.Published {
					return fmt.Errorf("%s: %w", m.Tag, err)
				}
				return err
			}
		}
		oid, err := g.fixture(dir)
		if err != nil {
			return err
		}
		source[dir] = g
		out.Checked = append(out.Checked, Evidence{Dir: dir, Tag: m.Tag, Commit: g.Commit, Manifest: m.SHA256, Fixture: oid, SourceKind: kinds[dir]})
		done[dir] = true
		delete(visiting, dir)
		return nil
	}
	for _, d := range r.Targets {
		if err := visit(d); err != nil {
			return Report{}, err
		}
	}
	return out, nil
}
