// Package plan computes source dependency layers and validates manifests offline.
// No result authorizes publication.
package plan

import (
	"errors"
	"fmt"
	"path"
	"slices"

	"github.com/fastabc/fastrelease/internal/inventory"
	"golang.org/x/mod/module"
)

type Target struct {
	Dir string `json:"dir"`
	Tag string `json:"tag"`
	// Event is true when pushing Tag triggers a workflow (tag_event_patterns).
	Event bool `json:"tag_event"`
}

// GateSDKBeforeCLI names the precondition of an sdk-first CLI batch.
const GateSDKBeforeCLI = "verify-published-sdk-consumers-before-cli"

type Plan struct {
	Commit         string     `json:"commit"`
	PolicySHA256   string     `json:"policy_sha256"`
	PolicyBlob     string     `json:"policy_blob,omitempty"`
	Version        string     `json:"version"`
	Layers         [][]Target `json:"layers"`
	ReleaseBatches [][]Target `json:"release_batches,omitempty"`
	Targets        []string   `json:"targets"`
	ReleaseOrder   string     `json:"release_order,omitempty"`
	SameCommit     bool       `json:"same_commit,omitempty"`
	Gates          []string   `json:"required_gates,omitempty"`
	Excluded       []string   `json:"excluded"`
	Scope          string     `json:"scope"`
}

type graph struct {
	inventory.Snapshot
	policy policy
	byDir  map[string]inventory.Module
	byPath map[string]string
	deps   map[string][]string
	sdk    []string
	depth  map[string]int
}

func Describe(s inventory.Snapshot, raw []byte, v string) (inventory.Snapshot, error) {
	p, err := parsePolicy(raw)
	if err != nil {
		return inventory.Snapshot{}, err
	}
	g, err := newGraph(s, p, v)
	if err != nil {
		return inventory.Snapshot{}, err
	}
	return g.Snapshot, nil
}

// DescribeBaseline classifies a historical snapshot for API comparison. When
// allowExtraRoles is true, roles for modules added after the baseline are
// ignored while any module present in the baseline must still be classified.
func DescribeBaseline(s inventory.Snapshot, raw []byte, v string, allowExtraRoles bool) (inventory.Snapshot, error) {
	p, err := parsePolicy(raw)
	if err != nil {
		return inventory.Snapshot{}, err
	}
	g, err := newGraphWithOptions(s, p, v, allowExtraRoles)
	if err != nil {
		return inventory.Snapshot{}, err
	}
	return g.Snapshot, nil
}

func newGraph(s inventory.Snapshot, p policy, v string) (*graph, error) {
	return newGraphWithOptions(s, p, v, false)
}

func newGraphWithOptions(s inventory.Snapshot, p policy, v string, allowExtraRoles bool) (*graph, error) {
	if v != "" {
		if err := releaseVersion(v); err != nil {
			return nil, err
		}
	}
	if !allowExtraRoles && len(p.Roles) != len(s.Modules) {
		return nil, errors.New("policy must classify every discovered module exactly once")
	}
	s.PolicySHA256 = p.digest
	s.Modules = slices.Clone(s.Modules)
	g := &graph{Snapshot: s, policy: p, byDir: map[string]inventory.Module{}, byPath: map[string]string{}, deps: map[string][]string{}, depth: map[string]int{}}
	root, _, _ := module.SplitPathVersion(p.Module)
	for i := range g.Modules {
		m := &g.Modules[i]
		m.Role = p.Roles[m.Dir]
		if m.Role == "" {
			return nil, fmt.Errorf("%s: missing module role", m.Dir)
		}
		// Support /vN in module identity, with go.mod at the module root.
		// A physical major-version subdirectory needs different tag rules.
		prefix, _, _ := module.SplitPathVersion(m.Path)
		if module.CheckPath(m.Path) != nil || prefix != path.Join(root, m.Dir) || (m.Dir == "." && m.Path != p.Module) {
			return nil, fmt.Errorf("%s: unexpected module path %s or unsupported layout", m.Dir, m.Path)
		}
		if len(m.Unresolved) > 0 {
			return nil, fmt.Errorf("%s: unknown module under root: %s", m.Dir, m.Unresolved[0])
		}
		if publishable(m.Role) {
			g.sdk = append(g.sdk, m.Dir)
			if v != "" {
				targetVersion := p.targetVersion(m.Dir, v)
				if err := module.Check(m.Path, targetVersion); err != nil {
					return nil, err
				}
				m.Tag = path.Join(m.Dir, targetVersion)
			}
		}
		g.byDir[m.Dir] = *m
		g.byPath[m.Path] = m.Dir
	}
	for _, m := range g.Modules {
		for name := range m.Requires {
			dir, ok := g.byPath[name]
			if !ok {
				return nil, fmt.Errorf("%s: unknown module %s", m.Dir, name)
			}
			if publishable(m.Role) && !publishable(p.Roles[dir]) {
				return nil, fmt.Errorf("%s: %s requires excluded %s module %s", m.Dir, m.Role, p.Roles[dir], dir)
			}
			if m.Role == "sdk" && p.Roles[dir] == "cli" {
				return nil, fmt.Errorf("%s: SDK requires CLI module %s", m.Dir, dir)
			}
			g.deps[m.Dir] = append(g.deps[m.Dir], dir)
		}
		slices.Sort(g.deps[m.Dir])
	}
	for _, m := range g.Modules {
		if err := g.setDepth(m.Dir); err != nil {
			return nil, err
		}
	}
	for dir, names := range p.FixtureDirectRequires {
		if allowExtraRoles {
			if _, ok := g.byDir[dir]; !ok {
				continue
			}
		}
		closure := g.closure([]string{dir})
		for _, dep := range names {
			if !slices.Contains(closure, dep) {
				return nil, fmt.Errorf("%s: fixture direct dependency %s is outside SDK source closure", dir, dep)
			}
		}
	}
	return g, nil
}

// Depth is the earliest layer that can follow all dependencies.
// Include test modules in cycle detection even though they have no tags.
func (g *graph) setDepth(dir string) error {
	if d, ok := g.depth[dir]; ok {
		if d < 0 {
			return fmt.Errorf("%s: module dependency cycle", dir)
		}
		return nil
	}
	g.depth[dir] = -1
	level := 0
	for _, dep := range g.deps[dir] {
		if err := g.setDepth(dep); err != nil {
			return err
		}
		level = max(level, g.depth[dep]+1)
	}
	g.depth[dir] = level
	return nil
}

func (g *graph) closure(targets []string) []string {
	var order []string
	seen := map[string]bool{}
	var visit func(string)
	visit = func(dir string) {
		if seen[dir] {
			return
		}
		seen[dir] = true
		for _, dep := range g.deps[dir] {
			visit(dep)
		}
		order = append(order, dir)
	}
	for _, dir := range targets {
		visit(dir)
	}
	return order
}

func (g *graph) fixture(dir string) (string, error) {
	name, ok := g.policy.Fixtures[dir]
	if !ok {
		return "", nil
	}
	id := g.Files[name]
	if id == "" {
		return "", fmt.Errorf("%s: fixture %s must be a regular file in commit %s", dir, name, g.Commit)
	}
	return id, nil
}

func Build(s inventory.Snapshot, raw []byte, v string) (Plan, error) {
	return BuildSelected(s, raw, v, nil)
}

// BuildSelected includes the exact selected targets and their source closure.
// Source dependency layers and publication batches are deliberately separate.
func BuildSelected(s inventory.Snapshot, raw []byte, v string, targets []string) (Plan, error) {
	if v == "" {
		return Plan{}, errors.New("plan requires a version")
	}
	p, err := parsePolicy(raw)
	if err != nil {
		return Plan{}, err
	}
	g, err := newGraph(s, p, v)
	if err != nil {
		return Plan{}, err
	}
	if len(targets) == 0 {
		targets = g.sdk
	}
	targets = slices.Clone(targets)
	slices.Sort(targets)
	if len(slices.Compact(slices.Clone(targets))) != len(targets) {
		return Plan{}, errors.New("duplicate release target")
	}
	for _, dir := range targets {
		if !publishable(p.Roles[dir]) {
			return Plan{}, fmt.Errorf("%s: not a Go release target", dir)
		}
	}
	selected := g.closure(targets)
	out := Plan{Commit: g.Commit, PolicySHA256: g.PolicySHA256, Version: v, Scope: "source-topology-only", Excluded: []string{}, ReleaseOrder: p.ReleaseOrder, SameCommit: p.SameCommit, Targets: targets}
	if len(selected) == 0 {
		out.Scope = "non-go-release-inventory"
	}
	for _, m := range g.Modules {
		if !slices.Contains(selected, m.Dir) {
			out.Excluded = append(out.Excluded, m.Dir)
			continue
		}
		if _, err := g.fixture(m.Dir); err != nil {
			return Plan{}, err
		}
		d := g.depth[m.Dir]
		for len(out.Layers) <= d {
			out.Layers = append(out.Layers, nil)
		}
		out.Layers[d] = append(out.Layers[d], Target{Dir: m.Dir, Tag: m.Tag, Event: p.triggers(m.Tag)})
	}
	// Source layers preserve build order. Publication order is a policy choice.
	// GitHub creates no tag events when more than three tags are pushed at once,
	// so event-triggering tags go at most three per push. Tags that trigger no
	// workflow keep one atomic push; with same_commit they merge within a phase,
	// never crossing root-last or sdk-first boundaries.
	var phases [][][]Target
	switch p.ReleaseOrder {
	case "root-last":
		var remaining, root []Target
		for _, layer := range out.Layers {
			for _, target := range layer {
				if target.Dir == "." {
					root = append(root, target)
				} else {
					remaining = append(remaining, target)
				}
			}
		}
		phases = append(phases, [][]Target{remaining}, [][]Target{root})
	case "sdk-first":
		for _, role := range []string{"sdk", "cli"} {
			var phase [][]Target
			for _, layer := range out.Layers {
				var group []Target
				for _, target := range layer {
					if p.Roles[target.Dir] == role {
						group = append(group, target)
					}
				}
				if len(group) > 0 {
					phase = append(phase, group)
				}
			}
			if len(phase) > 0 {
				phases = append(phases, phase)
			}
		}
	default:
		phases = append(phases, out.Layers)
	}
	for _, phase := range phases {
		var quiet []Target
		flush := func() {
			if len(quiet) > 0 {
				out.ReleaseBatches = append(out.ReleaseBatches, quiet)
				quiet = nil
			}
		}
		for _, segment := range phase {
			var loud []Target
			for _, t := range segment {
				if !slices.Contains(targets, t.Dir) {
					continue
				}
				if t.Event {
					loud = append(loud, t)
				} else {
					quiet = append(quiet, t)
				}
			}
			if !p.SameCommit || len(loud) > 0 {
				flush()
			}
			for len(loud) > 0 {
				n := min(3, len(loud))
				out.ReleaseBatches = append(out.ReleaseBatches, slices.Clone(loud[:n]))
				loud = loud[n:]
			}
		}
		flush()
	}
	if p.ReleaseOrder == "sdk-first" &&
		slices.ContainsFunc(targets, func(d string) bool { return p.Roles[d] == "cli" }) &&
		slices.ContainsFunc(targets, func(d string) bool { return p.Roles[d] == "sdk" }) {
		out.Gates = []string{GateSDKBeforeCLI}
	}
	return out, nil
}
