// Package frontend inspects committed npm manifests and separately supplied local
// artifacts. It never invokes a package manager or executes a consumer's code.
package frontend

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path"
	"regexp"
	"slices"
	"sort"
	"strings"

	"github.com/fastabc/fastrelease/internal/inventory"
	"golang.org/x/mod/semver"
)

type Rule struct {
	Name    string  `json:"name"`
	Role    string  `json:"role"` // workspace, private, npm
	Dynamic *Plugin `json:"dynamic,omitempty"`
}
type Plugin struct {
	ID         string   `json:"id"`
	HostAPI    int      `json:"host_api"`
	ReactMajor int      `json:"react_major"`
	Entries    []string `json:"entries"`
}
type policy struct {
	Root     string          `json:"root"`
	Packages map[string]Rule `json:"packages"`
}
type Edge struct {
	From string `json:"from"`
	To   string `json:"to"`
	Kind string `json:"kind"`
}
type Candidate struct {
	Dir     string `json:"dir"`
	Name    string `json:"name"`
	Version string `json:"version"`
	Role    string `json:"role"`
	Plugin  string `json:"dynamic_plugin,omitempty"`
}
type Report struct {
	Commit       string      `json:"commit"`
	PolicySHA256 string      `json:"policy_sha256"`
	Packages     []Candidate `json:"packages"`
	Edges        []Edge      `json:"internal_edges"`
	Layers       [][]string  `json:"runtime_layers"`
	BuildLayers  [][]string  `json:"build_layers"`
	Lockfiles    []string    `json:"tracked_lockfiles"`
	Notes        []string    `json:"limitations"`
}
type manifest struct {
	Name         string            `json:"name"`
	Version      string            `json:"version"`
	Private      bool              `json:"private"`
	Type         string            `json:"type"`
	Main         string            `json:"main"`
	Module       string            `json:"module"`
	Types        string            `json:"types"`
	Typings      string            `json:"typings"`
	Style        string            `json:"style"`
	Exports      json.RawMessage   `json:"exports"`
	Files        []string          `json:"files"`
	Workspaces   json.RawMessage   `json:"workspaces"`
	Dependencies map[string]string `json:"dependencies"`
	Dev          map[string]string `json:"devDependencies"`
	Peer         map[string]string `json:"peerDependencies"`
	Optional     map[string]string `json:"optionalDependencies"`
}

func (m manifest) groups() []map[string]string {
	return []map[string]string{m.Dependencies, m.Optional, m.Peer, m.Dev}
}

var kinds = []string{"runtime", "optional", "peer", "dev"}

type project struct {
	Report
	byName map[string]manifest
	rules  map[string]Rule
	dirs   map[string]string
}

func safe(p string) bool { return fs.ValidPath(p) && !strings.ContainsAny(p, "\\:\x00\r\n") }
func npmVersion(v string) bool {
	return semver.IsValid("v"+v) && strings.Count(strings.SplitN(strings.SplitN(v, "-", 2)[0], "+", 2)[0], ".") == 2
}

var pkgName = regexp.MustCompile(`^(@[a-z0-9][a-z0-9._-]*/)?[a-z0-9][a-z0-9._-]*$`)

func regular(name string, limit int64) ([]byte, error) {
	s, err := os.Lstat(name)
	if err != nil {
		return nil, err
	}
	if !s.Mode().IsRegular() || s.Size() > limit {
		return nil, fmt.Errorf("expected bounded regular file")
	}
	f, err := os.Open(name)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if int64(len(b)) > limit {
		return nil, fmt.Errorf("file over budget")
	}
	return b, err
}
func blob(repo, oid string) ([]byte, error) {
	cmd := exec.Command("git", "-C", repo, "cat-file", "blob", oid)
	cmd.Env = append(os.Environ(), "GIT_NO_LAZY_FETCH=1", "GIT_NO_REPLACE_OBJECTS=1", "GIT_TERMINAL_PROMPT=0")
	return cmd.Output()
}
func decode(b []byte, into any, strict bool) error {
	d := json.NewDecoder(bytes.NewReader(b))
	var walk func(int) error
	walk = func(depth int) error {
		if depth > 64 {
			return fmt.Errorf("JSON too deeply nested")
		}
		t, e := d.Token()
		if e != nil {
			return e
		}
		if t != json.Delim('{') && t != json.Delim('[') {
			return nil
		}
		keys := map[string]bool{}
		for d.More() {
			if t == json.Delim('{') {
				k, e := d.Token()
				if e != nil {
					return e
				}
				key := k.(string)
				norm := strings.ToLower(key)
				if keys[norm] {
					return fmt.Errorf("duplicate field %q", key)
				}
				keys[norm] = true
			}
			if e := walk(depth + 1); e != nil {
				return e
			}
		}
		_, e = d.Token()
		return e
	}
	if e := walk(0); e != nil {
		return e
	}
	if _, e := d.Token(); e != io.EOF {
		return fmt.Errorf("trailing JSON")
	}
	d = json.NewDecoder(bytes.NewReader(b))
	if strict {
		d.DisallowUnknownFields()
	}
	return d.Decode(into)
}
func Plan(repo, ref, policyFile string) (Report, error) {
	p, e := load(repo, ref, policyFile)
	return p.Report, e
}
func load(repo, ref, policyFile string) (project, error) {
	var p project
	raw, e := regular(policyFile, 2<<20)
	if e != nil {
		return p, e
	}
	var cfg policy
	if e = decode(raw, &cfg, true); e != nil {
		return p, e
	}
	if !safe(cfg.Root) || len(cfg.Packages) == 0 {
		return p, fmt.Errorf("expected explicit workspace root and package roles")
	}
	snap, e := inventory.Read(repo, ref)
	if e != nil {
		return p, e
	}
	p.Commit = snap.Commit
	p.PolicySHA256 = fmt.Sprintf("%x", sha256.Sum256(raw))
	p.byName = map[string]manifest{}
	p.rules = cfg.Packages
	p.dirs = map[string]string{}
	var root manifest
	registered := map[string]bool{}
	ids := map[string]bool{}
	for _, candidate := range snap.Packages {
		dir := candidate.Dir
		rule, ok := cfg.Packages[dir]
		if !ok {
			return p, fmt.Errorf("%s: package not classified", dir)
		}
		b, e := blob(repo, snap.Files[path.Join(dir, "package.json")])
		if e != nil {
			return p, e
		}
		var m manifest
		if e = decode(b, &m, false); e != nil {
			return p, fmt.Errorf("%s: %w", dir, e)
		}
		if !pkgName.MatchString(m.Name) || rule.Name != m.Name {
			return p, fmt.Errorf("%s: package name mismatch or unsupported", dir)
		}
		switch rule.Role {
		case "workspace":
			if !m.Private || dir != cfg.Root {
				return p, fmt.Errorf("%s: expected private workspace root", dir)
			}
		case "private":
			if !m.Private {
				return p, fmt.Errorf("%s: expected private package", dir)
			}
		case "npm":
			if m.Private || !npmVersion(m.Version) {
				return p, fmt.Errorf("%s: expected public package with exact version", dir)
			}
		default:
			return p, fmt.Errorf("%s: invalid role", dir)
		}
		c := Candidate{Dir: dir, Name: m.Name, Version: m.Version, Role: rule.Role}
		if d := rule.Dynamic; d != nil {
			if rule.Role != "npm" || !pkgName.MatchString(d.ID) || ids[d.ID] || d.HostAPI <= 0 || d.ReactMajor <= 0 || len(d.Entries) == 0 {
				return p, fmt.Errorf("%s: invalid dynamic role", dir)
			}
			ids[d.ID] = true
			for _, entry := range d.Entries {
				if !safe(entry) || !strings.HasSuffix(entry, ".js.gz") {
					return p, fmt.Errorf("%s: invalid plugin entry", dir)
				}
			}
			c.Plugin = d.ID
		}
		p.Packages = append(p.Packages, c)
		registered[dir] = true
		p.byName[m.Name] = m
		p.dirs[m.Name] = dir
		if dir == cfg.Root {
			root = m
		}
	}
	dirs := make([]string, 0, len(cfg.Packages))
	for dir := range cfg.Packages {
		dirs = append(dirs, dir)
	}
	sort.Strings(dirs)
	for _, dir := range dirs {
		if !registered[dir] {
			return p, fmt.Errorf("%s: required package.json absent at %s", dir, p.Commit)
		}
	}
	if root.Name == "" {
		return p, fmt.Errorf("workspace root not present")
	}
	var patterns []string
	if len(root.Workspaces) > 0 {
		if e = json.Unmarshal(root.Workspaces, &patterns); e != nil {
			var w struct {
				Packages []string `json:"packages"`
			}
			if e = decode(root.Workspaces, &w, true); e != nil {
				return p, fmt.Errorf("unsupported workspace declaration")
			}
			patterns = w.Packages
		}
	}
	for _, pat := range patterns {
		if !safe(pat) || strings.ContainsAny(pat, "![]{}?") || strings.Contains(pat, "**") {
			return p, fmt.Errorf("unsupported workspace pattern %q", pat)
		}
	}
	for _, c := range p.Packages {
		if c.Dir != cfg.Root {
			rel, ok := strings.CutPrefix(c.Dir, cfg.Root+"/")
			if cfg.Root == "." {
				rel = c.Dir
				ok = true
			}
			member := false
			for _, pat := range patterns {
				yes, _ := path.Match(pat, rel)
				member = member || yes
			}
			if !ok || !member {
				return p, fmt.Errorf("%s: not a declared workspace member", c.Dir)
			}
		}
		m := p.byName[c.Name]
		for i, g := range m.groups() {
			for dep, spec := range g {
				// npm optionalDependencies overrides dependencies for an overlapping name.
				if i == 0 {
					if _, override := m.Optional[dep]; override {
						continue
					}
				}
				to, local := p.byName[dep]
				if !local {
					if strings.HasPrefix(spec, "workspace:") {
						return p, fmt.Errorf("%s: unresolved workspace dependency %s", c.Name, dep)
					}
					continue
				}
				if c.Role == "npm" && to.Private && i != 3 {
					return p, fmt.Errorf("%s: %s dependency on private %s", c.Name, kinds[i], dep)
				}
				if !sourceCompatible(spec, to.Version, p.dirs[c.Name], p.dirs[dep]) {
					return p, fmt.Errorf("%s: internal %s constraint on %s unsupported or mismatched", c.Name, kinds[i], dep)
				}
				p.Edges = append(p.Edges, Edge{c.Name, dep, kinds[i]})
			}
		}
	}
	slices.SortFunc(p.Edges, func(a, b Edge) int {
		if a.From != b.From {
			return strings.Compare(a.From, b.From)
		}
		if a.To != b.To {
			return strings.Compare(a.To, b.To)
		}
		return strings.Compare(a.Kind, b.Kind)
	})
	if p.Layers, e = layers(p, false); e != nil {
		return p, e
	}
	if p.BuildLayers, e = layers(p, true); e != nil {
		return p, e
	}
	for _, f := range []string{"bun.lock", "bun.lockb", "npm-shrinkwrap.json", "package-lock.json", "pnpm-lock.yaml", "yarn.lock"} {
		f = path.Join(cfg.Root, f)
		if snap.Files[f] != "" {
			p.Lockfiles = append(p.Lockfiles, f)
		}
	}
	if len(p.Lockfiles) == 0 {
		p.Notes = append(p.Notes, "no committed workspace lockfile; reproducible build unverified")
	}
	p.Notes = append(p.Notes, "source plan only; no build, registry lookup, installation, browser or publishing")
	return p, nil
}
func sourceCompatible(s, v, from, to string) bool {
	if s == "workspace:*" || s == "workspace:^" || s == "workspace:~" {
		return true
	}
	for _, prefix := range []string{"file:", "link:"} {
		if rel, ok := strings.CutPrefix(s, prefix); ok {
			return rel != "" && !path.IsAbs(rel) && !strings.ContainsAny(rel, "\\:\x00") && path.Join(from, rel) == to
		}
	}
	return exactOrRange(strings.TrimPrefix(s, "workspace:"), v)
}

// Same-repository contracts support exact, *, caret and tilde with a complete
// base version. Unsupported npm grammar is never assumed to be compatible.
func exactOrRange(s, v string) bool {
	if s == "*" || s == v {
		return true
	}
	if len(s) < 2 || (s[0] != '^' && s[0] != '~') || !npmVersion(s[1:]) || !npmVersion(v) {
		return false
	}
	base := s[1:]
	if semver.Compare("v"+v, "v"+base) < 0 {
		return false
	}
	av, bv := strings.SplitN(strings.SplitN(v, "-", 2)[0], "+", 2)[0], strings.SplitN(strings.SplitN(base, "-", 2)[0], "+", 2)[0]
	if semver.Prerelease("v"+v) != "" && (av != bv || semver.Prerelease("v"+base) == "") {
		return false
	}
	a, b := strings.Split(av, "."), strings.Split(bv, ".")
	return a[0] == b[0] && ((s[0] == '^' && b[0] != "0") || (a[1] == b[1] && (s[0] == '~' || b[1] != "0" || a[2] == b[2])))
}
func layers(p project, build bool) ([][]string, error) {
	pending := map[string]bool{}
	for _, c := range p.Packages {
		if c.Role == "npm" {
			pending[c.Name] = true
		}
	}
	// A private development tool may itself consume another workspace package.
	// It participates in the build closure, but never becomes publishable.
	if build {
		for changed := true; changed; {
			changed = false
			for _, edge := range p.Edges {
				if pending[edge.From] && !pending[edge.To] && edge.Kind != "peer" {
					pending[edge.To] = true
					changed = true
				}
			}
		}
	}
	var out [][]string
	for len(pending) > 0 {
		waiting := map[string]bool{}
		for _, e := range p.Edges {
			if pending[e.To] && (e.Kind == "runtime" || e.Kind == "optional" || build && e.Kind == "dev") {
				waiting[e.From] = true
			}
		}
		var batch []string
		for n := range pending {
			if !waiting[n] {
				batch = append(batch, n)
			}
		}
		if len(batch) == 0 {
			return nil, fmt.Errorf("cyclic dependency among npm candidates (build=%v)", build)
		}
		sort.Strings(batch)
		for _, n := range batch {
			delete(pending, n)
		}
		out = append(out, batch)
	}
	return out, nil
}
