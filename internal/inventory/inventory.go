// Package inventory reads manifest blobs from one immutable Git tree.
package inventory

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path"
	"sort"
	"strings"

	"golang.org/x/mod/modfile"
	"golang.org/x/mod/module"
	"golang.org/x/mod/semver"
)

type Snapshot struct {
	Files        map[string]string `json:"-"` // Regular files only, keyed by tree-relative path, valued by Git blob ID.
	PolicySHA256 string            `json:"policy_sha256,omitempty"`
	PolicyBlob   string            `json:"policy_blob,omitempty"`
	Commit       string            `json:"commit"`
	Modules      []Module          `json:"modules"`
	Packages     []Package         `json:"packages"`
	Workflows    []string          `json:"workflows"`
}

type Module struct {
	Manifest   *modfile.File     `json:"-"` // Includes external requirements and local overrides. Never emit replacement paths.
	SHA256     string            `json:"go_mod_sha256"`
	Role       string            `json:"role,omitempty"`
	Tag        string            `json:"tag,omitempty"`
	External   map[string]string `json:"external_requires,omitempty"`
	Dir        string            `json:"dir"`
	Path       string            `json:"path"`
	Go         string            `json:"go"`
	Toolchain  string            `json:"toolchain,omitempty"`
	Replaces   int               `json:"replaces,omitempty"`
	Excludes   int               `json:"excludes,omitempty"`
	Unresolved []string          `json:"unresolved,omitempty"`
	Requires   map[string]string `json:"requires"` // Exact same-repository module paths only.
}

type Package struct {
	Dir          string            `json:"dir"`
	Name         string            `json:"name"`
	Version      string            `json:"version"`
	Private      bool              `json:"private"`
	Dependencies map[string]string `json:"dependencies,omitempty"`
	Dev          map[string]string `json:"devDependencies,omitempty"`
	Peers        map[string]string `json:"peerDependencies,omitempty"`
	Optional     map[string]string `json:"optionalDependencies,omitempty"`
}

func git(repo string, args ...string) ([]byte, error) {
	cmd := exec.Command("git", append([]string{"-C", repo}, args...)...)
	cmd.Env = append(os.Environ(), "GIT_NO_LAZY_FETCH=1", "GIT_NO_REPLACE_OBJECTS=1", "GIT_TERMINAL_PROMPT=0")
	data, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("git %s in %q: %w", args[0], repo, err)
	}
	return data, nil
}

func Resolve(repo, ref string) (string, error) {
	// rev-parse can fall back from refs/tags/x to refs/heads/refs/tags/x.
	// Bind a fully qualified ref to its exact object before peeling it.
	obj := ref
	if strings.HasPrefix(ref, "refs/") {
		oid, err := git(repo, "show-ref", "--verify", "--hash", "--", ref)
		if err != nil {
			return "", fmt.Errorf("resolve exact ref %q: %w", ref, err)
		}
		obj = strings.TrimSpace(string(oid))
	}
	raw, err := git(repo, "rev-parse", "--verify", "--end-of-options", obj+"^{commit}")
	if err != nil {
		return "", fmt.Errorf("resolve %q: %w", ref, err)
	}
	return strings.TrimSpace(string(raw)), nil
}

func Read(repo, ref string) (Snapshot, error) {
	commit, err := Resolve(repo, ref)
	if err != nil {
		return Snapshot{}, err
	}
	s := Snapshot{Files: map[string]string{}, Commit: commit, Modules: []Module{}, Packages: []Package{}, Workflows: []string{}}
	tree, err := git(repo, "ls-tree", "--full-tree", "-r", "-z", s.Commit)
	if err != nil {
		return Snapshot{}, err
	}
	for _, entry := range bytes.Split(tree, []byte{0}) {
		if len(entry) == 0 {
			continue
		}
		header, name, ok := strings.Cut(string(entry), "\t")
		if !ok {
			return Snapshot{}, fmt.Errorf("malformed Git tree entry")
		}
		dir, base := path.Dir(name), path.Base(name)
		workflow := dir == ".github/workflows" && (path.Ext(base) == ".yml" || path.Ext(base) == ".yaml")
		fields := strings.Fields(header)
		regular := len(fields) == 3 && fields[1] == "blob" && (fields[0] == "100644" || fields[0] == "100755")
		if regular {
			s.Files[name] = fields[2]
		}
		if !workflow && base != "go.mod" && base != "package.json" {
			continue
		}
		if !regular {
			return Snapshot{}, fmt.Errorf("%s: expected a regular file", name)
		}
		if workflow {
			s.Workflows = append(s.Workflows, name)
			continue
		}
		data, err := git(repo, "cat-file", "blob", fields[2])
		if err != nil {
			return Snapshot{}, err
		}
		if base == "go.mod" {
			m, err := readModule(name, data)
			if err != nil {
				return Snapshot{}, err
			}
			s.Modules = append(s.Modules, m)
		} else {
			var p Package
			if err := json.Unmarshal(data, &p); err != nil {
				return Snapshot{}, fmt.Errorf("%s: %w", name, err)
			}
			p.Dir = dir
			s.Packages = append(s.Packages, p)
		}
	}
	if err := s.link(); err != nil {
		return Snapshot{}, err
	}
	return s, nil
}

func readModule(name string, data []byte) (Module, error) {
	// Keep the declared version. The default fixer expands v1.2 and
	// strips build metadata before strict checks can reject the original pin.
	f, err := modfile.Parse(name, data, func(_ string, v string) (string, error) {
		if !semver.IsValid(v) {
			return "", fmt.Errorf("invalid version")
		}
		return v, nil
	})
	if err != nil {
		return Module{}, fmt.Errorf("%s: invalid Go manifest", name)
	}
	if f.Module == nil || f.Go == nil {
		return Module{}, fmt.Errorf("%s: module and go directives required", name)
	}
	if module.CheckImportPath(f.Module.Mod.Path) != nil {
		return Module{}, fmt.Errorf("%s: invalid module path", name)
	}
	m := Module{Manifest: f, SHA256: fmt.Sprintf("%x", sha256.Sum256(data)), Dir: path.Dir(name), Path: f.Module.Mod.Path, Go: f.Go.Version,
		Replaces: len(f.Replace), Excludes: len(f.Exclude), Requires: map[string]string{}}
	if f.Toolchain != nil {
		m.Toolchain = f.Toolchain.Name
	}
	for _, r := range f.Require {
		if module.CheckImportPath(r.Mod.Path) != nil {
			return Module{}, fmt.Errorf("%s: invalid requirement path", name)
		}
		if _, ok := m.Requires[r.Mod.Path]; ok {
			return Module{}, fmt.Errorf("%s: repeated require %s", name, r.Mod.Path)
		}
		m.Requires[r.Mod.Path] = r.Mod.Version
	}
	return m, nil
}

// Resolve edges by manifest identity, never by organization or directory prefix.
func (s *Snapshot) link() error {
	sort.Slice(s.Modules, func(i, j int) bool { return s.Modules[i].Dir < s.Modules[j].Dir })
	sort.Slice(s.Packages, func(i, j int) bool { return s.Packages[i].Dir < s.Packages[j].Dir })
	modules := map[string]bool{}
	var root string
	packages := map[string]bool{}
	for _, m := range s.Modules {
		if modules[m.Path] {
			return fmt.Errorf("duplicate module %s", m.Path)
		}
		modules[m.Path] = true
		if m.Dir == "." {
			root, _, _ = module.SplitPathVersion(m.Path)
		}
	}
	for _, p := range s.Packages {
		if p.Name == "" {
			continue
		}
		if packages[p.Name] {
			return fmt.Errorf("duplicate package %s", p.Name)
		}
		packages[p.Name] = true
	}
	for i := range s.Modules {
		m := &s.Modules[i]
		for name := range m.Requires {
			if !modules[name] {
				if root != "" && (name == root || strings.HasPrefix(name, root+"/")) {
					m.Unresolved = append(m.Unresolved, name)
				}
				if m.External == nil {
					m.External = map[string]string{}
				}
				m.External[name] = m.Requires[name]
				delete(m.Requires, name)
			}
		}
		sort.Strings(m.Unresolved)
	}
	for _, p := range s.Packages {
		for _, deps := range []map[string]string{p.Dependencies, p.Dev, p.Peers, p.Optional} {
			for name := range deps {
				if !packages[name] {
					delete(deps, name)
				}
			}
		}
	}
	return nil
}
