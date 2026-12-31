package plan

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"go/version"
	"io"
	"path"
	"slices"
	"strings"

	"github.com/fastabc/fastrelease/internal/inventory"
	"golang.org/x/mod/module"
	"golang.org/x/mod/sumdb/dirhash"
)

// Go directives without a patch denote the same minimum as .0 for our
// dependency check. go/version otherwise orders go1.25 before go1.25.0.
func Floor(v string) string {
	if strings.Count(v, ".") == 1 && !strings.ContainsAny(v, "abcdefghijklmnopqrstuvwxyz") {
		v += ".0"
	}
	return "go" + v
}

func (g *graph) development() error {
	p := g.policy
	root := g.byDir["."]
	pins := map[string]string{}
	if p.RootRequires != nil {
		if len(root.Manifest.Require) != len(p.RootRequires) {
			return fmt.Errorf("root_requires: expected exactly %v", p.RootRequires)
		}
		for _, r := range root.Manifest.Require {
			if !slices.Contains(p.RootRequires, r.Mod.Path) || !validPin(r.Mod.Version) {
				return fmt.Errorf("root_requires: unexpected dependency or invalid pin for %s", r.Mod.Path)
			}
			pins[r.Mod.Path] = r.Mod.Version
		}
	}
	for _, m := range g.Modules {
		if PublishableRole(m.Role) && (m.Toolchain != "" || m.Excludes != 0) {
			return fmt.Errorf("%s: toolchain/exclude override not permitted", m.Dir)
		}
		if !version.IsValid(Floor(m.Go)) || strings.ContainsAny(m.Go, "abcdefghijklmnopqrstuvwxyz") {
			return fmt.Errorf("%s: invalid Go floor %s", m.Dir, m.Go)
		}
		local := map[string]bool{}
		for _, r := range m.Manifest.Replace {
			name, to := r.Old.Path, r.New.Path
			dir, known := g.byPath[name]
			relative := to == "." || to == ".." || strings.HasPrefix(to, "./") || strings.HasPrefix(to, "../")
			if !known && slices.Contains(p.DevelopmentExternalReplaces[m.Dir], name) && relative && r.Old.Version == "" && r.New.Version == "" && !local[name] {
				// Metadata only: never dereference an external workspace replacement.
				local[name] = true
				continue
			}
			if !known || local[name] || r.Old.Version != "" || r.New.Version != "" || !relative || path.Join(m.Dir, to) != dir || (PublishableRole(m.Role) && !PublishableRole(p.Roles[dir])) {
				return fmt.Errorf("%s: invalid local replace for %s", m.Dir, name)
			}
			local[name] = true
		}
		for _, r := range m.Manifest.Require {
			name, pin := r.Mod.Path, r.Mod.Version
			if err := module.Check(name, pin); err != nil {
				return fmt.Errorf("%s: invalid requirement %s", m.Dir, name)
			}
			if v, ok := pins[name]; ok && pin != v {
				return fmt.Errorf("%s: %s pin differs from root", m.Dir, name)
			}
			if slices.Contains(p.ForbidRequires[m.Dir], name) {
				return fmt.Errorf("%s: forbid_requires: %s", m.Dir, name)
			}
			if dep, ok := g.byPath[name]; ok {
				if version.Compare(Floor(m.Go), Floor(g.byDir[dep].Go)) < 0 {
					return fmt.Errorf("%s: Go floor below dependency %s", m.Dir, dep)
				}
				if pin == "v0.0.0" && !local[name] {
					return fmt.Errorf("%s: placeholder for %s needs exact local replace", m.Dir, name)
				}
			}
		}
		want, exact := p.ExactDependencies[m.Dir]
		blocked := p.ForbidDependencies[m.Dir]
		if exact || len(blocked) > 0 {
			closure := g.closure([]string{m.Dir})
			deps := closure[:len(closure)-1]
			for _, dir := range blocked {
				if slices.Contains(deps, dir) {
					return fmt.Errorf("%s: forbid_dependencies: %s", m.Dir, dir)
				}
			}
			if exact && (len(want) != len(deps) || slices.ContainsFunc(deps, func(d string) bool { return !slices.Contains(want, d) })) {
				return fmt.Errorf("%s: exact_dependencies: got %v, expected %v", m.Dir, deps, want)
			}
		}
	}
	return nil
}

// ValidateReleaseManifests checks the exact publishable manifest cohort
// before prospective checksum preparation. It intentionally does not inspect
// go.sum or tags. This is an internal Go API, never a substitute for Check's
// strict or published checksum and provenance gates.
func ValidateReleaseManifests(s inventory.Snapshot, rawPolicy []byte, version string) error {
	if version == "" {
		return fmt.Errorf("exact release manifest validation requires a version")
	}
	p, err := parsePolicy(rawPolicy)
	if err != nil {
		return err
	}
	g, err := newGraph(s, p, version)
	if err != nil {
		return err
	}
	if err := g.development(); err != nil {
		return err
	}
	if len(g.publishable) == 0 {
		return fmt.Errorf("no Go release targets in policy")
	}
	for _, dir := range g.publishable {
		if err := g.strict(g.byDir[dir], version); err != nil {
			return err
		}
	}
	return nil
}

func (g *graph) strict(m inventory.Module, v string) error {
	if m.Replaces != 0 {
		return fmt.Errorf("%s: release manifest retains local replace", m.Dir)
	}
	for _, r := range m.Manifest.Require {
		name, pin := r.Mod.Path, r.Mod.Version
		if !validPin(pin) {
			return fmt.Errorf("%s: invalid pin %s for %s", m.Dir, pin, name)
		}
		if _, internal := m.Requires[name]; internal {
			want := g.policy.targetVersion(g.byPath[name], v)
			if pin != want {
				return fmt.Errorf("%s: %s pins %s, expected %s", m.Dir, name, pin, want)
			}
		}
	}
	return nil
}

func validH1(h string) bool {
	s, ok := strings.CutPrefix(h, "h1:")
	if !ok {
		return false
	}
	b, err := base64.StdEncoding.DecodeString(s)
	return err == nil && len(b) == 32
}

// cohortSums requires the module's committed go.sum to record every exact
// same-repository requirement: the exact /go.mod hash of the upstream manifest,
// and a valid h1 archive hash for every direct requirement (plus any recorded
// archive hash on indirect requirements). Archive hashes are also compared
// against the actual module zip during candidate and published verification.
func (g *graph) cohortSums(repo string, m inventory.Module, upstream func(dir string) *graph) error {
	if len(m.Requires) == 0 {
		return nil
	}
	oid := g.Files[path.Join(m.Dir, "go.sum")]
	if oid == "" {
		return fmt.Errorf("%s: go.sum missing for same-repository requirements", m.Dir)
	}
	sum, err := inventory.Blob(repo, oid)
	if err != nil {
		return err
	}
	lines := map[string]string{}
	for _, line := range strings.Split(string(sum), "\n") {
		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}
		if len(f) != 3 {
			return fmt.Errorf("%s: malformed go.sum", m.Dir)
		}
		k := f[0] + " " + f[1]
		if prev := lines[k]; prev != "" && prev != f[2] {
			return fmt.Errorf("%s: go.sum has conflicting checksums for %s", m.Dir, k)
		}
		lines[k] = f[2]
	}
	for _, r := range m.Manifest.Require {
		name, pin := r.Mod.Path, r.Mod.Version
		if _, internal := m.Requires[name]; !internal {
			continue
		}
		dir := g.byPath[name]
		up := upstream(dir)
		manifest, err := inventory.Blob(repo, up.Files[path.Join(dir, "go.mod")])
		if err != nil {
			return err
		}
		want, err := dirhash.Hash1([]string{"go.mod"}, func(string) (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(manifest)), nil })
		if err != nil {
			return err
		}
		if got := lines[name+" "+pin+"/go.mod"]; got != want {
			return fmt.Errorf("%s: go.sum lacks %s %s/go.mod %s", m.Dir, name, pin, want)
		}
		h := lines[name+" "+pin]
		if (!r.Indirect && !validH1(h)) || (h != "" && !validH1(h)) {
			return fmt.Errorf("%s: go.sum lacks %s %s", m.Dir, name, pin)
		}
	}
	return nil
}
