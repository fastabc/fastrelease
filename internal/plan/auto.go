package plan

import (
	"fmt"
	"path"
	"strconv"
	"strings"

	"github.com/fastabc/fastrelease/internal/inventory"
	"golang.org/x/mod/module"
	"golang.org/x/mod/semver"
)

func (p policy) parseTag(tag string) (string, string, error) {
	dir, v := ".", tag
	if i := strings.LastIndexByte(tag, '/'); i >= 0 {
		dir, v = tag[:i], tag[i+1:]
	}
	if releaseVersion(v) != nil || !PublishableRole(p.Roles[dir]) || path.Join(dir, v) != tag || (p.Versions[dir] != "" && p.Versions[dir] != v) {
		return "", "", fmt.Errorf("unknown or invalid SDK tag %q", tag)
	}
	return dir, v, nil
}

// ParseTag validates a release tag against the policy and returns its target
// module directory and canonical version.
func ParseTag(raw []byte, tag string) (dir, version string, err error) {
	p, err := parsePolicy(raw)
	if err != nil {
		return "", "", err
	}
	return p.parseTag(tag)
}

// ModulePath parses a reviewed policy and returns its root Go module path.
func ModulePath(raw []byte) (string, error) {
	p, err := parsePolicy(raw)
	if err != nil {
		return "", err
	}
	return p.Module, nil
}

// ResolveVersion expands the special "auto" version for read-only previews and
// offline candidate runs. Explicit versions are returned unchanged.
//
// When all publishable modules with same-repository dependencies pin a single
// canonical release version without local replaces, and the root tag for that
// version does not yet exist (or points to ref), "auto" selects that exact
// coordinated version so strict same-cohort go.sum checks still run. Otherwise
// it derives a non-colliding prospective prerelease version for the module's
// major version series.
func ResolveVersion(repo, ref string, raw []byte, version string) (string, error) {
	if version != "auto" {
		return version, nil
	}
	p, err := parsePolicy(raw)
	if err != nil {
		return "", err
	}
	if ref == "" {
		ref = "HEAD"
	}
	s, err := inventory.Read(repo, ref)
	if err != nil {
		return "", err
	}
	g, err := newGraph(s, p, "")
	if err != nil {
		return "", err
	}
	if err := g.development(); err != nil {
		return "", err
	}
	pins := map[string]bool{}
	anyReplace := false
	for _, m := range g.Modules {
		if !PublishableRole(m.Role) {
			continue
		}
		if m.Replaces > 0 {
			anyReplace = true
		}
		for _, v := range m.Requires {
			pins[v] = true
		}
	}
	if len(pins) == 1 && !anyReplace {
		var pin string
		for v := range pins {
			pin = v
		}
		if releaseVersion(pin) == nil && module.Check(p.Module, pin) == nil {
			rootTag := p.targetVersion(".", pin)
			tagSHA, exists, err := inventory.ResolveRefOptional(repo, "refs/tags/"+rootTag)
			if err != nil {
				return "", err
			}
			if !exists || tagSHA == s.Commit {
				return pin, nil
			}
			return nextProspective(repo, p.Module, pin)
		}
	}
	if latest, err := inventory.LatestStableRootTag(repo, p.Module); err == nil {
		return nextProspective(repo, p.Module, latest)
	}
	base := "v0.0.0"
	if _, pathMajor, ok := module.SplitPathVersion(p.Module); ok && strings.HasPrefix(pathMajor, "/v") {
		base = "v" + strings.TrimPrefix(pathMajor, "/v") + ".0.0"
	}
	return nextProspective(repo, p.Module, base)
}

func nextProspective(repo, rootModule, base string) (string, error) {
	core := strings.TrimSuffix(semver.Canonical(base), semver.Prerelease(base))
	parts := strings.Split(strings.TrimPrefix(core, "v"), ".")
	if len(parts) != 3 {
		return "", fmt.Errorf("cannot derive prospective version from %q", base)
	}
	maj, err1 := strconv.Atoi(parts[0])
	min, err2 := strconv.Atoi(parts[1])
	patch, err3 := strconv.Atoi(parts[2])
	if err1 != nil || err2 != nil || err3 != nil {
		return "", fmt.Errorf("cannot derive prospective version from %q", base)
	}
	for n := 0; n < 1000; n++ {
		cand := fmt.Sprintf("v%d.%d.%d-candidate.%d", maj, min, patch+1, n)
		if module.Check(rootModule, cand) != nil || releaseVersion(cand) != nil {
			return "", fmt.Errorf("derived prospective version %q invalid for %s", cand, rootModule)
		}
		_, exists, err := inventory.ResolveRefOptional(repo, "refs/tags/"+cand)
		if err != nil {
			return "", err
		}
		if !exists {
			return cand, nil
		}
	}
	return "", fmt.Errorf("exhausted prospective candidate versions after %s", base)
}
