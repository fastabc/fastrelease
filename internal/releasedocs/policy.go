package releasedocs

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"regexp"
	"strings"

	"golang.org/x/mod/module"
	"golang.org/x/mod/semver"
)

type versionRef struct {
	Path          string            `json:"path"`
	Modules       []string          `json:"modules"`
	ChangelogLink bool              `json:"changelog_link"`
	IgnoreRefs    map[string]string `json:"ignore_refs"`
}

type policy struct {
	Include     []string          `json:"include"`
	Exclude     map[string]string `json:"exclude"`
	Changelog   string            `json:"changelog"`
	VersionRefs []versionRef      `json:"version_refs"`
	GitHub      string            `json:"github"`
	CLIDir      string            `json:"cli_dir"`
}

func unique(dec *json.Decoder) error {
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	if tok == nil {
		return errors.New("null in docs policy")
	}
	if tok != json.Delim('{') && tok != json.Delim('[') {
		return nil
	}
	seen := map[string]bool{}
	for dec.More() {
		if tok == json.Delim('{') {
			key, err := dec.Token()
			if err != nil {
				return err
			}
			name, ok := key.(string)
			if !ok || seen[name] {
				return errors.New("duplicate/invalid docs policy key")
			}
			seen[name] = true
		}
		if err := unique(dec); err != nil {
			return err
		}
	}
	_, err = dec.Token()
	return err
}

func validVersion(v string) bool {
	return semver.IsValid(v) && semver.Canonical(v) == v
}

func patternOK(s string) bool {
	return s == "." || validPath(strings.TrimSuffix(s, "/"))
}

func matches(pattern, name string) bool {
	return pattern == "." || pattern == name || strings.HasSuffix(pattern, "/") && strings.HasPrefix(name, pattern)
}

var githubRE = regexp.MustCompile("^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")

func validGitHub(s string) bool {
	u, err := url.Parse(s)
	if err != nil || u.Scheme != "https" || u.Host != "github.com" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.RawPath != "" || u.ForceQuery {
		return false
	}
	return githubRE.MatchString(strings.TrimPrefix(u.Path, "/")) && !strings.HasSuffix(u.Path, ".git") && !strings.Contains(u.Path, "/../") && !strings.Contains(u.Path, "/./") && !strings.HasSuffix(u.Path, "/..") && !strings.HasSuffix(u.Path, "/.")
}

func parsePolicy(raw []byte) (policy, error) {
	var p policy
	dec := json.NewDecoder(bytes.NewReader(raw))
	if err := unique(dec); err != nil {
		return p, err
	}
	if _, err := dec.Token(); err != io.EOF {
		return p, errors.New("unexpected data after docs policy")
	}
	// Top-level release policy is validated by the release planner. Only the
	// dedicated docs object is consumed here; standalone docs are also allowed.
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		return p, err
	}
	if nested, ok := fields["docs"]; ok {
		raw = nested
		fields = nil
		if err := json.Unmarshal(raw, &fields); err != nil {
			return p, err
		}
	}
	allowed := map[string]bool{"include": true, "exclude": true, "changelog": true, "version_refs": true, "github": true, "cli_dir": true}
	for k := range fields {
		if !allowed[k] {
			return p, fmt.Errorf("unknown docs policy field %q", k)
		}
	}
	// Nested key spelling is strict too (encoding/json otherwise ignores case).
	var refs []map[string]json.RawMessage
	if b, ok := fields["version_refs"]; ok {
		if err := json.Unmarshal(b, &refs); err != nil {
			return p, err
		}
		for _, r := range refs {
			for k := range r {
				switch k {
				case "path", "modules", "changelog_link", "ignore_refs":
				default:
					return p, fmt.Errorf("unknown version_refs field %q", k)
				}
			}
		}
	}
	dec = json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&p); err != nil {
		return p, err
	}
	if p.Changelog != "" && (!validPath(p.Changelog) || !markdown(p.Changelog)) {
		return p, errors.New("invalid changelog path")
	}
	if p.GitHub != "" && !validGitHub(p.GitHub) {
		return p, errors.New("github must be a canonical https://github.com/owner/repo URL")
	}
	if p.CLIDir != "" && (!validPath(p.CLIDir) || !validTagDir(p.CLIDir)) {
		return p, errors.New("invalid cli_dir")
	}
	seen := map[string]bool{}
	for _, name := range p.Include {
		if !patternOK(name) || seen[name] {
			return p, errors.New("invalid or repeated docs include")
		}
		seen[name] = true
	}
	for name, reason := range p.Exclude {
		if name == "." || !patternOK(name) || strings.TrimSpace(reason) == "" {
			return p, errors.New("docs exclusion must have a specific path and nonempty reason")
		}
	}
	seen = map[string]bool{}
	for _, r := range p.VersionRefs {
		if !validPath(r.Path) || !markdown(r.Path) || seen[r.Path] || len(r.Modules) == 0 && !r.ChangelogLink || r.ChangelogLink && p.Changelog == "" {
			return p, errors.New("invalid version_refs path, modules, or changelog requirement")
		}
		seen[r.Path] = true
		mods := map[string]bool{}
		for _, m := range r.Modules {
			if module.CheckPath(m) != nil || mods[m] {
				return p, errors.New("invalid or duplicate version_refs module")
			}
			mods[m] = true
		}
		for ref, reason := range r.IgnoreRefs {
			m, v, ok := strings.Cut(ref, "@")
			if !ok || !validVersion(v) || !selectedModule(m, r.Modules) || strings.TrimSpace(reason) == "" {
				return p, errors.New("version reference exemption must name an owned module@version and reason")
			}
		}
	}
	return p, nil
}

// ValidatePolicy validates a docs policy (standalone or inside a release
// policy). It performs no I/O. A planner may validate its nested docs object
// without importing any project-specific information.
func ValidatePolicy(raw []byte) error {
	_, err := parsePolicy(raw)
	return err
}

func selectedModule(m string, modules []string) bool {
	for _, base := range modules {
		if m == base || strings.HasPrefix(m, base+"/") {
			return true
		}
	}
	return false
}

var tagDirRE = regexp.MustCompile("^[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*$")

func validTagDir(s string) bool {
	return tagDirRE.MatchString(s) && !strings.Contains(s, "..") && !strings.HasSuffix(s, ".") && !strings.HasSuffix(s, ".lock")
}
