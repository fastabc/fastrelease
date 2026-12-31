package plan

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"regexp"
	"slices"
	"strings"

	"golang.org/x/mod/module"
	"golang.org/x/mod/semver"
)

type policy struct {
	// Optional independent qualification schemas are validated by the command
	// consuming them. The release policy still rejects unknown top-level keys.
	Artifacts                   json.RawMessage     `json:"artifacts"`
	Quality                     json.RawMessage     `json:"quality"`
	Docs                        json.RawMessage     `json:"docs"`
	Module                      string              `json:"module"`
	Roles                       map[string]string   `json:"roles"`
	PartialFixtures             bool                `json:"partial_fixtures"`
	Fixtures                    map[string]string   `json:"fixtures"`
	FixtureDirectRequires       map[string][]string `json:"fixture_direct_requires"`
	Versions                    map[string]string   `json:"versions"`
	ReleaseOrder                string              `json:"release_order"`
	SameCommit                  bool                `json:"same_commit"`
	DevelopmentExternalReplaces map[string][]string `json:"development_external_replaces"`
	RootRequires                []string            `json:"root_requires"`
	ExactDependencies           map[string][]string `json:"exact_dependencies"`
	ForbidDependencies          map[string][]string `json:"forbid_dependencies"`
	ForbidRequires              map[string][]string `json:"forbid_requires"`
	TagEventPatterns            []string            `json:"tag_event_patterns"`
	BuildOnlyTargets            []string            `json:"build_only_targets"`
	digest                      string
	events                      []*regexp.Regexp
}

// encoding/json normally merges repeated keys and matches struct fields
// case-insensitively. Neither behavior is safe for reviewed policy.
func uniqueKeys(dec *json.Decoder, top bool) error {
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	if tok == nil {
		return errors.New("null in policy")
	}
	if tok != json.Delim('{') && tok != json.Delim('[') {
		return nil
	}
	seen := map[string]bool{}
	for dec.More() {
		if tok == json.Delim('{') {
			k, err := dec.Token()
			if err != nil {
				return err
			}
			name := k.(string)
			if seen[name] || (top && name != strings.ToLower(name)) {
				return fmt.Errorf("duplicate or noncanonical policy key %q", name)
			}
			seen[name] = true
		}
		if err := uniqueKeys(dec, false); err != nil {
			return err
		}
	}
	_, err = dec.Token()
	return err
}

func parsePolicy(raw []byte) (policy, error) {
	var p policy
	dec := json.NewDecoder(bytes.NewReader(raw))
	if err := uniqueKeys(dec, true); err != nil {
		return p, fmt.Errorf("policy: %w", err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return p, errors.New("unexpected data after policy")
	}
	dec = json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&p); err != nil {
		return p, fmt.Errorf("policy: %w", err)
	}
	if module.CheckPath(p.Module) != nil || !validRole(p.Roles["."]) {
		return p, errors.New("policy requires a valid explicitly classified root module")
	}
	for dir, role := range p.Roles {
		if !validRole(role) {
			return p, fmt.Errorf("%s: unsupported role", dir)
		}
		if p.Fixtures != nil && !p.PartialFixtures && role == "sdk" && p.Fixtures[dir] == "" {
			return p, fmt.Errorf("%s: missing fixture mapping", dir)
		}
	}
	for dir, name := range p.Fixtures {
		if !publishable(p.Roles[dir]) || !fs.ValidPath(name) || name == "." || strings.ContainsAny(name, "\\:\x00") {
			return p, fmt.Errorf("%s: invalid fixture mapping", dir)
		}
	}
	for dir, names := range p.FixtureDirectRequires {
		if p.Roles[dir] != "sdk" || p.Fixtures[dir] == "" || !slices.Contains(names, dir) {
			return p, fmt.Errorf("%s: direct fixture policy requires an SDK fixture and includes its own target", dir)
		}
		if err := checkList(names, func(n string) bool { return p.Roles[n] == "sdk" }); err != nil {
			return p, fmt.Errorf("%s: fixture_direct_requires: %w", dir, err)
		}
	}
	for dir, v := range p.Versions {
		if !publishable(p.Roles[dir]) || releaseVersion(v) != nil {
			return p, fmt.Errorf("%s: invalid release version override", dir)
		}
	}
	switch p.ReleaseOrder {
	case "", "dependency", "sdk-first":
	case "root-last":
		if !p.SameCommit || !publishable(p.Roles["."]) {
			return p, errors.New("root-last requires a publishable root and same_commit")
		}
	default:
		return p, fmt.Errorf("unsupported release_order %q", p.ReleaseOrder)
	}
	for dir, names := range p.DevelopmentExternalReplaces {
		if !validRole(p.Roles[dir]) {
			return p, fmt.Errorf("%s: unknown development replace directory", dir)
		}
		if err := checkList(names, func(name string) bool { return module.CheckPath(name) == nil }); err != nil {
			return p, fmt.Errorf("%s: development_external_replaces: %w", dir, err)
		}
	}
	if err := checkList(p.RootRequires, func(name string) bool { return module.CheckPath(name) == nil }); err != nil {
		return p, fmt.Errorf("root_requires: %w", err)
	}
	if p.TagEventPatterns != nil && len(p.TagEventPatterns) == 0 {
		return p, errors.New("tag_event_patterns must be omitted or list at least one pattern")
	}
	for _, pat := range p.TagEventPatterns {
		re, err := tagPattern(pat)
		if err != nil {
			return p, err
		}
		p.events = append(p.events, re)
	}
	if err := checkList(p.TagEventPatterns, func(string) bool { return true }); err != nil {
		return p, fmt.Errorf("tag_event_patterns: %w", err)
	}
	// Build-only consumers are an explicit, weaker qualification, never a
	// fallback for a missing fixture: a target with a fixture cannot opt out.
	if err := checkList(p.BuildOnlyTargets, func(dir string) bool { return p.Roles[dir] == "sdk" && p.Fixtures[dir] == "" }); err != nil {
		return p, fmt.Errorf("build_only_targets: %w", err)
	}
	for rule, byDir := range map[string]map[string][]string{"exact_dependencies": p.ExactDependencies, "forbid_dependencies": p.ForbidDependencies, "forbid_requires": p.ForbidRequires} {
		for dir, list := range byDir {
			if p.Roles[dir] == "" {
				return p, fmt.Errorf("%s: unknown policy directory %q", rule, dir)
			}
			if err := checkList(list, func(name string) bool {
				if rule == "forbid_requires" {
					return module.CheckPath(name) == nil
				}
				return p.Roles[name] != "" && name != dir
			}); err != nil {
				return p, fmt.Errorf("%s: %s: %w", dir, rule, err)
			}
		}
	}
	p.digest = fmt.Sprintf("%x", sha256.Sum256(raw))
	return p, nil
}

func checkList(list []string, valid func(string) bool) error {
	seen := map[string]bool{}
	for _, name := range list {
		if seen[name] || !valid(name) {
			return fmt.Errorf("invalid or duplicate dependency %q", name)
		}
		seen[name] = true
	}
	return nil
}

func validPin(v string) bool {
	return semver.IsValid(v) && module.CanonicalVersion(v) == v && semver.Canonical(v) != "v0.0.0" &&
		!strings.Contains(v, "-testrelease") && !strings.Contains(v, "-dryrun") && !strings.Contains(v, "-api-check")
}

func releaseVersion(v string) error {
	if !validPin(v) || semver.Canonical(v) != v || module.IsPseudoVersion(v) {
		return fmt.Errorf("expected a canonical release version, got %q", v)
	}
	return nil
}

// PublishableRole distinguishes Go-source SDK/CLI tags from artifact-only apps
// and test/example/benchmark workspaces.
func PublishableRole(role string) bool { return publishable(role) }

func publishable(role string) bool { return role == "sdk" || role == "cli" }

func validRole(role string) bool {
	switch role {
	case "sdk", "cli", "test", "example", "benchmark", "app":
		return true
	}
	return false
}

func (p policy) targetVersion(dir, fallback string) string {
	if v := p.Versions[dir]; v != "" {
		return v
	}
	return fallback
}

// tagPattern accepts the subset of GitHub tag filter syntax whose meaning is
// unambiguous here: literal characters, '*' (no '/') and '**' (any). Other
// operators ('?', '+', '[]', '!') fail closed rather than being approximated.
func tagPattern(pat string) (*regexp.Regexp, error) {
	if pat == "" || strings.ContainsAny(pat, "?+[]!\\ \t\x00") || strings.HasPrefix(pat, "/") || strings.Contains(pat, "***") {
		return nil, fmt.Errorf("unsupported tag_event_patterns entry %q", pat)
	}
	var b strings.Builder
	b.WriteString("^")
	for i := 0; i < len(pat); i++ {
		switch {
		case strings.HasPrefix(pat[i:], "**/"):
			b.WriteString("(?:.*/)?")
			i += 2
		case strings.HasPrefix(pat[i:], "**"):
			b.WriteString(".*")
			i++
		case pat[i] == '*':
			b.WriteString("[^/]*")
		default:
			b.WriteString(regexp.QuoteMeta(pat[i : i+1]))
		}
	}
	b.WriteString("$")
	return regexp.Compile(b.String())
}

// triggers reports whether pushing tag creates a workflow event. Without
// declared patterns every tag is assumed to trigger a workflow.
func (p policy) triggers(tag string) bool {
	if len(p.events) == 0 {
		return true
	}
	return slices.ContainsFunc(p.events, func(re *regexp.Regexp) bool { return re.MatchString(tag) })
}
