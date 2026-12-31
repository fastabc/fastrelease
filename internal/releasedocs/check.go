package releasedocs

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
)

type issue struct {
	Path    string `json:"path"`
	Line    int    `json:"line,omitempty"`
	Message string `json:"message"`
}

type checkReport struct {
	PolicySHA256   string            `json:"policy_sha256,omitempty"`
	PolicyBlob     string            `json:"policy_blob,omitempty"`
	VersionChecked int               `json:"version_checked"`
	Commit         string            `json:"commit"`
	Version        string            `json:"version,omitempty"`
	Checked        int               `json:"checked"`
	Links          int               `json:"local_links"`
	External       int               `json:"external_links_skipped"`
	Excluded       map[string]string `json:"excluded,omitempty"`
	Issues         []issue           `json:"issues"`
	Scope          string            `json:"scope"`
}

func check(t *tree, p policy, v string) (checkReport, error) {
	r := checkReport{Commit: t.commit, Version: v, Scope: "frozen regular Git files; one-line Markdown local links and heading anchors; explicit version scope; no external requests", Excluded: map[string]string{}, Issues: []issue{}}
	if len(p.Include) == 0 {
		return r, errors.New("docs check requires explicit nonempty include policy")
	}
	if (p.Changelog != "" || len(p.VersionRefs) > 0) && !validVersion(v) {
		return r, errors.New("docs version checks require explicit canonical --version")
	}
	paths := []string{}
	for name, e := range t.entries {
		if !markdown(name) {
			continue
		}
		if e.kind != "file" && e.kind != "unsupported" {
			continue
		}
		paths = append(paths, name)
	}
	slices.Sort(paths)
	exclusions := []string{}
	for s := range p.Exclude {
		exclusions = append(exclusions, s)
	}
	slices.Sort(exclusions)
	selected := map[string]bool{}
	for _, pattern := range p.Include {
		n := 0
		for _, name := range paths {
			if !matches(pattern, name) {
				continue
			}
			n++
			var excluded bool
			for _, rule := range exclusions {
				if matches(rule, name) {
					r.Excluded[name] = p.Exclude[rule]
					excluded = true
					break
				}
			}
			if !excluded {
				selected[name] = true
			}
		}
		if n == 0 {
			return r, fmt.Errorf("docs include matches no committed Markdown: %s", pattern)
		}
	}
	if len(selected) == 0 {
		return r, errors.New("docs policy selects no documents after exclusions")
	}
	refs := map[string]versionRef{}
	for _, ref := range p.VersionRefs {
		if !selected[ref.Path] {
			return r, fmt.Errorf("version_refs file %s must be included and not excluded", ref.Path)
		}
		refs[ref.Path] = ref
	}
	var changeSection versionSection
	if p.Changelog != "" {
		if !selected[p.Changelog] {
			return r, errors.New("changelog must be included and not excluded")
		}
		lines, err := t.lines(p.Changelog)
		if err != nil {
			return r, err
		}
		changeSection, err = findVersion(lines, v)
		if err != nil {
			r.Issues = append(r.Issues, issue{p.Changelog, 0, err.Error()})
		}
		if got := latestVersion(lines); got != v {
			r.Issues = append(r.Issues, issue{p.Changelog, 0, fmt.Sprintf("first version section is %q, expected %s", got, v)})
		}
	}
	for _, name := range paths {
		if !selected[name] {
			continue
		}
		r.Checked++
		lines, err := t.lines(name)
		if err != nil {
			r.Issues = append(r.Issues, issue{name, 0, err.Error()})
			continue
		}
		rule, hasRule := refs[name]
		if hasRule {
			r.VersionChecked++
		}
		changeLinkFound := false
		for i, line := range lines {
			if hasRule {
				// Install commands usually appear in fenced code blocks; unlike
				// Markdown links, version checks intentionally include them.
				checkVersionRefs(&r, name, i+1, line.text, rule, v)
			}
			if line.fenced {
				continue
			}
			for _, l := range links(line.text) {
				raw := line.text[l.start:l.end]
				d, err := parseDestination(name, raw)
				if err == nil {
					if d.external {
						r.External++
						continue
					}
					r.Links++
					err = t.verifyDestination(d)
					if err == nil && hasRule && rule.ChangelogLink && d.name == p.Changelog && d.fragment == slug(changeSection.title) && changeSection.title != "" && strings.Contains(l.label, v) {
						changeLinkFound = true
					}
				}
				if err != nil {
					r.Issues = append(r.Issues, issue{name, i + 1, fmt.Sprintf("%s: %s", raw, err)})
				}
			}
		}
		if hasRule && rule.ChangelogLink && !changeLinkFound {
			r.Issues = append(r.Issues, issue{name, 0, fmt.Sprintf("expected current changelog link for %s", v)})
		}
	}
	return r, nil
}

var versionRefPattern = regexp.MustCompile("[A-Za-z0-9][A-Za-z0-9._~/-]*@v[0-9][A-Za-z0-9.+-]*")

func checkVersionRefs(r *checkReport, name string, line int, text string, rule versionRef, v string) {
	for _, ref := range versionRefPattern.FindAllString(text, -1) {
		ref = strings.TrimRight(ref, ".")
		m, got, _ := strings.Cut(ref, "@")
		if !selectedModule(m, rule.Modules) || got == v || rule.IgnoreRefs[ref] != "" {
			continue
		}
		r.Issues = append(r.Issues, issue{name, line, fmt.Sprintf("%s: expected %s", ref, v)})
	}
}
