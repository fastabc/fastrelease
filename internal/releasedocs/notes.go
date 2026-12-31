package releasedocs

import (
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strings"
)

var releaseHeader = regexp.MustCompile("^(?:\\[(v?[0-9][^] \t]*)\\]|(v?[0-9][^ \t]*))(?:[ \t].*)?$")

func headingVersion(s string) string {
	m := releaseHeader.FindStringSubmatch(s)
	if m == nil {
		return ""
	}
	v := m[1]
	if v == "" {
		v = m[2]
	}
	if !strings.HasPrefix(v, "v") {
		v = "v" + v
	}
	if !validVersion(v) {
		return ""
	}
	return v
}

type versionSection struct {
	title      string
	start, end int
}

func findVersion(lines []mdLine, v string) (versionSection, error) {
	s := versionSection{start: -1, end: len(lines)}
	for i, l := range lines {
		if l.level != 2 {
			continue
		}
		if s.start != -1 && s.end == len(lines) {
			s.end = i
		}
		if headingVersion(l.title) == v {
			if s.start != -1 {
				return s, fmt.Errorf("multiple changelog sections for %s", v)
			}
			s.start, s.title = i, l.title
		}
	}
	if s.start < 0 {
		return s, fmt.Errorf("missing changelog section for %s", v)
	}
	if strings.TrimSpace(joinLines(lines[s.start+1:s.end])) == "" {
		return s, fmt.Errorf("empty changelog section for %s", v)
	}
	return s, nil
}

// ChangelogSection returns the original version heading and body from a
// frozen tree for producers that publish the complete section verbatim.
func ChangelogSection(repo, ref, file, version string) (string, error) {
	t, err := openTree(repo, ref)
	if err != nil {
		return "", err
	}
	lines, err := t.lines(file)
	if err != nil {
		return "", err
	}
	section, err := findVersion(lines, version)
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(joinLines(lines[section.start:section.end])) + "\n", nil
}

func latestVersion(lines []mdLine) string {
	for _, l := range lines {
		if l.level == 2 {
			if v := headingVersion(l.title); v != "" {
				return v
			}
		}
	}
	return ""
}

func joinLines(lines []mdLine) string {
	parts := make([]string, len(lines))
	for i, l := range lines {
		parts[i] = l.text
	}
	return strings.Join(parts, "\n")
}

func componentSections(lines []mdLine, s versionSection) (map[string][]mdLine, error) {
	var indexes []int
	for i := s.start + 1; i < s.end; i++ {
		if lines[i].level == 3 {
			indexes = append(indexes, i)
		}
	}
	if len(indexes) != 2 {
		return nil, errors.New("version section requires exactly one ### SDK and one ### CLI; use #### for subsections")
	}
	out := map[string][]mdLine{}
	for n, i := range indexes {
		title := lines[i].title
		if title != "SDK" && title != "CLI" {
			return nil, errors.New("version section requires exactly ### SDK and ### CLI")
		}
		title = strings.ToLower(title)
		if _, ok := out[title]; ok {
			return nil, errors.New("duplicate component section")
		}
		stop := s.end
		if n+1 < len(indexes) {
			stop = indexes[n+1]
		}
		body := lines[i+1 : stop]
		if strings.TrimSpace(joinLines(body)) == "" {
			return nil, fmt.Errorf("empty %s notes", title)
		}
		out[title] = body
	}
	return out, nil
}

func pinLine(t *tree, source, line, github string) (string, error) {
	var out strings.Builder
	pos := 0
	for _, l := range links(line) {
		raw := line[l.start:l.end]
		d, err := parseDestination(source, raw)
		if err != nil {
			return "", err
		}
		out.WriteString(line[pos:l.start])
		pos = l.end
		if d.external {
			out.WriteString(raw)
			continue
		}
		if err := t.verifyDestination(d); err != nil {
			return "", fmt.Errorf("changelog link %q: %w", raw, err)
		}
		if github == "" {
			return "", errors.New("local release note links require explicit github repository URL")
		}
		kind := "blob"
		if t.entries[d.name].kind == "tree" {
			kind = "tree"
		}
		target := github + "/" + kind + "/" + t.commit
		if d.name != "." {
			// Escape each segment without altering path separators.
			for _, segment := range strings.Split(d.name, "/") {
				target += "/" + url.PathEscape(segment)
			}
		}
		if d.query != "" {
			target += "?" + d.query
		}
		if d.fragment != "" {
			target += "#" + (&url.URL{Fragment: d.fragment}).EscapedFragment()
		}
		if d.bracket {
			target = "<" + target + ">"
		}
		out.WriteString(target)
	}
	out.WriteString(line[pos:])
	return out.String(), nil
}

type noteReport struct {
	PolicySHA256 string `json:"policy_sha256,omitempty"`
	PolicyBlob   string `json:"policy_blob,omitempty"`
	Commit       string `json:"commit"`
	Version      string `json:"version"`
	Component    string `json:"component"`
	Title        string `json:"title"`
	Tag          string `json:"tag"`
	Prerelease   bool   `json:"prerelease"`
	Latest       bool   `json:"latest"`
	Notes        string `json:"notes"`
}

func extractNotes(t *tree, p policy, v, component string) (noteReport, error) {
	r := noteReport{Commit: t.commit, Version: v, Component: component, Title: v, Tag: v, Prerelease: strings.Contains(v, "-")}
	if !validVersion(v) {
		return r, errors.New("explicit canonical --version required")
	}
	if p.Changelog == "" {
		p.Changelog = "CHANGELOG.md"
	}
	lines, err := t.lines(p.Changelog)
	if err != nil {
		return r, err
	}
	section, err := findVersion(lines, v)
	if err != nil {
		return r, err
	}
	body := lines[section.start+1 : section.end]
	switch component {
	case "all":
		r.Latest = !r.Prerelease
	case "sdk", "cli":
		if p.CLIDir == "" || p.GitHub == "" {
			return r, errors.New("SDK/CLI notes require explicit cli-dir and github URL")
		}
		if t.entries[p.CLIDir].kind != "tree" {
			return r, errors.New("cli-dir must be a committed directory")
		}
		sections, err := componentSections(lines, section)
		if err != nil {
			return r, err
		}
		body = sections[component]
		if component == "cli" {
			r.Title = v + " (CLI)"
			r.Tag = p.CLIDir + "/" + v
			r.Latest = !r.Prerelease
		}
	default:
		return r, errors.New("component must be all, sdk or cli")
	}
	out := make([]string, len(body))
	for i, l := range body {
		if l.fenced {
			out[i] = l.text
			continue
		}
		out[i], err = pinLine(t, p.Changelog, l.text, p.GitHub)
		if err != nil {
			return r, err
		}
	}
	r.Notes = strings.TrimSpace(strings.Join(out, "\n")) + "\n"
	if component == "sdk" {
		r.Notes += fmt.Sprintf("\nSee also [%s (CLI)](%s/releases/tag/%s/%s).\n", v, p.GitHub, p.CLIDir, v)
	} else if component == "cli" {
		r.Notes += fmt.Sprintf("\nSee also [%s](%s/releases/tag/%s).\n", v, p.GitHub, v)
	}
	return r, nil
}
