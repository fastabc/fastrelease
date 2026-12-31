package releasedocs

import (
	"fmt"
	"html"
	"regexp"
	"strings"
	"unicode"
)

var (
	fenceRE   = regexp.MustCompile("^[ ]{0,3}(`{3,}|~{3,})(.*)$")
	headingRE = regexp.MustCompile("^[ ]{0,3}(#{1,6})[ \t]+(.+?)\\s*$")
	closingRE = regexp.MustCompile("[ \t]+#+[ \t]*$")
	setextRE  = regexp.MustCompile("^[ ]{0,3}(=+|-+)[ \t]*$")
	anchorRE  = regexp.MustCompile("(?i)<a\\s+[^>]*?\\b(?:id|name)=[\"']([^\"']+)[\"']")
	tagRE     = regexp.MustCompile("<[^>]+>")
	refRE     = regexp.MustCompile("^[ ]{0,3}\\[[^\\]\\n]+\\]:[ \t]*")
)

type mdLine struct {
	text   string
	level  int
	title  string
	fenced bool
}

func markdownLines(text string) ([]mdLine, error) {
	raw := strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n")
	lines := make([]mdLine, len(raw))
	var fence string
	for i, line := range raw {
		lines[i].text = line
		m := fenceRE.FindStringSubmatch(line)
		if fence != "" {
			lines[i].fenced = true
			if m != nil && m[1][0] == fence[0] && len(m[1]) >= len(fence) && strings.TrimSpace(m[2]) == "" {
				fence = ""
			}
			continue
		}
		if m != nil && (m[1][0] != '`' || !strings.Contains(m[2], "`")) {
			fence = m[1]
			lines[i].fenced = true
			continue
		}
		if m := headingRE.FindStringSubmatch(line); m != nil {
			lines[i].level = len(m[1])
			lines[i].title = strings.TrimSpace(closingRE.ReplaceAllString(m[2], ""))
		}
	}
	if fence != "" {
		return lines, fmt.Errorf("unclosed Markdown code fence")
	}
	return lines, nil
}

// inlineCode marks code spans using matching maximal runs of backticks. A
// shorter tick run inside a larger span does not terminate that span.
func inlineCode(s string) []bool {
	mask := make([]bool, len(s))
	for i := 0; i < len(s); {
		if s[i] != '`' || escaped(s, i) {
			i++
			continue
		}
		start := i
		for i < len(s) && s[i] == '`' {
			i++
		}
		length := i - start
		for j := i; j < len(s); {
			if s[j] != '`' {
				j++
				continue
			}
			k := j
			for j < len(s) && s[j] == '`' {
				j++
			}
			if j-k == length {
				for x := start; x < j; x++ {
					mask[x] = true
				}
				i = j
				break
			}
		}
	}
	return mask
}

func escaped(s string, i int) bool {
	n := 0
	for i--; i >= 0 && s[i] == '\\'; i-- {
		n++
	}
	return n%2 == 1
}

type mdLink struct {
	start, end          int // destination only, includes enclosing angle brackets
	label               string
	labelEnd, syntaxEnd int // end of label, then end of whole inline destination/title
}

func linkDestination(line string, at int, reference bool) (int, int, int, bool) {
	for at < len(line) && (line[at] == ' ' || line[at] == '\t') {
		at++
	}
	start := at
	if start == len(line) {
		return 0, 0, 0, false
	}
	if line[at] == '<' {
		at++
		for at < len(line) && (line[at] != '>' || escaped(line, at)) {
			at++
		}
		if at == len(line) {
			return 0, 0, 0, false
		}
		at++
	} else {
		depth := 0
		for at < len(line) {
			c := line[at]
			if (c == '(' || c == ')' || c == ' ' || c == '\t') && !escaped(line, at) {
				switch c {
				case '(':
					depth++
				case ')':
					if depth == 0 {
						goto parsed
					}
					depth--
				case ' ', '\t':
					if depth != 0 {
						return 0, 0, 0, false
					}
					goto parsed
				}
			}
			at++
		}
		if depth != 0 {
			return 0, 0, 0, false
		}
	}
parsed:
	end := at
	if end == start {
		return 0, 0, 0, false
	}
	if reference {
		return start, end, at + 1, true
	}
	for at < len(line) && (line[at] == ' ' || line[at] == '\t') {
		at++
	}
	if at < len(line) && line[at] == ')' {
		return start, end, at + 1, true
	}
	// Titles may use double/single quotes or parentheses.
	if at != end && at < len(line) {
		close := line[at]
		if close == '(' {
			close = ')'
		} else if close != '"' && close != '\'' {
			return 0, 0, 0, false
		}
		at++
		for at < len(line) && (line[at] != close || escaped(line, at)) {
			at++
		}
		if at == len(line) {
			return 0, 0, 0, false
		}
		at++
		for at < len(line) && (line[at] == ' ' || line[at] == '\t') {
			at++
		}
		if at < len(line) && line[at] == ')' {
			return start, end, at + 1, true
		}
	}
	return 0, 0, 0, false
}

// links implements the repository checkers' one-line inline/image and
// reference-definition subset. It ignores code spans rather than replacing
// the source text, so notes can rewrite destinations without altering code.
func links(line string) []mdLink {
	mask := inlineCode(line)
	var out []mdLink
	if m := refRE.FindStringIndex(line); m != nil {
		if a, b, _, ok := linkDestination(line, m[1], true); ok {
			out = append(out, mdLink{start: a, end: b, labelEnd: -1})
		}
		return out
	}
	// Match bracket pairs once. Unlike scanning ahead from each opening
	// bracket, malformed runs of brackets do not cause quadratic rescanning.
	var stack []int
	for i := 0; i < len(line); i++ {
		if mask[i] {
			continue
		}
		switch line[i] {
		case '[':
			if !escaped(line, i) {
				stack = append(stack, i)
			}
		case ']':
			if len(stack) == 0 || escaped(line, i) {
				continue
			}
			start := stack[len(stack)-1]
			stack = stack[:len(stack)-1]
			if i+1 >= len(line) || line[i+1] != '(' {
				continue
			}
			a, b, end, ok := linkDestination(line, i+2, false)
			if ok {
				out = append(out, mdLink{start: a, end: b, label: line[start+1 : i], labelEnd: i, syntaxEnd: end})
				i = end - 1
			}
		}
	}
	return out
}

func slug(title string) string {
	// Preserve heading link labels, dropping destinations and titles without
	// accidentally removing a repeated label or a nested image's text.
	var out strings.Builder
	pos := 0
	for _, l := range links(title) {
		if l.labelEnd < 0 {
			continue
		}
		out.WriteString(title[pos : l.labelEnd+1])
		pos = l.syntaxEnd
	}
	out.WriteString(title[pos:])
	title = out.String()
	title = html.UnescapeString(tagRE.ReplaceAllString(title, ""))
	return strings.Map(func(r rune) rune {
		switch {
		case unicode.IsSpace(r):
			return '-'
		case r == '-' || r == '_' || unicode.IsLetter(r) || unicode.IsNumber(r) || unicode.IsMark(r):
			return unicode.ToLower(r)
		default:
			return -1
		}
	}, strings.TrimSpace(title))
}

func anchors(lines []mdLine) map[string]bool {
	result, headingUsed := map[string]bool{}, map[string]bool{}
	next := map[string]int{}
	for i, line := range lines {
		if line.fenced {
			continue
		}
		mask := inlineCode(line.text)
		for _, m := range anchorRE.FindAllStringSubmatchIndex(line.text, -1) {
			if !mask[m[0]] {
				result[html.UnescapeString(line.text[m[2]:m[3]])] = true
			}
		}
		title := line.title
		if title == "" && i+1 < len(lines) && !lines[i+1].fenced && setextRE.MatchString(lines[i+1].text) {
			title = line.text
		}
		base := slug(title)
		if base == "" {
			continue
		}
		name := base
		if headingUsed[name] {
			n := max(next[base], 1)
			for ; ; n++ {
				name = fmt.Sprintf("%s-%d", base, n)
				if !headingUsed[name] {
					break
				}
			}
			next[base] = n + 1
		}
		headingUsed[name], result[name] = true, true
	}
	return result
}
