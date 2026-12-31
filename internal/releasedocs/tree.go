// Package releasedocs checks repository documentation and extracts release notes
// from one immutable Git commit. It never follows working-tree symlinks or
// fetches network content.
package releasedocs

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/url"
	"os"
	"os/exec"
	"path"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/fastabc/fastrelease/internal/inventory"
)

const maxMarkdown = 8 << 20
const maxTree = 32 << 20
const maxTotalMarkdown = 128 << 20

type treeEntry struct {
	kind string
	oid  string
}

type tree struct {
	repo, commit string
	entries      map[string]treeEntry
	cache        map[string][]mdLine
	anchorCache  map[string]map[string]bool
	readBytes    int
}

func gitBounded(repo string, limit int64, args ...string) ([]byte, error) {
	cmd := exec.Command("git", append([]string{"-C", repo}, args...)...)
	cmd.Env = append(os.Environ(), "GIT_NO_LAZY_FETCH=1", "GIT_NO_REPLACE_OBJECTS=1", "GIT_TERMINAL_PROMPT=0")
	p, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err = cmd.Start(); err != nil {
		return nil, err
	}
	data, err := io.ReadAll(io.LimitReader(p, limit+1))
	if err != nil || int64(len(data)) > limit {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		return nil, errors.New("Git object exceeds read limit or is unreadable")
	}
	if err = cmd.Wait(); err != nil {
		return nil, fmt.Errorf("git %s failed: %w", args[0], err)
	}
	return data, nil
}

func openTree(repo, ref string) (*tree, error) {
	if ref == "" {
		ref = "HEAD"
	}
	commit, err := inventory.Resolve(repo, ref)
	if err != nil {
		return nil, err
	}
	b, err := gitBounded(repo, maxTree, "ls-tree", "--full-tree", "-r", "-t", "-z", commit)
	if err != nil {
		return nil, err
	}
	t := &tree{repo: repo, commit: commit, entries: map[string]treeEntry{".": {kind: "tree"}}, cache: map[string][]mdLine{}, anchorCache: map[string]map[string]bool{}}
	for _, e := range bytes.Split(b, []byte{0}) {
		if len(e) == 0 {
			continue
		}
		head, name, ok := strings.Cut(string(e), "\t")
		f := strings.Fields(head)
		if !ok || len(f) != 3 {
			return nil, errors.New("invalid Git tree entry")
		}
		switch f[0] {
		case "100644", "100755":
			t.entries[name] = treeEntry{"file", f[2]}
		case "040000":
			t.entries[name] = treeEntry{"tree", f[2]}
		case "120000", "160000":
			t.entries[name] = treeEntry{"unsupported", f[2]}
		default:
			return nil, errors.New("unknown Git tree mode")
		}
	}
	return t, nil
}

func validPath(name string) bool {
	return name != "." && fs.ValidPath(name) && !strings.ContainsAny(name, "\\:\x00") && strings.IndexFunc(name, unicode.IsControl) == -1
}

func markdown(name string) bool { return strings.EqualFold(path.Ext(name), ".md") }

func (t *tree) lines(name string) ([]mdLine, error) {
	if m, ok := t.cache[name]; ok {
		return m, nil
	}
	e := t.entries[name]
	if e.kind != "file" || !validPath(name) {
		return nil, fmt.Errorf("%s: not a committed regular file", name)
	}
	raw, err := gitBounded(t.repo, maxMarkdown, "cat-file", "blob", e.oid)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	t.readBytes += len(raw)
	if t.readBytes > maxTotalMarkdown {
		return nil, errors.New("Markdown snapshot exceeds total read limit")
	}
	if !utf8.Valid(raw) {
		return nil, fmt.Errorf("%s: invalid UTF-8", name)
	}
	// Bound per-line parsing work on deliberately pathological Markdown.
	for _, line := range bytes.Split(raw, []byte("\n")) {
		if len(line) > 256<<10 {
			return nil, fmt.Errorf("%s: Markdown line exceeds read limit", name)
		}
	}
	m, err := markdownLines(string(raw))
	// Unclosed fences make link and section boundaries ambiguous. Fail closed.
	if err != nil {
		return m, fmt.Errorf("%s: %w", name, err)
	}
	t.cache[name] = m
	return m, nil
}

type destination struct {
	name, fragment, query string
	external, bracket     bool
}

func parseDestination(source, raw string) (destination, error) {
	var d destination
	if strings.HasPrefix(raw, "<") && strings.HasSuffix(raw, ">") {
		d.bracket = true
		raw = raw[1 : len(raw)-1]
	}
	u, err := url.Parse(raw)
	if err != nil {
		return d, errors.New("invalid Markdown link")
	}
	if u.Scheme != "" || u.Host != "" {
		d.external = true
		return d, nil
	}
	if strings.ContainsAny(u.Path, "\\\x00") || strings.IndexFunc(u.Path, unicode.IsControl) >= 0 || strings.IndexFunc(u.Fragment, unicode.IsControl) >= 0 {
		return d, errors.New("unsafe Markdown link")
	}
	d.name = source
	if u.Path != "" {
		if strings.HasPrefix(u.Path, "/") {
			d.name = path.Clean(strings.TrimLeft(u.Path, "/"))
		} else {
			d.name = path.Join(path.Dir(source), u.Path)
		}
	}
	if d.name == ".." || strings.HasPrefix(d.name, "../") || path.IsAbs(d.name) || d.name != "." && !validPath(d.name) {
		return d, errors.New("Markdown link escapes repository or has invalid path")
	}
	d.fragment, d.query = u.Fragment, u.RawQuery
	return d, nil
}

func (t *tree) verifyDestination(d destination) error {
	if d.external {
		return nil
	}
	e := t.entries[d.name]
	if e.kind != "file" && e.kind != "tree" {
		return errors.New("missing or non-regular target")
	}
	if d.fragment != "" && e.kind == "file" && markdown(d.name) {
		a, ok := t.anchorCache[d.name]
		if !ok {
			lines, err := t.lines(d.name)
			if err != nil {
				return err
			}
			a = anchors(lines)
			t.anchorCache[d.name] = a
		}
		if !a[d.fragment] {
			return errors.New("missing anchor")
		}
	}
	return nil
}
