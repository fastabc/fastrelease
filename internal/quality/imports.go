package quality

import (
	"errors"
	"fmt"
	"go/parser"
	"go/token"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/fastabc/fastrelease/internal/inventory"
)

// internalParent mirrors Go's last-internal-segment rule. Only the import
// path subtree rooted at that parent can import this package.
func internalParent(name string) (string, bool) {
	segs := strings.Split(name, "/")
	for i := len(segs) - 1; i >= 0; i-- {
		if segs[i] == "internal" {
			return strings.Join(segs[:i], "/"), true
		}
	}
	return "", false
}

func owner(mods []inventory.Module, name string, byImport bool) string {
	best, owner := -1, ""
	for _, m := range mods {
		key := m.Dir
		if byImport {
			key = m.Path
		} else if key == "." {
			key = ""
		}
		if len(key) > best && (key == "" || within(name, key)) {
			best, owner = len(key), m.Dir
		}
	}
	return owner
}

type importExceptionMatch struct {
	importException
	Matches int `json:"matches"`
}

func prepareExceptions(s inventory.Snapshot, mods map[string]string, root string, exceptions []importException) ([]importExceptionMatch, map[importExceptionKey]int, error) {
	out := make([]importExceptionMatch, 0, len(exceptions))
	positions := map[importExceptionKey]int{}
	// Verify the *package* exists in frozen Go source, not merely a module
	// prefix. A stale or misspelled target is not an allowable exception.
	trackedPackages := map[string]bool{}
	for f := range s.Files {
		if path.Ext(f) == ".go" && !strings.HasSuffix(f, "_test.go") {
			trackedPackages[path.Join(root, path.Dir(f))] = true
		}
	}
	for _, e := range exceptions {
		parent, internal := internalParent(e.Package)
		from := mods[e.From]
		dest := owner(s.Modules, e.Package, true)
		if _, dup := positions[e.key()]; dup || from == "" || dest == "" || dest == e.From || !trackedPackages[e.Package] || !internal || parent == "" || !(within(from, parent) || within(parent, from)) {
			return nil, nil, fmt.Errorf("invalid internal import exception: %s -> %s (require existing distinct same-repository modules and Go internal visibility)", e.From, e.Package)
		}
		positions[e.key()] = len(out)
		out = append(out, importExceptionMatch{importException: e})
	}
	return out, positions, nil
}

func checkImports(dir string, s inventory.Snapshot, exceptions []importException) ([]importExceptionMatch, error) {
	mods := map[string]string{}
	for _, m := range s.Modules {
		mods[m.Dir] = m.Path
	}
	root := mods["."]
	if root == "" {
		return nil, errors.New("missing root Go module")
	}
	for _, m := range s.Modules {
		if want := path.Join(root, m.Dir); m.Path != want {
			return nil, fmt.Errorf("module path mismatch for %s: got %s, want %s", m.Dir, m.Path, want)
		}
	}
	matched, positions, err := prepareExceptions(s, mods, root, exceptions)
	if err != nil {
		return nil, err
	}
	files := make([]string, 0, len(s.Files))
	for f := range s.Files {
		files = append(files, f)
	}
	sort.Strings(files)
	for _, f := range files {
		fs := token.NewFileSet()
		data, e := os.ReadFile(filepath.Join(dir, filepath.FromSlash(f)))
		if e != nil {
			return nil, e
		}
		ast, e := parser.ParseFile(fs, f, data, parser.ImportsOnly)
		if e != nil {
			return nil, e
		}
		from := owner(s.Modules, path.Dir(f), false)
		importer := path.Join(root, path.Dir(f))
		hit := map[int]bool{}
		for _, imp := range ast.Imports {
			target, e := strconv.Unquote(imp.Path.Value)
			if e != nil {
				return nil, e
			}
			parent, internal := internalParent(target)
			if !internal {
				continue
			}
			dest := owner(s.Modules, target, true)
			if dest == "" || dest == from {
				continue
			}
			i, ok := positions[importExceptionKey{from, target}]
			if !ok || parent == "" || !within(importer, parent) {
				return nil, fmt.Errorf("%s: module %s imports internal package %s of module %s", fs.Position(imp.Pos()), from, target, dest)
			}
			if !hit[i] {
				matched[i].Matches++
				hit[i] = true
			}
		}
	}
	for _, m := range matched {
		if m.Matches == 0 {
			return nil, fmt.Errorf("unused internal import exception: %s -> %s", m.From, m.Package)
		}
	}
	return matched, nil
}
