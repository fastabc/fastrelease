package apicheck

import (
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/fastabc/fastrelease/internal/inventory"
	"golang.org/x/mod/modfile"
)

func partitionModuleFiles(s inventory.Snapshot) (full, src map[string]map[string]string) {
	full = map[string]map[string]string{}
	src = map[string]map[string]string{}
	nested := make([]string, 0, len(s.Modules))
	for _, m := range s.Modules {
		full[m.Dir] = map[string]string{}
		src[m.Dir] = map[string]string{}
		if m.Dir != "." {
			nested = append(nested, m.Dir)
		}
	}
	// Longest prefix first so nested sub-modules claim their own files before parents.
	slices.SortFunc(nested, func(a, b string) int {
		if len(a) != len(b) {
			return len(b) - len(a)
		}
		return strings.Compare(a, b)
	})
	for name, oid := range s.Files {
		owner := "."
		rel := name
		for _, mDir := range nested {
			if rest, ok := strings.CutPrefix(name, mDir+"/"); ok {
				owner = mDir
				rel = rest
				break
			}
		}
		isBuildSrc := (strings.HasSuffix(rel, ".go") && !strings.HasSuffix(rel, "_test.go")) || strings.HasSuffix(rel, ".s")
		isManifest := rel == "go.mod" || rel == "go.sum"
		if isBuildSrc {
			src[owner][rel] = oid
			full[owner][rel] = oid
		} else if isManifest {
			full[owner][rel] = oid
		}
	}
	return full, src
}

func sameKeys(a, b map[string]string) bool {
	if len(a) != len(b) {
		return false
	}
	for k := range a {
		if _, ok := b[k]; !ok {
			return false
		}
	}
	return true
}

func rewriteSameRepoReplaces(modDir string, depDirs map[string]string) error {
	modPath := filepath.Join(modDir, "go.mod")
	raw, err := os.ReadFile(modPath)
	if err != nil {
		return err
	}
	mf, err := modfile.Parse("go.mod", raw, nil)
	if err != nil {
		return err
	}
	for _, r := range slices.Clone(mf.Replace) {
		if _, ok := depDirs[r.Old.Path]; ok {
			if err := mf.DropReplace(r.Old.Path, r.Old.Version); err != nil {
				return err
			}
		}
	}
	paths := make([]string, 0, len(depDirs))
	for p := range depDirs {
		paths = append(paths, p)
	}
	slices.Sort(paths)
	for _, p := range paths {
		if err := mf.AddReplace(p, "", filepath.ToSlash(depDirs[p]), ""); err != nil {
			return err
		}
	}
	mf.Cleanup()
	formatted, err := mf.Format()
	if err != nil {
		return err
	}
	return os.WriteFile(modPath, formatted, 0600)
}
