package releasecontrol

import (
	"bytes"
	"errors"
	"fmt"
	"path"
	"strings"

	"github.com/fastabc/fastrelease/internal/inventory"
	"golang.org/x/mod/modfile"
)

// A staged promotion may adjust exact internal dependency pins and remove
// their development replacements; an approved filename is not permission to
// change arbitrary declarations or third-party requirements.
func verifyManifestChange(before, after inventory.Module) error {
	invalid := errors.New("intermediate go.mod changed outside internal dependency pins and replacements")
	if before.Path != after.Path || before.Manifest == nil || after.Manifest == nil {
		return invalid
	}
	clone := func(m inventory.Module) (*modfile.File, error) {
		b, e := m.Manifest.Format()
		if e != nil {
			return nil, e
		}
		return modfile.Parse("go.mod", b, nil)
	}
	old, e := clone(before)
	if e != nil {
		return invalid
	}
	next, e := clone(after)
	if e != nil {
		return invalid
	}
	if len(old.Require) != len(next.Require) {
		return invalid
	}
	oldReq := map[string]*modfile.Require{}
	for _, r := range old.Require {
		oldReq[r.Mod.Path] = r
	}
	for _, r := range next.Require {
		prev := oldReq[r.Mod.Path]
		if prev == nil {
			return invalid
		}
		// go mod tidy can reclassify an unchanged requirement as direct/indirect.
		if r.Mod.Version != prev.Mod.Version {
			if _, ok := before.Requires[r.Mod.Path]; !ok {
				return invalid
			}
			if _, ok := after.Requires[r.Mod.Path]; !ok {
				return invalid
			}
		}
	}
	// Remove known pin lines (after checking all requirements); retain every
	// unrelated directive, comment and third-party replacement for comparison.
	for _, r := range append([]*modfile.Require(nil), old.Require...) {
		old.DropRequire(r.Mod.Path)
	}
	for _, r := range append([]*modfile.Require(nil), next.Require...) {
		next.DropRequire(r.Mod.Path)
	}
	remaining := map[string]*modfile.Replace{}
	for _, r := range next.Replace {
		remaining[r.Old.String()] = r
	}
	for _, r := range append([]*modfile.Replace(nil), old.Replace...) {
		if x := remaining[r.Old.String()]; x != nil {
			if x.New != r.New {
				return invalid
			}
			continue
		}
		_, known := before.Requires[r.Old.Path]
		rel := r.New.Path == "." || r.New.Path == ".." || strings.HasPrefix(r.New.Path, "./") || strings.HasPrefix(r.New.Path, "../")
		if !known || !rel || r.Old.Version != "" || r.New.Version != "" {
			return invalid
		}
		old.DropReplace(r.Old.Path, r.Old.Version)
	}
	old.Cleanup()
	next.Cleanup()
	a, e := old.Format()
	if e != nil {
		return invalid
	}
	b, e := next.Format()
	if e != nil || !bytes.Equal(a, b) {
		return invalid
	}
	return nil
}
func verifyManifestTransitions(repo, base, head string, changed []string) error {
	a, e := inventory.Read(repo, base)
	if e != nil {
		return e
	}
	b, e := inventory.Read(repo, head)
	if e != nil {
		return e
	}
	old, next := map[string]inventory.Module{}, map[string]inventory.Module{}
	for _, m := range a.Modules {
		old[m.Dir] = m
	}
	for _, m := range b.Modules {
		next[m.Dir] = m
	}
	for _, f := range changed {
		dir := path.Dir(f)
		m, ok := old[dir]
		n, exists := next[dir]
		if !ok || !exists {
			return errors.New("intermediate manifest owner is not an existing Go module")
		}
		if path.Base(f) == "go.mod" {
			if e = verifyManifestChange(m, n); e != nil {
				return fmt.Errorf("%s: %w", f, e)
			}
		}
	}
	return nil
}
