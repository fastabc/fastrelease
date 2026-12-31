package consumer

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"

	"github.com/fastabc/fastrelease/internal/inventory"
	"github.com/fastabc/fastrelease/internal/plan"
)

// The consumer gates accept SDKs only. Resolve floors against each exact
// source (including staged predecessors), never against the caller's checkout.
func (s sandbox) selectSDKs(ctx context.Context, repo string, raw []byte, roles map[string]string, req plan.Request, matchGo bool) ([]string, error) {
	if len(req.Targets) > 0 {
		if matchGo {
			return nil, errors.New("--match-go cannot be combined with --target")
		}
		for _, d := range req.Targets {
			if roles[d] != "sdk" {
				return nil, fmt.Errorf("%s: expected SDK target", d)
			}
		}
		return slices.Clone(req.Targets), nil
	}
	var dirs []string
	for d, role := range roles {
		if role == "sdk" {
			dirs = append(dirs, d)
		}
	}
	if len(dirs) == 0 {
		return nil, errors.New("no Go SDK consumer targets")
	}
	slices.Sort(dirs)
	if !matchGo {
		return dirs, nil
	}
	gov, err := s.goVersion(ctx)
	if err != nil {
		return nil, err
	}
	matrix, err := plan.GitHubMatrix(repo, raw, plan.MatrixRequest{
		Ref: req.Ref, Version: req.Version, Role: "sdk", GoFloor: gov, Published: req.Published, Staged: req.Staged, Targets: dirs,
	})
	if err != nil {
		return nil, err
	}
	dirs = dirs[:0]
	for _, row := range matrix.Include {
		dirs = append(dirs, row.Module)
	}
	if len(dirs) == 0 {
		return nil, fmt.Errorf("no SDK modules match Go floor %s", gov)
	}
	return dirs, nil
}

// Evidence discovery and the independent verifier must walk the same modules
// from the same per-tag snapshots, even when two modules share a commit.
type cohort struct {
	byDir  map[string]frozen
	byPath map[string]frozen
}

func indexCohort(checked plan.Report, trees map[string]inventory.Snapshot) (cohort, error) {
	c := cohort{byDir: map[string]frozen{}, byPath: map[string]frozen{}}
	for _, ev := range checked.Checked {
		snap, ok := trees[ev.Commit]
		if !ok || snap.Commit != ev.Commit {
			return cohort{}, fmt.Errorf("%s: missing frozen snapshot", ev.Dir)
		}
		i := slices.IndexFunc(snap.Modules, func(m inventory.Module) bool { return m.Dir == ev.Dir })
		if i < 0 {
			return cohort{}, fmt.Errorf("%s: missing frozen module", ev.Dir)
		}
		m := snap.Modules[i]
		f := frozen{ev, m, snap}
		c.byDir[ev.Dir], c.byPath[m.Path] = f, f
	}
	return c, nil
}

// Deterministic post-order keeps all upstream checksums available before a
// dependent is verified and stabilizes the sources array in JSON reports.
func (c cohort) closure(dir string) ([]frozen, error) {
	target, ok := c.byDir[dir]
	if !ok {
		return nil, fmt.Errorf("%s: missing frozen target", dir)
	}
	var order []frozen
	seen := map[string]bool{}
	var visit func(frozen) error
	visit = func(f frozen) error {
		if seen[f.mod.Path] {
			return nil
		}
		seen[f.mod.Path] = true
		for _, dep := range slices.Sorted(maps.Keys(f.mod.Requires)) {
			upstream, ok := c.byPath[dep]
			if !ok {
				return fmt.Errorf("%s: missing frozen closure %s", dir, dep)
			}
			if err := visit(upstream); err != nil {
				return err
			}
		}
		order = append(order, f)
		return nil
	}
	if err := visit(target); err != nil {
		return nil, err
	}
	return order, nil
}
