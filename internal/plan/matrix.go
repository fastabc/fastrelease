package plan

import (
	"errors"
	"fmt"
	"go/version"
	"slices"
	"strings"

	"github.com/fastabc/fastrelease/internal/inventory"
)

// MatrixRequest is a read-only, runner-neutral inventory projection. Published
// selection uses each target's own checked tag commit rather than HEAD.
type MatrixRequest struct {
	Ref, Version, Role, GoFloor string
	Published, Staged           bool
	Targets                     []string
}

type MatrixRow struct {
	Module     string `json:"module"`
	Go         string `json:"go"`
	Role       string `json:"role"`
	Commit     string `json:"commit"`
	Tag        string `json:"tag,omitempty"`
	SourceKind string `json:"source_kind,omitempty"`
}

type MatrixGroup struct {
	Go      string   `json:"go"`
	Targets []string `json:"targets"`
}

type Matrix struct {
	Include       []MatrixRow   `json:"include"`
	SDKFloors     []string      `json:"sdk_floors"`
	NativeFloors  []string      `json:"native_floors"`
	MinimumFloors []string      `json:"minimum_floors"`
	SDKGroups     []MatrixGroup `json:"sdk_groups"`
	RootFloor     string        `json:"root_floor"`
	Commit        string        `json:"commit"`
	PolicySHA256  string        `json:"policy_sha256"`
	PolicyBlob    string        `json:"policy_blob,omitempty"`
	Scope         string        `json:"scope"`
}

// GitHubMatrix computes stable JSON arrays usable by fromJSON. It does not
// infer OS/runner, services, permissions, or extra policy-unrelated toolchains.
func GitHubMatrix(repo string, raw []byte, req MatrixRequest) (Matrix, error) {
	out := Matrix{Include: []MatrixRow{}, SDKFloors: []string{}, NativeFloors: []string{}, MinimumFloors: []string{}, SDKGroups: []MatrixGroup{}, Scope: "frozen-go-module-inventory"}
	p, err := parsePolicy(raw)
	if err != nil {
		return out, err
	}
	if req.Role != "" && !validRole(req.Role) {
		return out, errors.New("unknown role")
	}
	if req.GoFloor != "" && !version.IsValid(Floor(strings.TrimPrefix(req.GoFloor, "go"))) {
		return out, errors.New("invalid Go floor")
	}
	if len(slices.Compact(slices.Sorted(slices.Values(req.Targets)))) != len(req.Targets) {
		return out, errors.New("duplicate matrix target")
	}
	if req.Published && req.Staged {
		return out, errors.New("choose published or staged matrix")
	}
	out.PolicySHA256 = p.digest
	var rows []MatrixRow
	if req.Published || req.Staged {
		checked, err := Check(repo, raw, Request{Ref: req.Ref, Version: req.Version, Published: req.Published, Staged: req.Staged, Targets: req.Targets})
		if err != nil {
			return out, err
		}
		out.Commit, out.Scope = checked.Commit, checked.Mode
		trees := map[string]inventory.Snapshot{}
		for _, ev := range checked.Checked {
			if !slices.Contains(checked.Targets, ev.Dir) && ev.Dir != "." {
				continue
			}
			tree, ok := trees[ev.Commit]
			if !ok {
				tree, err = inventory.Read(repo, ev.Commit)
				if err != nil {
					return out, err
				}
				trees[ev.Commit] = tree
			}
			found := false
			for _, m := range tree.Modules {
				if m.Dir != ev.Dir {
					continue
				}
				found = true
				if ev.Dir == "." {
					out.RootFloor = strings.TrimPrefix(Floor(m.Go), "go")
				}
				if !slices.Contains(checked.Targets, ev.Dir) {
					break
				}
				kind := ev.SourceKind
				if req.Published {
					kind = SourcePublished
				}
				rows = append(rows, MatrixRow{ev.Dir, strings.TrimPrefix(Floor(m.Go), "go"), p.Roles[ev.Dir], ev.Commit, ev.Tag, kind})
				break
			}
			if !found {
				return out, fmt.Errorf("%s: missing tagged module", ev.Dir)
			}
		}
	} else {
		ref := req.Ref
		if ref == "" {
			ref = "HEAD"
		}
		s, err := inventory.Read(repo, ref)
		if err != nil {
			return out, err
		}
		g, err := newGraph(s, p, req.Version)
		if err != nil {
			return out, err
		}
		if err = g.development(); err != nil {
			return out, err
		}
		out.Commit = g.Commit
		for _, d := range req.Targets {
			if _, ok := g.byDir[d]; !ok {
				return out, fmt.Errorf("unknown target %s", d)
			}
		}
		for _, m := range g.Modules {
			goFloor := strings.TrimPrefix(Floor(m.Go), "go")
			if m.Dir == "." {
				out.RootFloor = goFloor
			}
			if len(req.Targets) != 0 && !slices.Contains(req.Targets, m.Dir) {
				continue
			}
			rows = append(rows, MatrixRow{m.Dir, goFloor, m.Role, g.Commit, m.Tag, ""})
		}
	}
	slices.SortFunc(rows, func(a, b MatrixRow) int { return strings.Compare(a.Module, b.Module) })
	groups := map[string][]string{}
	for _, row := range rows {
		if req.Role != "" && req.Role != row.Role {
			continue
		}
		if req.GoFloor != "" && Floor(strings.TrimPrefix(req.GoFloor, "go")) != "go"+row.Go {
			continue
		}
		out.Include = append(out.Include, row)
		out.NativeFloors = append(out.NativeFloors, row.Go)
		if row.Role != "cli" {
			out.MinimumFloors = append(out.MinimumFloors, row.Go)
		}
		if row.Role == "sdk" {
			groups[row.Go] = append(groups[row.Go], row.Module)
		}
	}
	for g := range groups {
		out.SDKFloors = append(out.SDKFloors, g)
	}
	slices.Sort(out.SDKFloors)
	for _, g := range out.SDKFloors {
		out.SDKGroups = append(out.SDKGroups, MatrixGroup{g, groups[g]})
	}
	slices.Sort(out.NativeFloors)
	out.NativeFloors = slices.Compact(out.NativeFloors)
	slices.Sort(out.MinimumFloors)
	out.MinimumFloors = slices.Compact(out.MinimumFloors)
	return out, nil
}
