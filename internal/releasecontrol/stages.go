package releasecontrol

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"path"
	"slices"
	"strings"

	"github.com/fastabc/fastrelease/internal/inventory"
	"github.com/fastabc/fastrelease/internal/plan"
)

type stageSpec struct {
	Commit  string   `json:"commit"`
	Targets []string `json:"targets"`
	Changes []string `json:"allow_changes"`
}

// Explicit JSON array, with exact keys: an ambiguous approval is not usable.
func readStages(name string) ([]stageSpec, error) {
	b, e := smallFile(name, 1<<20)
	if e != nil {
		return nil, errors.New("cannot read stages")
	}
	errForm := errors.New("invalid reviewed stage list")
	d := json.NewDecoder(bytes.NewReader(b))
	tok, e := d.Token()
	if e != nil || tok != json.Delim('[') {
		return nil, errForm
	}
	var out []stageSpec
	for d.More() {
		tok, e = d.Token()
		if e != nil || tok != json.Delim('{') {
			return nil, errForm
		}
		seen := map[string]bool{}
		var s stageSpec
		for d.More() {
			key, e := d.Token()
			k, ok := key.(string)
			if e != nil || !ok || seen[k] {
				return nil, errForm
			}
			seen[k] = true
			switch k {
			case "commit":
				e = d.Decode(&s.Commit)
			case "targets":
				e = d.Decode(&s.Targets)
			case "allow_changes":
				e = d.Decode(&s.Changes)
			default:
				return nil, errForm
			}
			if e != nil {
				return nil, errForm
			}
		}
		if tok, e = d.Token(); e != nil || tok != json.Delim('}') || !oidRE.MatchString(s.Commit) || len(s.Targets) == 0 {
			return nil, errForm
		}
		out = append(out, s)
		if len(out) > 256 {
			return nil, errForm
		}
	}
	if tok, e = d.Token(); e != nil || tok != json.Delim(']') || d.Decode(new(any)) != io.EOF || len(out) == 0 {
		return nil, errForm
	}
	return out, nil
}

// freezeStages compares actual commit snapshots. Plans enforce role identity
// and refuse any release target whose dependency belongs to a later stage.
func freezeStages(o options, raw []byte, head plan.Plan, stages []stageSpec) (map[string]string, [][]plan.Target, error) {
	commits := map[string]string{}
	var batches [][]plan.Target
	if len(stages) == 0 || stages[len(stages)-1].Commit != head.Commit {
		return nil, nil, errors.New("last stage must match the requested candidate")
	}
	if len(stages) > 1 && head.SameCommit {
		return nil, nil, errors.New("policy requires all release targets at one commit")
	}
	targets := map[string]plan.Target{}
	for _, b := range head.ReleaseBatches {
		for _, t := range b {
			targets[t.Dir] = t
		}
	}
	for i, s := range stages {
		if i == 0 && len(s.Changes) > 0 {
			return nil, nil, errors.New("first stage cannot approve intermediate changes")
		}
		if i > 0 {
			for _, f := range s.Changes {
				if commits[path.Dir(f)] != "" {
					return nil, nil, errors.New("intermediate manifest belongs to an already released module")
				}
			}
			if e := stage(o.repo, stages[i-1].Commit, s.Commit, s.Changes); e != nil {
				return nil, nil, e
			}
		}
		snap, e := inventory.Read(o.repo, s.Commit)
		if e != nil {
			return nil, nil, e
		}
		if snap.Commit != s.Commit {
			return nil, nil, errors.New("stage must name a commit, not a tag object")
		}
		for _, f := range s.Changes {
			if _, ok := snap.Files[path.Join(path.Dir(f), "go.mod")]; !ok {
				return nil, nil, errors.New("unrecognized stage manifest owner")
			}
		}
		current := map[string]bool{}
		for _, d := range s.Targets {
			if _, ok := targets[d]; !ok || current[d] || commits[d] != "" {
				return nil, nil, errors.New("unknown or duplicate stage target")
			}
			current[d] = true
		}
		staged, e := plan.BuildSelected(snap, raw, o.version, s.Targets)
		if e != nil {
			return nil, nil, e
		}
		// Dependency closure is distinct from explicit publication targets:
		// BuildSelected puts unselected upstreams in Layers, not ReleaseBatches.
		for _, layer := range staged.Layers {
			for _, t := range layer {
				if !current[t.Dir] && commits[t.Dir] == "" {
					return nil, nil, errors.New("stage depends on an unplanned or later upstream")
				}
			}
		}
		for _, batch := range staged.ReleaseBatches {
			for _, t := range batch {
				if !current[t.Dir] || targets[t.Dir] != t {
					return nil, nil, errors.New("stage changes target tag identity")
				}
			}
			batches = append(batches, batch)
		}
		// Check each stage's selected Go manifests with strict pin rules, not
		// candidates from a later tree nor external availability as a substitute.
		if _, e = plan.Check(o.repo, raw, plan.Request{Ref: s.Commit, Version: o.version, Targets: s.Targets, Strict: true}); e != nil {
			return nil, nil, e
		}
		for _, d := range s.Targets {
			commits[d] = s.Commit
		}
	}
	if len(commits) != len(targets) {
		return nil, nil, errors.New("stage list does not cover every selected target")
	}
	// Preserve cross-stage policy order (including root-last and SDK-first).
	stageOf := map[string]int{}
	for i, s := range stages {
		for _, d := range s.Targets {
			stageOf[d] = i
		}
	}
	if head.ReleaseOrder == "root-last" {
		if i, ok := stageOf["."]; ok && i != len(stages)-1 {
			return nil, nil, errors.New("root-last policy ordering violated")
		}
	}
	if head.ReleaseOrder == "sdk-first" {
		var policy struct {
			Roles map[string]string `json:"roles"`
		}
		if json.Unmarshal(raw, &policy) != nil {
			return nil, nil, errors.New("invalid policy")
		}
		lastSDK := -1
		firstCLI := len(stages)
		for d, i := range stageOf {
			switch strings.ToLower(policy.Roles[d]) {
			case "sdk":
				lastSDK = max(lastSDK, i)
			case "cli":
				firstCLI = min(firstCLI, i)
			}
		}
		if firstCLI < lastSDK {
			return nil, nil, errors.New("SDK-first policy ordering violated")
		}
	}
	return commits, batches, nil
}
func splitBatches(batches [][]plan.Target, base map[string]bool) [][]plan.Target {
	var out [][]plan.Target
	for _, want := range []bool{true, false} {
		for _, b := range batches {
			group := slices.DeleteFunc(slices.Clone(b), func(t plan.Target) bool { return base[t.Dir] != want })
			if len(group) > 0 {
				out = append(out, group)
			}
		}
	}
	return out
}
