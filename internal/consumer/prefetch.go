package consumer

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/fastabc/fastrelease/internal/inventory"
	"github.com/fastabc/fastrelease/internal/plan"
	"golang.org/x/mod/modfile"
	"golang.org/x/mod/module"
)

// PrefetchRequest warms the local Go module download cache with external
// dependencies discovered from frozen Git commits only. Never touches the
// source worktree or downloads unpublished same-repository modules.
type PrefetchRequest struct {
	PolicyBlob                string
	Published, Staged, Formal bool
	Ref, Base, GoBinary       string
	Version, EvidenceOut      string
	Targets                   []string
	MatchGo, Network          bool
}

type PrefetchReport struct {
	Scope          string   `json:"scope"`
	Commit         string   `json:"commit"`
	PolicySHA256   string   `json:"policy_sha256"`
	PolicyBlob     string   `json:"policy_blob,omitempty"`
	Go             string   `json:"go"`
	Targets        []string `json:"targets"`
	BaseVersion    string   `json:"base_version,omitempty"`
	Modules        int      `json:"modules_prefetched"`
	EvidenceSHA256 string   `json:"evidence_sha256,omitempty"`
}

func Prefetch(ctx context.Context, repo string, raw []byte, req PrefetchRequest) (PrefetchReport, error) {
	var out PrefetchReport
	if (req.EvidenceOut == "") != (req.Version == "") {
		return out, errors.New("external evidence requires both exact version and evidence output")
	}
	if !req.Network {
		return out, errors.New("prefetch requires explicit --network opt-in")
	}
	if req.Published && (req.Staged || req.Ref != "" || req.Version == "") {
		return out, errors.New("published prefetch requires exact version and excludes staged candidate ref")
	}
	if req.MatchGo && len(req.Targets) > 0 {
		return out, errors.New("--match-go cannot be combined with --target")
	}
	var pol policyBits
	if err := json.Unmarshal(raw, &pol); err != nil {
		return out, err
	}
	tmp, err := os.MkdirTemp("", "fastrelease-prefetch-*")
	if err != nil {
		return out, err
	}
	defer Cleanup(tmp)
	s, err := newSandbox(ctx, tmp, req.GoBinary)
	if err != nil {
		return out, err
	}
	gov, err := s.goVersion(ctx)
	if err != nil {
		return out, err
	}
	ref := req.Ref
	if ref == "" && !req.Published {
		ref = "HEAD"
	}
	targets := slices.Clone(req.Targets)
	if req.MatchGo {
		targets, err = s.matchGoSelection(ctx, repo, raw, ref, req.Version, req.Published, req.Staged)
		if err != nil {
			return out, err
		}
	} else if len(targets) == 0 {
		for dir, role := range pol.Roles {
			if role == "sdk" {
				targets = append(targets, dir)
			}
		}
		slices.Sort(targets)
	}
	if len(targets) == 0 {
		return out, errors.New("no Go SDK targets to prefetch")
	}
	checked, err := plan.Check(repo, raw, plan.Request{Ref: ref, Version: req.Version, Targets: targets, Published: req.Published, Staged: req.Staged, Strict: req.Formal && !req.Published})
	if err != nil {
		return out, err
	}
	checked.PolicyBlob = req.PolicyBlob
	if req.Formal && !req.Published && !req.Staged {
		if err = assertUntaggedCandidates(repo, checked); err != nil {
			return out, err
		}
	}
	type prefetchPlan struct {
		report          plan.Report
		replaceSameRepo bool
	}
	plans := []prefetchPlan{{report: checked, replaceSameRepo: true}}
	baseVer := req.Base
	if baseVer != "" {
		if baseVer == "latest" {
			baseVer, err = inventory.LatestStableRootTag(repo, pol.Module)
			if err != nil {
				return out, err
			}
		}
		baseChecked, err := plan.Check(repo, raw, plan.Request{
			Published:             true,
			Version:               baseVer,
			Targets:               targets,
			AllowLegacySums:       true,
			AllowNewTargets:       true,
			AllowExtraPolicyRoles: true,
		})
		if err != nil {
			return out, err
		}
		plans = append(plans, prefetchPlan{report: baseChecked, replaceSameRepo: true})
	}

	rootPrefix, _, _ := module.SplitPathVersion(pol.Module)
	sameRepo := func(p string) bool {
		return rootPrefix != "" && (p == rootPrefix || strings.HasPrefix(p, rootPrefix+"/"))
	}

	trees := map[string]inventory.Snapshot{}
	roots := map[string]string{}
	loadTree := func(commit string) (inventory.Snapshot, string, error) {
		if r := roots[commit]; r != "" {
			return trees[commit], r, nil
		}
		snap, err := inventory.Read(repo, commit)
		if err != nil {
			return inventory.Snapshot{}, "", err
		}
		dst := filepath.Join(tmp, "src-"+commit)
		if err := Materialize(ctx, repo, dst, snap); err != nil {
			return inventory.Snapshot{}, "", err
		}
		trees[commit] = snap
		roots[commit] = dst
		return snap, dst, nil
	}

	prefetched := map[module.Version]bool{}
	seenMod := map[string]bool{}
	idx := 0
	for planIdx, pp := range plans {
		isBaseline := planIdx > 0
		planCommits := map[string]string{}
		for _, ev := range pp.report.Checked {
			planCommits[ev.Dir] = ev.Commit
		}
		for _, ev := range pp.report.Checked {
			key := fmt.Sprintf("%s\x00%s\x00%v", ev.Commit, ev.Dir, isBaseline)
			if seenMod[key] {
				continue
			}
			seenMod[key] = true
			snap, root, err := loadTree(ev.Commit)
			if err != nil {
				return out, err
			}
			var targetMod inventory.Module
			localDirs := map[string]string{}
			for _, m := range snap.Modules {
				modRoot := root
				if c := planCommits[m.Dir]; c != "" && c != ev.Commit {
					_, depRoot, err := loadTree(c)
					if err != nil {
						return out, err
					}
					modRoot = depRoot
				}
				localDirs[m.Path] = filepath.Join(modRoot, filepath.FromSlash(m.Dir))
				if m.Dir == ev.Dir {
					targetMod = m
				}
			}
			if targetMod.Path == "" {
				return out, fmt.Errorf("%s: missing module in snapshot %s", ev.Dir, ev.Commit)
			}
			if isBaseline {
				// Skip baseline prefetch only when the module and every same-repo
				// dependency in its baseline snapshot keep the exact same Go floor
				// and external requirements as the candidate commit already prefetched.
				if candSnap, ok := trees[checked.Commit]; ok {
					candByDir := map[string]inventory.Module{}
					for _, cm := range candSnap.Modules {
						candByDir[cm.Dir] = cm
					}
					baseByPath := map[string]inventory.Module{}
					for _, bm := range snap.Modules {
						baseByPath[bm.Path] = bm
					}
					unchangedExt := func(bm inventory.Module) bool {
						cm, ok := candByDir[bm.Dir]
						return ok && cm.Path == bm.Path && cm.Go == bm.Go && sameExternalRequires(cm.External, bm.External)
					}
					skipBase := unchangedExt(targetMod)
					if skipBase {
						for reqPath := range targetMod.Requires {
							depMod, ok := baseByPath[reqPath]
							if !ok || (planCommits[depMod.Dir] != "" && planCommits[depMod.Dir] != ev.Commit) || !unchangedExt(depMod) {
								skipBase = false
								break
							}
						}
					}
					if skipBase {
						continue
					}
				}
			}
			idx++
			if err := prefetchModule(ctx, s, tmp, idx, root, targetMod, snap.Files[pol.Fixtures[ev.Dir]], repo, localDirs, pp.replaceSameRepo, isBaseline, sameRepo, prefetched); err != nil {
				return out, fmt.Errorf("%s: %w", ev.Dir, err)
			}
		}
	}

	var digest string
	if req.EvidenceOut != "" {
		data, err := buildEvidence(ctx, s, repo, checked, pol, trees)
		if err != nil {
			return out, err
		}
		if err = writeExternalEvidence(req.EvidenceOut, data); err != nil {
			return out, err
		}
		digest = evidenceDigest(data)
	}
	return PrefetchReport{
		EvidenceSHA256: digest,
		Scope:          "external-module-cache-prefetch",
		Commit:         checked.Commit,
		PolicySHA256:   checked.PolicySHA256,
		PolicyBlob:     req.PolicyBlob,
		Go:             gov,
		Targets:        checked.Targets,
		BaseVersion:    baseVer,
		Modules:        len(prefetched),
	}, nil
}

func sameExternalRequires(a, b map[string]string) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if b[k] != v {
			return false
		}
	}
	return true
}

func prefetchModule(ctx context.Context, s sandbox, tmp string, idx int, root string, m inventory.Module, fixtureOID, repo string, localDirs map[string]string, replaceSameRepo, baselineOnly bool, sameRepo func(string) bool, seen map[module.Version]bool) error {
	modDir := filepath.Join(root, filepath.FromSlash(m.Dir))
	rawMod, err := os.ReadFile(filepath.Join(modDir, "go.mod"))
	if err != nil {
		return err
	}
	mf, err := modfile.Parse("go.mod", rawMod, nil)
	if err != nil {
		return err
	}
	if replaceSameRepo {
		for _, r := range slices.Clone(mf.Replace) {
			if sameRepo(r.Old.Path) {
				if err := mf.DropReplace(r.Old.Path, r.Old.Version); err != nil {
					return err
				}
			}
		}
		// Replace every sibling same-repository module with its materialized frozen
		// directory so Go never tries to fetch unpublished same-repo versions.
		var paths []string
		for p := range localDirs {
			if p != m.Path {
				paths = append(paths, p)
			}
		}
		slices.Sort(paths)
		for _, p := range paths {
			if err := mf.AddReplace(p, "", localDirs[p], ""); err != nil {
				return err
			}
		}
		mf.Cleanup()
	}
	modBytes, err := mf.Format()
	if err != nil {
		return err
	}
	altDir := filepath.Join(tmp, fmt.Sprintf("modfile-%d", idx))
	altMod := filepath.Join(altDir, "go.mod")
	if err := write(altMod, modBytes); err != nil {
		return err
	}
	if sumBytes, err := os.ReadFile(filepath.Join(modDir, "go.sum")); err == nil {
		if err := write(filepath.Join(altDir, "go.sum"), sumBytes); err != nil {
			return err
		}
	}
	// Warm module zips + .mod + .info for this module's build list, tidy graph
	// (including transitive test-only zips checked by candidate tidy), and full MVS graph.
	if _, err := runPrefetchGo(ctx, s, modDir, "mod", "download", "-modfile="+altMod); err != nil {
		return err
	}
	if baselineOnly {
		// Published baseline for api-check only needs its exact pinned external modules downloaded.
		out, err := runPrefetchGo(ctx, s, modDir, "list", "-mod=readonly", "-modfile="+altMod, "-m", "-json", "all")
		if err != nil {
			return err
		}
		recordExternalModules(out, sameRepo, seen)
		return nil
	}
	if _, err := runPrefetchGo(ctx, s, modDir, "mod", "tidy", "-modfile="+altMod); err != nil {
		return err
	}
	out, err := runPrefetchGo(ctx, s, modDir, "list", "-mod=mod", "-modfile="+altMod, "-m", "-json", "all")
	if err != nil {
		return err
	}
	recordExternalModules(out, sameRepo, seen)

	// Also warm transitive .mod/.info files seen by a fresh downstream consumer
	// importing this module (e.g. pre-Go-1.17 indirect modules like check.v1).
	consDir := filepath.Join(tmp, fmt.Sprintf("consumer-%d", idx))
	var b strings.Builder
	fmt.Fprintf(&b, "module example.test/fastrelease-prefetch\n\ngo %s\n\nrequire %s %s\n", m.Go, m.Path, prefetchPlaceholder(m.Path))
	allPaths := make([]string, 0, len(localDirs))
	for p := range localDirs {
		allPaths = append(allPaths, p)
	}
	slices.Sort(allPaths)
	for _, p := range allPaths {
		fmt.Fprintf(&b, "replace %s => %s\n", p, filepath.ToSlash(localDirs[p]))
	}
	if err := write(filepath.Join(consDir, "go.mod"), []byte(b.String())); err != nil {
		return err
	}
	hasConsumerSrc := false
	if fixtureOID != "" {
		body, err := blob(ctx, repo, fixtureOID)
		if err != nil {
			return err
		}
		if err := write(filepath.Join(consDir, "consumer_test.go"), body); err != nil {
			return err
		}
		hasConsumerSrc = true
	} else {
		pkgOut, err := runPrefetchGo(ctx, s, modDir, "list", "-mod=mod", "-modfile="+altMod, "-f", "{{if ne .Name \"main\"}}{{.ImportPath}}{{end}}", "./...")
		if err == nil {
			var imports []string
			for _, line := range strings.Split(strings.TrimSpace(string(pkgOut)), "\n") {
				p := strings.TrimSpace(line)
				if p == "" {
					continue
				}
				rel := strings.TrimPrefix(strings.TrimPrefix(p, m.Path), "/")
				if rel != "" && skipPackageDir(rel) {
					continue
				}
				imports = append(imports, p)
			}
			if len(imports) > 0 {
				var src strings.Builder
				src.WriteString("package consumer\n\nimport (\n")
				for _, p := range imports {
					fmt.Fprintf(&src, "\t_ %q\n", p)
				}
				src.WriteString(")\n")
				if err := write(filepath.Join(consDir, "consumer.go"), []byte(src.String())); err != nil {
					return err
				}
				hasConsumerSrc = true
			}
		}
	}
	if hasConsumerSrc {
		if _, err := runPrefetchGo(ctx, s, consDir, "mod", "tidy"); err != nil {
			return err
		}
	}
	consOut, err := runPrefetchGo(ctx, s, consDir, "list", "-mod=mod", "-m", "-json", "all")
	if err != nil {
		return err
	}
	recordExternalModules(consOut, sameRepo, seen)
	return nil
}

func prefetchPlaceholder(p string) string {
	_, major, ok := module.SplitPathVersion(p)
	if ok && major != "" {
		return module.PathMajorPrefix(major) + ".0.0"
	}
	return "v0.0.0"
}

func recordExternalModules(stream []byte, sameRepo func(string) bool, seen map[module.Version]bool) {
	dec := json.NewDecoder(bytes.NewReader(stream))
	for {
		var item struct {
			Path    string
			Version string
			Main    bool
			Replace *struct{ Path string }
		}
		if err := dec.Decode(&item); err != nil {
			if errors.Is(err, io.EOF) {
				return
			}
			return
		}
		if item.Main || item.Replace != nil || item.Version == "" || sameRepo(item.Path) {
			continue
		}
		seen[module.Version{Path: item.Path, Version: item.Version}] = true
	}
}

func runPrefetchGo(ctx context.Context, s sandbox, work string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, s.gobin, args...)
	cmd.WaitDelay = 5 * time.Second
	cmd.Dir = work
	// Inherit host proxy/private settings while pinning GOWORK/GOTOOLCHAIN/GOFLAGS
	// and enforcing checksum verification.
	drop := map[string]bool{"GOWORK": true, "GOFLAGS": true, "GOTOOLCHAIN": true, "GO111MODULE": true, "GOMODCACHE": true, "GOCACHE": true, "TEST_TELEMETRY_DIR": true, "GIT_TERMINAL_PROMPT": true}
	var env []string
	hasSumDB := false
	for _, kv := range os.Environ() {
		k, v, _ := strings.Cut(kv, "=")
		upper := strings.ToUpper(k)
		if drop[upper] || (upper == "GOPROXY" && s.prefetchProxy != "") {
			continue
		}
		if upper == "GOSUMDB" {
			if strings.TrimSpace(v) == "" || strings.EqualFold(strings.TrimSpace(v), "off") {
				continue
			}
			hasSumDB = true
		}
		env = append(env, kv)
	}
	if !hasSumDB {
		env = append(env, "GOSUMDB=sum.golang.org")
	}
	if s.prefetchProxy != "" {
		env = append(env, "GOPROXY="+s.prefetchProxy)
	}
	env = append(env,
		"GOWORK=off",
		"GOFLAGS=",
		"GOTOOLCHAIN=local",
		"GO111MODULE=on",
		"GOMODCACHE="+s.cache,
		"GOCACHE="+s.build,
		"TEST_TELEMETRY_DIR="+filepath.Join(s.dir, "telemetry"),
		"GIT_TERMINAL_PROMPT=0",
	)
	cmd.Env = env
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		msg := strings.TrimSpace(stderr.String())
		if len(msg) > 2700 {
			msg = msg[:2700]
		}
		return nil, fmt.Errorf("prefetch go %s: %w: %s", args[0], err, msg)
	}
	return out, nil
}
