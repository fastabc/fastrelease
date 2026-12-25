package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"os"
	"slices"
	"time"

	"github.com/fastabc/fastrelease/internal/apicheck"
	"github.com/fastabc/fastrelease/internal/consumer"
	"github.com/fastabc/fastrelease/internal/evidence"
	"github.com/fastabc/fastrelease/internal/frontend"
	"github.com/fastabc/fastrelease/internal/inventory"
	"github.com/fastabc/fastrelease/internal/plan"
	"github.com/fastabc/fastrelease/internal/releasecontrol"
)

func runQualification(command string, args []string, out, diag io.Writer) (bool, error) {
	switch command {
	case "status", "tag", "push", "publish", "rehearse":
		return true, releasecontrol.Run(args, out, diag)
	case "ci-evidence":
		return true, evidence.Run(args[1:], out)
	case "frontend":
		return true, runFrontend(args[1:], out, diag)
	case "prefetch", "candidate", "verify", "api-check":
	default:
		return false, nil
	}
	fs := flag.NewFlagSet(command, flag.ContinueOnError)
	fs.SetOutput(diag)
	repo := fs.String("repo", ".", "Git checkout")
	policy := fs.String("policy", "", "reviewed JSON policy")
	policyPath := fs.String("policy-path", "", "reviewed policy file inside a frozen commit of --repo")
	policyRef := fs.String("policy-ref", "", "commit holding --policy-path (defaults to --ref or root tag)")
	ref := fs.String("ref", "", "candidate commit (default HEAD)")
	ver := fs.String("version", "", "canonical release version (or auto for candidate; next-minor/next-patch for api-check)")
	goBinary := fs.String("go", "", "explicit Go toolchain executable")
	timeout := fs.Duration("timeout", 10*time.Minute, "maximum qualification time")
	var targets []string
	fs.Func("target", "SDK directory (repeatable), or all", func(v string) error {
		if v == "" {
			return errors.New("empty target")
		}
		targets = append(targets, v)
		return nil
	})
	var req consumer.Request
	var pre consumer.PrefetchRequest
	var api apicheck.Request
	var basePolicy, tag, evidenceFile string
	switch command {
	case "prefetch":
		fs.StringVar(&pre.Base, "base", "", "optional published baseline version (or latest) to prefetch for api-check")
		fs.BoolVar(&pre.MatchGo, "match-go", false, "select SDK modules whose Go floor matches --go")
		fs.BoolVar(&pre.Network, "network", false, "explicitly authorize downloading external module dependencies")
		fs.StringVar(&pre.EvidenceOut, "evidence-out", "", "write external checksum evidence to a new file (requires --version)")
	case "api-check":
		fs.StringVar(&basePolicy, "base-policy", "", "optional separately reviewed historical policy")
		fs.StringVar(&api.Base, "base", "", "explicit published baseline version (or latest)")
		fs.StringVar(&api.APIDiff, "apidiff", "", "preinstalled pinned apidiff binary (optional)")
		fs.IntVar(&api.Jobs, "jobs", 0, "concurrent module API checks (0 = auto)")
		fs.BoolVar(&api.SkipPinOnly, "skip-pin-only", false, "skip satellites with unchanged Go source and external dependencies when same-repo dependencies are checked")
		fs.BoolVar(&api.TrustSource, "trust-source", false, "authorize loading frozen Go source using apidiff")
		fs.BoolVar(&api.ToolNetwork, "tool-network", false, "authorize fetching only the pinned public apidiff utility and its dependencies")
	default:
		fs.BoolVar(&req.TrustFixtures, "trust-fixtures", false, "authorize running chosen committed API fixtures")
		fs.BoolVar(&req.MatchGo, "match-go", false, "select SDK modules whose Go floor matches --go")
		if command == "candidate" || command == "verify" {
			fs.StringVar(&evidenceFile, "evidence", "", "reviewed external checksum evidence file")
			fs.StringVar(&req.EvidenceSHA256, "evidence-sha256", "", "independently trusted SHA-256 of evidence file")
		}
		if command == "verify" {
			fs.BoolVar(&req.Published, "published", false, "consume exact public version tags")
			fs.BoolVar(&req.Network, "network", false, "authorize the public Go proxy, SumDB and direct VCS provenance")
			fs.StringVar(&tag, "tag", "", "derive published SDK target and version from a release tag name")
		}
	}
	if err := fs.Parse(args[1:]); err != nil {
		return true, err
	}
	if fs.NArg() != 0 || (*policy == "" && *policyPath == "") || *timeout <= 0 {
		return true, errors.New("require --policy or --policy-path, positive --timeout and no positional arguments")
	}
	if command == "prefetch" && ((*ver != "") != (pre.EvidenceOut != "")) {
		return true, errors.New("prefetch --evidence-out and --version must be supplied together")
	}
	if (command == "candidate" || command == "verify") && ((evidenceFile != "") != (req.EvidenceSHA256 != "")) {
		return true, errors.New("--evidence and --evidence-sha256 must be supplied together")
	}
	if command != "prefetch" && *ver == "" && tag == "" {
		return true, errors.New("require --version (or --tag for verify)")
	}
	if slices.Contains(targets, "all") {
		if len(targets) != 1 {
			return true, errors.New("all cannot be combined with other targets")
		}
		targets = nil
	}
	if command == "verify" && !req.Published {
		return true, errors.New("verify requires --published; local candidate uses candidate")
	}
	if tag != "" && (len(targets) > 0 || req.MatchGo) {
		return true, errors.New("--tag cannot be combined with --target or --match-go")
	}
	// Freeze once before resolving a prospective version and loading policy
	// from the default source ref. A moving HEAD must not mix inputs from
	// different commits during evidence acquisition or consumption.
	if command == "prefetch" || command == "candidate" {
		requested := *ref
		if requested == "" {
			requested = "HEAD"
		}
		commit, e := inventory.Resolve(*repo, requested)
		if e != nil {
			return true, e
		}
		*ref = commit
	}
	pRef := *policyRef
	if pRef == "" && *policyPath != "" {
		switch {
		case command == "verify" && tag != "":
			pRef = "refs/tags/" + tag
		case command == "verify" && req.Published:
			pRef = "refs/tags/" + *ver
		case *ref != "":
			pRef = *ref
		default:
			pRef = "HEAD"
		}
	}
	raw, meta, err := inventory.LoadPolicy(*repo, *policy, *policyPath, pRef)
	if err != nil {
		return true, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()
	enc := json.NewEncoder(out)
	enc.SetIndent("", "  ")
	if command == "prefetch" {
		pre.Ref, pre.GoBinary, pre.Targets = *ref, *goBinary, targets
		if pre.EvidenceOut != "" {
			pre.Version, err = plan.ResolveVersion(*repo, *ref, raw, *ver)
			if err != nil {
				return true, err
			}
		}
		report, e := consumer.Prefetch(ctx, *repo, raw, pre)
		if e != nil {
			return true, e
		}
		report.PolicyBlob = meta.Blob
		return true, enc.Encode(report)
	}
	if command == "api-check" {
		if basePolicy != "" {
			api.BasePolicy, err = os.ReadFile(basePolicy)
			if err != nil {
				return true, err
			}
		}
		api.Ref, api.Version, api.GoBinary, api.Targets = *ref, *ver, *goBinary, targets
		report, e := apicheck.Run(ctx, *repo, raw, api)
		report.PolicyBlob = meta.Blob
		if len(report.Results) > 0 || e == nil {
			if encode := enc.Encode(report); encode != nil {
				return true, encode
			}
		}
		return true, e
	}
	version := *ver
	if command == "verify" && tag != "" {
		dir, tv, err := plan.ParseTag(raw, tag)
		if err != nil {
			return true, err
		}
		if version != "" && version != tv {
			return true, errors.New("--tag determines target and version")
		}
		targets = []string{dir}
		version = tv
	}
	if command == "candidate" && version == "auto" {
		version, err = plan.ResolveVersion(*repo, *ref, raw, version)
		if err != nil {
			return true, err
		}
	}
	if evidenceFile != "" {
		info, e := os.Lstat(evidenceFile)
		if e != nil || !info.Mode().IsRegular() || info.Size() > 4<<20 {
			return true, errors.New("evidence must be a regular file of at most 4 MiB")
		}
		f, e := os.Open(evidenceFile)
		if e != nil {
			return true, e
		}
		defer f.Close()
		opened, e := f.Stat()
		if e != nil || !os.SameFile(info, opened) {
			return true, errors.New("evidence file changed while opening")
		}
		req.Evidence, err = io.ReadAll(io.LimitReader(f, (4<<20)+1))
		if err != nil {
			return true, err
		}
		if len(req.Evidence) == 0 || len(req.Evidence) > 4<<20 {
			return true, errors.New("invalid evidence file size")
		}
	}
	req.Ref, req.Version, req.GoBinary, req.Targets = *ref, version, *goBinary, targets
	report, e := consumer.Run(ctx, *repo, raw, req)
	if e != nil {
		return true, e
	}
	report.PolicyBlob = meta.Blob
	return true, enc.Encode(report)
}

func runFrontend(args []string, out, diag io.Writer) error {
	if len(args) == 0 {
		return errors.New("frontend requires plan, tarball or dynamic")
	}
	fs := flag.NewFlagSet("frontend "+args[0], flag.ContinueOnError)
	fs.SetOutput(diag)
	repo := fs.String("repo", ".", "Git checkout")
	ref := fs.String("ref", "HEAD", "frozen source")
	policy := fs.String("policy", "", "reviewed frontend policy")
	name := fs.String("package", "", "package name")
	artifact := fs.String("artifact", "", "local tarball or dynamic asset directory")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	if fs.NArg() != 0 || *policy == "" {
		return errors.New("frontend requires --policy and no positional arguments")
	}
	enc := json.NewEncoder(out)
	enc.SetIndent("", "  ")
	switch args[0] {
	case "plan":
		if *name != "" || *artifact != "" {
			return errors.New("frontend plan does not accept --package or --artifact")
		}
		r, e := frontend.Plan(*repo, *ref, *policy)
		if e != nil {
			return e
		}
		return enc.Encode(r)
	case "tarball", "dynamic":
		if *name == "" || *artifact == "" {
			return errors.New("frontend artifact verification requires --package and --artifact")
		}
		if args[0] == "tarball" {
			r, e := frontend.Tarball(*repo, *ref, *policy, *name, *artifact)
			if e != nil {
				return e
			}
			return enc.Encode(r)
		}
		r, e := frontend.Dynamic(*repo, *ref, *policy, *name, *artifact)
		if e != nil {
			return e
		}
		return enc.Encode(r)
	default:
		return errors.New("unknown frontend command")
	}
}
