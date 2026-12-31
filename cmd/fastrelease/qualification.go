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
	"github.com/fastabc/fastrelease/internal/artifact"
	"github.com/fastabc/fastrelease/internal/consumer"
	"github.com/fastabc/fastrelease/internal/evidence"
	"github.com/fastabc/fastrelease/internal/frontend"
	"github.com/fastabc/fastrelease/internal/inventory"
	"github.com/fastabc/fastrelease/internal/plan"
	"github.com/fastabc/fastrelease/internal/quality"
	"github.com/fastabc/fastrelease/internal/releasecontrol"
	"github.com/fastabc/fastrelease/internal/releasedocs"
)

func runQualification(command string, args []string, out, diag io.Writer) (bool, error) {
	switch command {
	case "status", "tag", "push", "publish", "rehearse":
		return true, releasecontrol.Run(args, out, diag)
	case "ci-evidence":
		return true, evidence.Run(args[1:], out)
	case "frontend":
		return true, runFrontend(args[1:], out, diag)
	case "artifacts":
		return true, artifact.Run(args[1:], out)
	case "docs", "notes":
		return true, releasedocs.Run(command, args[1:], out, diag)
	case "check":
		if len(args) > 1 && (args[1] == "imports" || args[1] == "closure") {
			return true, quality.Run(args[1:], out, diag)
		}
		return false, nil
	case "assert-tests":
		return true, quality.Run(args, out, diag)
	case "prefetch", "candidate", "verify", "api-check", "qualify", "tidy":
	default:
		return false, nil
	}
	parseArgs := args[1:]
	if command == "tidy" {
		if len(parseArgs) == 0 || parseArgs[0] != "check" {
			return true, errors.New("tidy requires check")
		}
		parseArgs = parseArgs[1:]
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
	var channel, privateRepository, sourceCommit, allowedSigners, principal string
	var reviewedReport, reviewedDigest string
	var sourceMode bool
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
		fs.StringVar(&reviewedReport, "reviewed-report", "", "exact reviewed compatibility report")
		fs.StringVar(&reviewedDigest, "reviewed-report-sha256", "", "independently trusted SHA-256 of reviewed report")
	case "tidy":
		fs.BoolVar(&req.TrustFixtures, "trust-source", false, "authorize loading frozen Go sources")
		fs.BoolVar(&req.MatchGo, "match-go", false, "select SDK modules whose Go floor matches --go")
		fs.BoolVar(&req.Staged, "staged", false, "qualify a staged candidate using exact published upstreams")
		fs.BoolVar(&req.Network, "network", false, "authorize authenticated published upstream downloads")
	default:
		fs.BoolVar(&req.TrustFixtures, "trust-fixtures", false, "authorize running chosen committed API fixtures")
		fs.BoolVar(&req.MatchGo, "match-go", false, "select SDK modules whose Go floor matches --go")
		if command == "candidate" || command == "verify" {
			fs.StringVar(&evidenceFile, "evidence", "", "reviewed external checksum evidence file")
			fs.StringVar(&req.EvidenceSHA256, "evidence-sha256", "", "independently trusted SHA-256 of evidence file")
		}
		if command == "verify" || command == "qualify" {
			fs.BoolVar(&req.Published, "published", false, "consume exact version tags")
			fs.BoolVar(&req.Network, "network", false, "authorize the public Go proxy, SumDB and direct VCS provenance")
			if command == "verify" {
				fs.StringVar(&tag, "tag", "", "derive published SDK target and version from a release tag name")
				fs.StringVar(&channel, "channel", "public", "public or explicit private-origin verification")
				fs.StringVar(&privateRepository, "private-repository", "", "reviewed private GitHub owner/repo")
				fs.StringVar(&sourceCommit, "source-commit", "", "reviewed full private source commit")
				fs.StringVar(&allowedSigners, "allowed-signers", "", "reviewed SSH allowed signers file")
				fs.StringVar(&principal, "principal", "", "expected SSH signing principal")
			}
		}
		if command == "qualify" {
			fs.BoolVar(&req.Staged, "staged", false, "qualify a staged candidate using exact published upstreams")
			fs.BoolVar(&sourceMode, "source-mode", false, "source rehearsal only; does not establish formal release qualification")
		}
	}
	if err := fs.Parse(parseArgs); err != nil {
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
	if command == "qualify" && (!req.Network || !req.TrustFixtures || (req.Published && req.Staged) || (sourceMode && (req.Published || req.Staged))) {
		return true, errors.New("qualify requires --network and --trust-fixtures; published, staged and source-mode are mutually exclusive")
	}
	if command == "tidy" && (!req.TrustFixtures || (req.Staged && !req.Network)) {
		return true, errors.New("tidy check requires --trust-source and staged mode requires --network")
	}
	if (reviewedReport != "") != (reviewedDigest != "") {
		return true, errors.New("--reviewed-report and --reviewed-report-sha256 must be supplied together")
	}
	if command == "verify" {
		switch channel {
		case "public":
			if privateRepository != "" || sourceCommit != "" || allowedSigners != "" || principal != "" {
				return true, errors.New("private verification options require --channel private-origin")
			}
		case "private-origin":
			if privateRepository == "" || sourceCommit == "" || allowedSigners == "" || principal == "" {
				return true, errors.New("private-origin requires repository, full source commit, allowed signers and principal")
			}
			req.PrivateOrigin = &consumer.PrivateOrigin{Repository: privateRepository, Commit: sourceCommit, AllowedSigners: allowedSigners, Principal: principal}
		default:
			return true, errors.New("unknown verification channel")
		}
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
	if command == "prefetch" || command == "candidate" || command == "tidy" || (command == "qualify" && !req.Published) {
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
		case (command == "verify" || command == "qualify") && req.Published:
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
	if command == "qualify" {
		req.Ref, req.Version, req.GoBinary, req.Targets = *ref, *ver, *goBinary, targets
		req.PolicyBlob = meta.Blob
		report, e := consumer.Qualify(ctx, *repo, raw, consumer.QualifyRequest{Request: req, PolicyBlob: meta.Blob, SourceMode: sourceMode})
		if e != nil {
			return true, e
		}
		return true, enc.Encode(report)
	}
	if command == "tidy" {
		req.Ref, req.Version, req.GoBinary, req.Targets = *ref, *ver, *goBinary, targets
		req.Formal = true
		req.PolicyBlob = meta.Blob
		report, e := consumer.CheckTidy(ctx, *repo, raw, req)
		if e != nil {
			return true, e
		}
		return true, enc.Encode(report)
	}
	if command == "prefetch" {
		pre.Ref, pre.GoBinary, pre.Targets = *ref, *goBinary, targets
		pre.PolicyBlob = meta.Blob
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
		if reviewedReport != "" {
			reviewed, err := readRegularEvidence(reviewedReport)
			if err != nil {
				return true, err
			}
			report, e = apicheck.AcceptReview(report, e, reviewed, reviewedDigest)
		}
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
		req.Evidence, err = readRegularEvidence(evidenceFile)
		if err != nil {
			return true, err
		}
	}
	req.Ref, req.Version, req.GoBinary, req.Targets = *ref, version, *goBinary, targets
	req.PolicyBlob = meta.Blob
	report, e := consumer.Run(ctx, *repo, raw, req)
	if e != nil {
		return true, e
	}
	report.PolicyBlob = meta.Blob
	return true, enc.Encode(report)
}

func readRegularEvidence(name string) ([]byte, error) {
	info, err := os.Lstat(name)
	if err != nil || !info.Mode().IsRegular() || info.Size() > 4<<20 {
		return nil, errors.New("evidence must be a regular file of at most 4 MiB")
	}
	f, err := os.Open(name)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil || !os.SameFile(info, opened) {
		return nil, errors.New("evidence file changed while opening")
	}
	data, err := io.ReadAll(io.LimitReader(f, (4<<20)+1))
	if err != nil {
		return nil, err
	}
	if len(data) == 0 || len(data) > 4<<20 {
		return nil, errors.New("invalid evidence file size")
	}
	return data, nil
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
	integrity := fs.String("integrity", "", "independently trusted SHA-256 or npm tarball sha512 SRI")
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
		if *name != "" || *artifact != "" || *integrity != "" {
			return errors.New("frontend plan does not accept --package, --artifact or --integrity")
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
			if *integrity != "" {
				if e = r.CheckIntegrity(*integrity); e != nil {
					return e
				}
			}
			return enc.Encode(r)
		}
		r, e := frontend.Dynamic(*repo, *ref, *policy, *name, *artifact)
		if e != nil {
			return e
		}
		if *integrity != "" {
			if e = r.CheckIntegrity(*integrity); e != nil {
				return e
			}
		}
		return enc.Encode(r)
	default:
		return errors.New("unknown frontend command")
	}
}
