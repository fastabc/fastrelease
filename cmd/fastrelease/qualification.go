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
	case "candidate", "verify", "api-check":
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
	ver := fs.String("version", "", "canonical release version")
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
	var api apicheck.Request
	var basePolicy string
	if command == "api-check" {
		fs.StringVar(&basePolicy, "base-policy", "", "optional separately reviewed historical policy")
		fs.StringVar(&api.Base, "base", "", "explicit published baseline version")
		fs.StringVar(&api.APIDiff, "apidiff", "", "preinstalled pinned apidiff binary (optional)")
		fs.BoolVar(&api.TrustSource, "trust-source", false, "authorize loading frozen Go source using apidiff")
		fs.BoolVar(&api.ToolNetwork, "tool-network", false, "authorize fetching only the pinned public apidiff utility and its dependencies")
	} else {
		fs.BoolVar(&req.TrustFixtures, "trust-fixtures", false, "authorize running chosen committed API fixtures")
		if command == "verify" {
			fs.BoolVar(&req.Published, "published", false, "consume exact public version tags")
			fs.BoolVar(&req.Network, "network", false, "authorize the public Go proxy, SumDB and direct VCS provenance")
		}
	}
	if err := fs.Parse(args[1:]); err != nil {
		return true, err
	}
	if fs.NArg() != 0 || (*policy == "" && *policyPath == "") || *ver == "" || *timeout <= 0 {
		return true, errors.New("require --policy or --policy-path, --version, positive --timeout and no positional arguments")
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
	pRef := *policyRef
	if pRef == "" && *policyPath != "" {
		switch {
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
	req.Ref, req.Version, req.GoBinary, req.Targets = *ref, *ver, *goBinary, targets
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
