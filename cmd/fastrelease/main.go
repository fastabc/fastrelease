// Command fastrelease inspects committed Go and package.json manifests and qualifies releases.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/fastabc/fastrelease/internal/inventory"
	"github.com/fastabc/fastrelease/internal/plan"
	"github.com/fastabc/fastrelease/internal/prospective"
)

const releaseVersion = "v0.2.0"

const usage = "fastrelease " + releaseVersion + ` (inspection and qualification; publication preview only)
  fastrelease version
  fastrelease modules [--policy FILE] [--version vX.Y.Z] [--role sdk|cli|app|example|benchmark|test] [--go-floor 1.25.5] [--format json|dirs|github-matrix] [--published|--staged] [--target DIR ...]
  fastrelease plan --policy FILE --version vX.Y.Z|auto [--target DIR ...]
  fastrelease check --policy FILE [--strict|--published|--staged] [--version vX.Y.Z] [--target DIR ...]
  fastrelease check --policy FILE --tag NAME
  fastrelease prepare-checksums --policy FILE --version vX.Y.Z
  fastrelease doctor [--policy FILE] [--allowed-signers FILE]
  fastrelease prefetch --policy FILE --network [--target DIR|all|--match-go] [--base VERSION|latest] [--version VERSION|auto --evidence-out FILE]
  fastrelease candidate --policy FILE --version VERSION|auto [--target DIR|all|--match-go] --trust-fixtures [--evidence FILE --evidence-sha256 HEX]
  fastrelease verify --policy FILE (--version VERSION [--target DIR|all|--match-go] | --tag NAME) --published --network --trust-fixtures [--evidence FILE --evidence-sha256 HEX] [--channel private-origin --private-repository OWNER/REPO --source-commit SHA --allowed-signers FILE --principal ID]
  fastrelease api-check --policy FILE --base VERSION|latest --version VERSION|next-minor|next-patch --trust-source [--jobs N] [--skip-pin-only] [--reviewed-report FILE --reviewed-report-sha256 HEX]
  fastrelease qualify --policy FILE --version VERSION --network --trust-fixtures [--published|--staged|--source-mode] [--match-go|--target DIR ...]
  fastrelease tidy check --policy FILE --ref SHA --version VERSION --trust-source [--staged --network]
  fastrelease ci-evidence --policy FILE --evidence FILE [--github]
  fastrelease ci-evidence collect --policy FILE --github
  fastrelease artifacts plan|verify --policy FILE --version VERSION [--dist-dir DIR for verify]
  fastrelease docs check --policy FILE --version VERSION
  fastrelease notes extract --repo DIR --ref REF --version VERSION --component sdk|cli|all
  fastrelease check imports [--policy FILE] [--tests]
  fastrelease check closure --policy FILE --profile NAME --trust-source [--mod-cache DIR]
  fastrelease assert-tests --policy FILE --profile NAME --input FILE
  fastrelease frontend plan|tarball|dynamic --policy FILE [--integrity DIGEST]
  fastrelease status|tag|push|publish --policy FILE (--version VERSION | --tag NAME)
  fastrelease rehearse --apply-local-fixture

Source commands accept --repo DIR and --ref REF (default HEAD).
Published checks use exact tags and exclude --ref. qualify --source-mode
allows --version auto for a source rehearsal.
Go release policies may be supplied with --policy FILE, --policy-path PATH (from a frozen
commit, optionally with --policy-ref REF), or both (requiring byte-for-byte
equality). check --published reads exact local tags; verify --published
downloads actual public SDKs only with explicit --network. Qualification
commands use scratch directories; only explicitly requested evidence output
is written outside them. Source manifests are never modified. Release
actions are read-only previews, not authorized Git or registry mutations.`

// Reject empty explicit pins before defaults can turn them into a different
// source or a missing optional check. Repeated targets use flag.Func.
func parseFlags(fs *flag.FlagSet, args []string) error {
	if err := fs.Parse(args); err != nil {
		return err
	}
	var err error
	fs.Visit(func(f *flag.Flag) {
		if f.Value.String() == "" && f.Name != "target" {
			err = fmt.Errorf("--%s cannot be empty", f.Name)
		}
	})
	if err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return errors.New("unexpected positional argument")
	}
	return nil
}

func run(args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" {
		fmt.Fprintln(stdout, usage)
		return nil
	}
	command := args[0]
	if command == "version" || command == "--version" {
		if len(args) != 1 {
			return errors.New("unexpected version argument")
		}
		_, err := fmt.Fprintln(stdout, releaseVersion)
		return err
	}
	if handled, err := runQualification(command, args, stdout, stderr); handled {
		return err
	}
	fs := flag.NewFlagSet(command, flag.ContinueOnError)
	fs.SetOutput(stderr)
	var req plan.Request
	repo := fs.String("repo", ".", "Git checkout")
	fs.StringVar(&req.Ref, "ref", "", "commit, branch or tag (default HEAD)")
	policy := fs.String("policy", "", "reviewed JSON policy file")
	policyPath := fs.String("policy-path", "", "reviewed policy file inside a frozen commit of --repo")
	policyRef := fs.String("policy-ref", "", "commit holding --policy-path (defaults to --ref or root tag)")
	var role, format, signers, goFloor string
	if command != "doctor" {
		fs.StringVar(&req.Version, "version", "", "canonical version with a v prefix (or auto for plan)")
	}
	switch command {
	case "prepare-checksums":
		// Only an explicit frozen same-commit release is supported.
	case "plan":
		fs.Func("target", "Go release target directory (repeatable)", func(s string) error { req.Targets = append(req.Targets, s); return nil })
	case "modules":
		fs.StringVar(&role, "role", "", "filter by sdk, cli, app, test, example or benchmark")
		fs.StringVar(&goFloor, "go-floor", "", "filter Go modules matching this minimum Go version (e.g. 1.25.5)")
		fs.StringVar(&format, "format", "json", "json, dirs or github-matrix")
		fs.BoolVar(&req.Published, "published", false, "group declared SDKs at their exact published tags (github-matrix only)")
		fs.BoolVar(&req.Staged, "staged", false, "group exact candidate/published stages (github-matrix only)")
		fs.Func("target", "module directory (repeatable, github-matrix only)", func(s string) error { req.Targets = append(req.Targets, s); return nil })
	case "check":
		fs.BoolVar(&req.Strict, "strict", false, "check exact closure pins for --version")
		fs.BoolVar(&req.Published, "published", false, "check each SDK at its own local tag")
		fs.BoolVar(&req.Staged, "staged", false, "check exact staged candidate and local published upstream tags")
		fs.StringVar(&req.Tag, "tag", "", "derive strict target and version from an SDK tag name")
		fs.Func("target", "SDK directory (repeatable)", func(s string) error { req.Targets = append(req.Targets, s); return nil })
	case "doctor":
		fs.StringVar(&signers, "allowed-signers", "", "inspect this file for this invocation only")
	default:
		return fmt.Errorf("unknown command %q\n%s", command, usage)
	}
	if err := parseFlags(fs, args[1:]); err != nil {
		return err
	}
	var err error
	hasPolicy := *policy != "" || *policyPath != ""
	if (command == "plan" || command == "prepare-checksums") && req.Version == "" {
		return fmt.Errorf("%s requires --version", command)
	}
	if command == "prepare-checksums" && req.Version == "auto" {
		return errors.New("prepare-checksums requires an explicit release version")
	}
	if !hasPolicy && (command == "check" || command == "plan" || command == "prepare-checksums" || role != "" || req.Version != "") {
		return errors.New("a --policy or --policy-path is required")
	}
	// Inventory and ordinary qualification load the policy and source from the
	// same immutable commit, even when HEAD advances during a CI matrix read.
	if !req.Published {
		if req.Ref == "" {
			req.Ref = "HEAD"
		}
		req.Ref, err = inventory.Resolve(*repo, req.Ref)
		if err != nil {
			return err
		}
	}
	pRef := *policyRef
	if pRef == "" && *policyPath != "" {
		switch {
		case (command == "check" || command == "modules") && req.Published && req.Version != "":
			pRef = "refs/tags/" + req.Version
		case req.Ref != "":
			pRef = req.Ref
		default:
			pRef = "HEAD"
		}
	}
	raw, meta, err := inventory.LoadPolicy(*repo, *policy, *policyPath, pRef)
	if err != nil {
		return err
	}
	enc := json.NewEncoder(stdout)
	enc.SetIndent("", "  ")
	if command == "prepare-checksums" {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
		defer cancel()
		result, err := prospective.Prepare(ctx, *repo, raw, prospective.Request{Ref: req.Ref, Version: req.Version})
		if err != nil {
			return err
		}
		result.PolicyBlob = meta.Blob
		return enc.Encode(result)
	}
	if command == "modules" && (req.Published || req.Staged || len(req.Targets) > 0) && format != "github-matrix" {
		return errors.New("--published, --staged and --target require --format github-matrix")
	}
	if command == "modules" && format == "github-matrix" {
		if !hasPolicy {
			return errors.New("--format github-matrix requires a release policy")
		}
		result, err := plan.GitHubMatrix(*repo, raw, plan.MatrixRequest{Ref: req.Ref, Version: req.Version, Role: role, GoFloor: goFloor, Published: req.Published, Staged: req.Staged, Targets: req.Targets})
		if err != nil {
			return err
		}
		result.PolicyBlob = meta.Blob
		return enc.Encode(result)
	}
	if command == "check" {
		result, err := plan.Check(*repo, raw, req)
		if err != nil {
			return err
		}
		result.PolicyBlob = meta.Blob
		return enc.Encode(result)
	}
	s, err := inventory.Read(*repo, req.Ref)
	if err != nil {
		return err
	}
	if command == "plan" {
		resolved, err := plan.ResolveVersion(*repo, req.Ref, raw, req.Version)
		if err != nil {
			return err
		}
		result, err := plan.BuildSelected(s, raw, resolved, req.Targets)
		if err != nil {
			return err
		}
		result.PolicyBlob = meta.Blob
		return enc.Encode(result)
	}
	if hasPolicy {
		s, err = plan.Describe(s, raw, req.Version)
		if err != nil {
			return err
		}
		s.PolicyBlob = meta.Blob
	}
	if command == "doctor" {
		return enc.Encode(diagnose(*repo, s, meta, signers))
	}
	if err := plan.ValidateFilter(role, goFloor); err != nil {
		return err
	}
	if role != "" {
		s.Modules = slices.DeleteFunc(s.Modules, func(m inventory.Module) bool { return m.Role != role })
	}
	if goFloor != "" {
		wantFloor := plan.Floor(strings.TrimPrefix(goFloor, "go"))
		s.Modules = slices.DeleteFunc(s.Modules, func(m inventory.Module) bool { return plan.Floor(m.Go) != wantFloor })
	}
	switch format {
	case "dirs":
		for _, m := range s.Modules {
			if _, err := fmt.Fprintln(stdout, m.Dir); err != nil {
				return err
			}
		}
		return nil
	case "json":
		return enc.Encode(s)
	default:
		return errors.New("--format must be json, dirs or github-matrix")
	}
}

func main() {
	if err := run(os.Args[1:], os.Stdout, os.Stderr); err != nil && !errors.Is(err, flag.ErrHelp) {
		fmt.Fprintln(os.Stderr, "fastrelease:", err)
		os.Exit(1)
	}
}
