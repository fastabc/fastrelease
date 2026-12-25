// Command fastrelease inspects committed Go and package.json manifests offline.
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"

	"github.com/fastabc/fastrelease/internal/inventory"
	"github.com/fastabc/fastrelease/internal/plan"
)

const releaseVersion = "v0.1.3"

const usage = "fastrelease " + releaseVersion + ` (inspection and qualification; publication preview only)
  fastrelease version
  fastrelease modules [--policy FILE] [--version vX.Y.Z] [--role sdk|cli|app|example|benchmark|test] [--go-floor 1.25.5] [--format json|dirs]
  fastrelease plan --policy FILE --version vX.Y.Z|auto [--target DIR ...]
  fastrelease check --policy FILE [--strict|--published] [--version vX.Y.Z] [--target DIR ...]
  fastrelease check --policy FILE --tag NAME
  fastrelease doctor [--policy FILE] [--allowed-signers FILE]
  fastrelease prefetch --policy FILE --network [--target DIR|all|--match-go] [--base VERSION|latest]
  fastrelease candidate --policy FILE --version VERSION|auto [--target DIR|all|--match-go] --trust-fixtures
  fastrelease verify --policy FILE (--version VERSION [--target DIR|all|--match-go] | --tag NAME) --published --network --trust-fixtures
  fastrelease api-check --policy FILE --base VERSION|latest --version VERSION|next-minor|next-patch --trust-source
  fastrelease ci-evidence --policy FILE --evidence FILE
  fastrelease frontend plan|tarball|dynamic --policy FILE
  fastrelease status|tag|push|publish --policy FILE (--version VERSION | --tag NAME)
  fastrelease rehearse --apply-local-fixture

Repository commands accept --repo DIR and --ref REF (default HEAD).
Policies may be supplied with --policy FILE, --policy-path PATH (from a frozen
commit, optionally with --policy-ref REF), or both (requiring byte-for-byte
equality). check --published reads exact local tags; verify --published
downloads actual public SDKs only with explicit --network. Qualification
commands use scratch directories; never mutate a source checkout. Release
actions are read-only previews, not authorized Git or registry mutations.`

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
	case "plan":
		fs.Func("target", "Go release target directory (repeatable)", func(s string) error { req.Targets = append(req.Targets, s); return nil })
	case "modules":
		fs.StringVar(&role, "role", "", "filter by sdk, cli, app, test, example or benchmark")
		fs.StringVar(&goFloor, "go-floor", "", "filter Go modules matching this minimum Go version (e.g. 1.25.5)")
		fs.StringVar(&format, "format", "json", "json or dirs")
	case "check":
		fs.BoolVar(&req.Strict, "strict", false, "check exact closure pins for --version")
		fs.BoolVar(&req.Published, "published", false, "check each SDK at its own local tag")
		fs.StringVar(&req.Tag, "tag", "", "derive strict target and version from an SDK tag name")
		fs.Func("target", "SDK directory (repeatable)", func(s string) error { req.Targets = append(req.Targets, s); return nil })
	case "doctor":
		fs.StringVar(&signers, "allowed-signers", "", "inspect this file for this invocation only")
	default:
		return fmt.Errorf("unknown command %q\n%s", command, usage)
	}
	if err := fs.Parse(args[1:]); err != nil {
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
	hasPolicy := *policy != "" || *policyPath != ""
	if command == "plan" && req.Version == "" {
		return errors.New("plan requires --version")
	}
	if !hasPolicy && (command == "check" || command == "plan" || role != "" || req.Version != "") {
		return errors.New("a --policy or --policy-path is required")
	}
	pRef := *policyRef
	if pRef == "" && *policyPath != "" {
		switch {
		case command == "check" && req.Published && req.Version != "":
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
	if command == "check" {
		result, err := plan.Check(*repo, raw, req)
		if err != nil {
			return err
		}
		result.PolicyBlob = meta.Blob
		return enc.Encode(result)
	}
	if req.Ref == "" {
		req.Ref = "HEAD"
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
	if role != "" {
		if !slices.Contains([]string{"sdk", "cli", "app", "test", "example", "benchmark"}, role) {
			return errors.New("unknown --role")
		}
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
		return errors.New("--format must be json or dirs")
	}
}

func main() {
	if err := run(os.Args[1:], os.Stdout, os.Stderr); err != nil && !errors.Is(err, flag.ErrHelp) {
		fmt.Fprintln(os.Stderr, "fastrelease:", err)
		os.Exit(1)
	}
}
