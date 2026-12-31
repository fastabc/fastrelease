package releasedocs

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"

	"github.com/fastabc/fastrelease/internal/inventory"
)

// Run dispatches docs check and notes extract. The caller supplies the
// command separately, followed by the subcommand and its arguments.
func Run(command string, args []string, out, diag io.Writer) error {
	if len(args) == 0 || !(command == "docs" && args[0] == "check" || command == "notes" && args[0] == "extract") {
		return errors.New("usage: docs check|notes extract [flags]")
	}
	f := flag.NewFlagSet(command+" "+args[0], flag.ContinueOnError)
	f.SetOutput(diag)
	repo := f.String("repo", ".", "Git checkout")
	ref := f.String("ref", "HEAD", "source commit or exact ref")
	policyFile := f.String("policy", "", "reviewed JSON docs or release policy")
	policyPath := f.String("policy-path", "", "reviewed policy path inside frozen commit")
	version := f.String("version", "", "canonical release version")
	var component, github, cliDir, changelog, format *string
	if command == "notes" {
		component = f.String("component", "all", "all, sdk or cli")
		github = f.String("github", "", "explicit https://github.com/owner/repo URL")
		cliDir = f.String("cli-dir", "", "CLI module directory for split notes")
		changelog = f.String("changelog", "", "changelog path in source commit (default CHANGELOG.md)")
		format = f.String("format", "text", "text or json")
	}
	if err := f.Parse(args[1:]); err != nil {
		return err
	}
	if f.NArg() != 0 {
		return errors.New("unexpected positional arguments")
	}
	t, err := openTree(*repo, *ref)
	if err != nil {
		return err
	}
	policyRef := ""
	if *policyPath != "" {
		policyRef = t.commit
	}
	raw, meta, err := inventory.LoadPolicy(*repo, *policyFile, *policyPath, policyRef)
	if err != nil {
		return err
	}
	var p policy
	digest := ""
	if *policyFile != "" || *policyPath != "" {
		if len(raw) == 0 {
			return errors.New("empty reviewed policy")
		}
		digest = fmt.Sprintf("%x", sha256.Sum256(raw))
		p, err = parsePolicy(raw)
		if err != nil {
			return err
		}
	}
	enc := json.NewEncoder(out)
	enc.SetIndent("", "  ")
	if command == "docs" {
		if len(raw) == 0 {
			return errors.New("docs check requires reviewed --policy or --policy-path")
		}
		r, err := check(t, p, *version)
		if err != nil {
			return err
		}
		r.PolicySHA256, r.PolicyBlob = digest, meta.Blob
		if err = enc.Encode(r); err != nil {
			return err
		}
		if len(r.Issues) > 0 {
			return fmt.Errorf("%d documentation issue(s)", len(r.Issues))
		}
		return nil
	}
	for _, x := range []struct {
		flag string
		val  string
		dst  *string
	}{
		{"github", *github, &p.GitHub}, {"cli-dir", *cliDir, &p.CLIDir}, {"changelog", *changelog, &p.Changelog},
	} {
		if x.val == "" {
			continue
		}
		if *x.dst != "" && *x.dst != x.val {
			return fmt.Errorf("--%s conflicts with reviewed policy", x.flag)
		}
		*x.dst = x.val
	}
	if p.GitHub != "" && !validGitHub(p.GitHub) || p.CLIDir != "" && (!validPath(p.CLIDir) || !validTagDir(p.CLIDir)) || p.Changelog != "" && (!validPath(p.Changelog) || !markdown(p.Changelog)) {
		return errors.New("invalid notes directory, changelog or github URL")
	}
	r, err := extractNotes(t, p, *version, *component)
	if err != nil {
		return err
	}
	r.PolicySHA256, r.PolicyBlob = digest, meta.Blob
	switch *format {
	case "json":
		return enc.Encode(r)
	case "text":
		_, err = io.WriteString(out, r.Notes)
		return err
	default:
		return errors.New("notes format must be text or json")
	}
}
