// Package quality checks frozen source boundaries and consumes Go test evidence.
package quality

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"strings"
	"time"

	"github.com/fastabc/fastrelease/internal/inventory"
)

type report struct {
	Check            string                 `json:"check"`
	Commit           string                 `json:"commit"`
	Profile          string                 `json:"profile,omitempty"`
	Count            int                    `json:"count"`
	EvidenceSHA256   string                 `json:"input_sha256,omitempty"`
	ExceptionMatches *int                   `json:"exception_matches,omitempty"`
	Exceptions       []importExceptionMatch `json:"exceptions,omitempty"`
}

// Run expects one of imports, closure or assert-tests as the first argument.
func Run(args []string, out, diag io.Writer) error {
	if len(args) == 0 {
		return errors.New("expected imports, closure or assert-tests")
	}
	op := args[0]
	flags := flag.NewFlagSet(op, flag.ContinueOnError)
	flags.SetOutput(diag)
	repo := flags.String("repo", ".", "Git checkout")
	ref := flags.String("ref", "HEAD", "frozen commit")
	policy := flags.String("policy", "", "reviewed local policy")
	pp := flags.String("policy-path", "", "policy within frozen tree")
	pr := flags.String("policy-ref", "", "explicit policy revision")
	var profile, input, modCache, goBin string
	var trust, tests bool
	switch op {
	case "imports":
		flags.BoolVar(&tests, "tests", false, "include test source (all build tags)")
	case "closure":
		flags.StringVar(&goBin, "go", "go", "trusted local Go executable")
		flags.StringVar(&modCache, "mod-cache", "", "prewarmed local Go module cache (offline zip source only)")
		flags.BoolVar(&trust, "trust-source", false, "authorize running go list against the frozen source")
		flags.StringVar(&profile, "profile", "", "reviewed quality.profiles entry")
	case "assert-tests":
		flags.StringVar(&profile, "profile", "", "reviewed quality.required_tests entry")
		flags.StringVar(&input, "input", "", "go test -json file or - for standard input")
	default:
		return fmt.Errorf("unknown quality command %s", op)
	}
	if err := flags.Parse(args[1:]); err != nil {
		return err
	}
	if flags.NArg() != 0 {
		return errors.New("unexpected positional argument")
	}
	if op == "closure" && !trust {
		return errors.New("check closure requires --trust-source")
	}
	commit, err := inventory.Resolve(*repo, *ref)
	if err != nil {
		return err
	}
	if *pp != "" && *pr == "" {
		*pr = commit
	}
	raw, _, err := inventory.LoadPolicy(*repo, *policy, *pp, *pr)
	if err != nil {
		return err
	}
	var q policyData
	if len(raw) != 0 {
		q, err = parse(raw)
		if err != nil {
			return err
		}
	}
	r := report{Check: op, Commit: commit, Profile: profile}
	if op == "assert-tests" {
		names, ok := q.RequiredTests[profile]
		if !ok || input == "" {
			return errors.New("assert-tests needs --profile with required tests and --input")
		}
		var rd io.Reader = os.Stdin
		if input != "-" {
			f, e := os.Open(input)
			if e != nil {
				return e
			}
			defer f.Close()
			rd = f
		}
		hash := sha256.New()
		if err := assertTests(io.TeeReader(rd, hash), names); err != nil {
			return err
		}
		r.EvidenceSHA256 = fmt.Sprintf("%x", hash.Sum(nil))
		r.Count = len(names)
	} else {
		snap, err := inventory.Read(*repo, commit)
		if err != nil {
			return err
		}
		if len(snap.Modules) == 0 {
			return errors.New("no Go modules in tree")
		}
		// Do not silently omit symlinked Go inputs. A closure may depend on linked
		// assembly, C, embeds or submodule contents as well, so reject any for it.
		cmd := exec.Command("git", "-C", *repo, "ls-tree", "--full-tree", "-r", "-z", commit)
		cmd.Env = append(os.Environ(), "GIT_NO_REPLACE_OBJECTS=1", "GIT_NO_LAZY_FETCH=1")
		data, e := cmd.Output()
		if e != nil {
			return e
		}
		for _, line := range strings.Split(string(data), "\x00") {
			header, name, _ := strings.Cut(line, "\t")
			if (strings.HasPrefix(header, "120000 ") || strings.HasPrefix(header, "160000 ")) && (op == "closure" || strings.HasSuffix(name, ".go") || strings.HasPrefix(header, "160000 ")) {
				return fmt.Errorf("unsupported nonregular frozen source %q", name)
			}
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
		defer cancel()
		tmp, e := os.MkdirTemp("", "fastrelease-quality-")
		if e != nil {
			return e
		}
		defer os.RemoveAll(tmp)
		src := filepath.Join(tmp, "tree")
		if e = os.Mkdir(src, 0700); e != nil {
			return e
		}
		switch op {
		case "imports":
			subset := map[string]string{}
			for name, oid := range snap.Files {
				if path.Ext(name) == ".go" && (tests || !strings.HasSuffix(name, "_test.go")) {
					subset[name] = oid
				}
			}
			snap.Files = subset
			if e = inventory.Materialize(ctx, *repo, src, snap); e != nil {
				return e
			}
			r.Exceptions, e = checkImports(src, snap, q.InternalImportExceptions)
			if e != nil {
				return e
			}
			n := len(r.Exceptions)
			r.ExceptionMatches = &n
			r.Count = len(subset)
		case "closure":
			p, ok := q.Profiles[profile]
			if !ok {
				return errors.New("closure requires a known --profile")
			}
			if e = inventory.Materialize(ctx, *repo, src, snap); e != nil {
				return e
			}
			r.Count, err = closure(ctx, snap, src, tmp, p, goBin, modCache, diag)
			if err != nil {
				return err
			}
		}
	}
	return json.NewEncoder(out).Encode(r)
}

func within(s, prefix string) bool { return s == prefix || strings.HasPrefix(s, prefix+"/") }
