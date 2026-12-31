package main

import (
	"bytes"
	"encoding/json"
	"io"
	"strings"
	"testing"
)

func TestReadOnlyCLI(t *testing.T) {
	var out bytes.Buffer
	if err := run([]string{"--help"}, &out, io.Discard); err != nil || !strings.Contains(out.String(), "read-only") {
		t.Fatalf("help: %s, %v", out.String(), err)
	}
	for _, args := range [][]string{{"publish"}, {"prepare-checksums"}, {"plan"}, {"plan", "--apply"}, {"modules", "--apply"}, {"modules", "unexpected"}} {
		out.Reset()
		if err := run(args, &out, io.Discard); err == nil || out.Len() != 0 {
			t.Errorf("accepted %v", args)
		}
	}
}

func TestCommandGuardrails(t *testing.T) {
	// Assert the intended validation error. A missing policy or repo must
	// never turn a guardrail test into a false positive.
	for _, tc := range []struct{ args, want string }{
		{"prefetch --version v0.2.0 --network", "--evidence-out and --version"},
		{"prefetch --evidence-out unused --network", "--evidence-out and --version"},
		{"candidate --version v0.2.0 --evidence unused", "--evidence and --evidence-sha256"},
		{"candidate --version v0.2.0 --evidence-sha256 unused", "--evidence and --evidence-sha256"},
		{"verify --version v0.2.0 --published --evidence unused", "--evidence and --evidence-sha256"},
		{"prepare-checksums --version auto", "explicit release version"},
		{"prepare-checksums --version v0.2.0 --apply", "flag provided but not defined"},
		{"prepare-checksums --version v0.2.0 --network", "flag provided but not defined"},
		{"qualify --version v0.2.0 --trust-fixtures", "requires --network"},
		{"qualify --version v0.2.0 --network", "--trust-fixtures"},
		{"qualify --version v0.2.0 --network --trust-fixtures --source-mode --published", "mutually exclusive"},
		{"qualify --version v0.2.0 --network --trust-fixtures --source-mode --staged", "mutually exclusive"},
		{"qualify --version v0.2.0 --network --trust-fixtures --published --ref HEAD", "cannot take --ref"},
		{"tidy check --version v0.2.0", "--trust-source"},
		{"tidy check --version v0.2.0 --trust-source --staged", "requires --network"},
		{"verify --version v0.2.0 --published --private-repository owner/repo", "--channel private-origin"},
		{"verify --version v0.2.0 --published --channel private-origin", "private-origin requires"},
		{"verify --tag v0.2.0 --published --target all", "--tag cannot be combined"},
		{"candidate --version auto --target all --match-go", "--match-go cannot be combined"},
		{"api-check --version v0.2.0 --base-policy=", "--base-policy cannot be empty"},
		{"qualify --version v0.2.0 --ref=", "--ref cannot be empty"},
		{"api-check --version v0.2.0 --reviewed-report unused", "must be supplied together"},
		{"frontend plan --integrity sha512-unused", "does not accept"},
	} {
		t.Run(tc.args, func(t *testing.T) {
			var out bytes.Buffer
			err := run(append(strings.Fields(tc.args), "--policy", "unused"), &out, io.Discard)
			if err == nil || !strings.Contains(err.Error(), tc.want) || out.Len() != 0 {
				t.Fatalf("want %q with no report, got %v %s", tc.want, err, out.String())
			}
		})
	}
}

func TestFrozenPolicyCommands(t *testing.T) {
	p := makeProject(t)
	// Policies stay in the same frozen tree. These are independent reviewed
	// sections consumed by docs, artifacts, quality, and the existing graph.
	raw := strings.TrimSpace(samplePolicy)
	raw = strings.TrimSuffix(raw, "}") + `,
		"docs":{"include":["."],"changelog":"CHANGELOG.md"},
		"quality":{"profiles":{}},
		"artifacts":{"product":"example","checksums":"SHA256SUMS","variants":[
			{"role":"cli","os":["linux"],"arch":["amd64"],"format":"tar.gz","archive":"example_{version_no_v}_{os}_{arch}.{ext}","binary":"example","files":["{binary}"]}
		]}
	}`
	p.write("tools/release-policy.json", raw)
	p.write("README.md", "# Example\n\n[Changes](CHANGELOG.md#v020)\n")
	p.write("CHANGELOG.md", "# Changes\n\n## [v0.2.0]\n\n- Example.\n")
	sha := p.snapshot()
	for _, tc := range []struct {
		args []string
		key  string
	}{
		{[]string{"modules", "--format", "github-matrix"}, "include"},
		{[]string{"docs", "check", "--version", "v0.2.0"}, "checked"},
		{[]string{"artifacts", "plan", "--version", "v0.2.0"}, "targets"},
		{[]string{"check", "imports"}, "check"},
	} {
		var out, diag bytes.Buffer
		args := append(tc.args, "--repo", p.dir, "--ref", sha, "--policy-path", "tools/release-policy.json")
		if err := run(args, &out, &diag); err != nil {
			t.Fatalf("%v: %v %s %s", tc.args, err, out.String(), diag.String())
		}
		var obj map[string]json.RawMessage
		if err := json.Unmarshal(out.Bytes(), &obj); err != nil || len(obj[tc.key]) == 0 {
			t.Fatalf("%v: absent report field %q, %s, %v", tc.args, tc.key, out.String(), err)
		}
		if tc.key == "include" && (len(obj["commit"]) == 0 || len(obj["policy_blob"]) == 0) {
			t.Fatalf("matrix lacks frozen identity: %s", out.String())
		}
	}
}
