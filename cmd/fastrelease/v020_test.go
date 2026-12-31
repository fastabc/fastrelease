package main

import (
	"bytes"
	"encoding/json"
	"io"
	"strings"
	"testing"
)

func TestV020QualificationFlagBoundaries(t *testing.T) {
	for _, args := range [][]string{
		{"qualify", "--policy", "unused", "--version", "v0.2.0", "--trust-fixtures"},
		{"qualify", "--policy", "unused", "--version", "v0.2.0", "--network"},
		{"qualify", "--policy", "unused", "--version", "v0.2.0", "--network", "--trust-fixtures", "--source-mode", "--published"},
		{"qualify", "--policy", "unused", "--version", "v0.2.0", "--network", "--trust-fixtures", "--source-mode", "--staged"},
		{"tidy", "check", "--policy", "unused", "--version", "v0.2.0"},
		{"tidy", "check", "--policy", "unused", "--version", "v0.2.0", "--trust-source", "--staged"},
		{"verify", "--policy", "unused", "--version", "v0.2.0", "--published", "--private-repository", "owner/repo"},
		{"verify", "--policy", "unused", "--version", "v0.2.0", "--published", "--channel", "private-origin"},
		{"api-check", "--policy", "unused", "--version", "v0.2.0", "--reviewed-report", "unused"},
		{"frontend", "plan", "--policy", "unused", "--integrity", "sha512-unused"},
	} {
		var out bytes.Buffer
		if err := run(args, &out, io.Discard); err == nil || out.Len() != 0 {
			t.Errorf("accepted invalid v0.2.0 command %v (%v, %s)", args, err, out.String())
		}
	}
}

func TestV020FrozenPilotCLI(t *testing.T) {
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
