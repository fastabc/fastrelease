package main

import (
	"go/version"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/fastabc/fastrelease/internal/inventory"
	"github.com/fastabc/fastrelease/internal/plan"
)

type diagnostic struct {
	Commit        string            `json:"commit"`
	Git           string            `json:"git"`
	BuiltWith     string            `json:"built_with"`
	LocalGo       string            `json:"local_go"`
	Floors        map[string]string `json:"go_floors"`
	BelowFloor    []string          `json:"missing_or_below_floor"`
	PolicySource  string            `json:"policy_source"`
	PolicySHA256  string            `json:"policy_sha256,omitempty"`
	PolicyBlob    string            `json:"policy_blob,omitempty"`
	SignersSource string            `json:"allowed_signers_source"`
	Signers       string            `json:"allowed_signers"`
	GH            bool              `json:"gh_on_path"`
	ReadOnly      bool              `json:"read_only"`
}

func diagnose(repo string, s inventory.Snapshot, meta inventory.PolicySource, signers string) diagnostic {
	d := diagnostic{Commit: s.Commit, BuiltWith: runtime.Version(), Floors: map[string]string{}, BelowFloor: []string{},
		PolicySource: "none", PolicySHA256: s.PolicySHA256, PolicyBlob: meta.Blob, SignersSource: "argument", Signers: "unavailable", ReadOnly: true}
	if meta.Source != "" {
		d.PolicySource = meta.Source
	} else if s.PolicySHA256 != "" {
		d.PolicySource = "explicit-file"
	}
	git, _ := exec.Command("git", "--version").Output()
	d.Git = strings.TrimSpace(string(git))
	cmd := exec.Command("go", "env", "GOVERSION")
	cmd.Env = append(os.Environ(), "GOWORK=off", "GOTOOLCHAIN=local", "GOENV=off", "GOFLAGS=", "GOPROXY=off")
	b, err := cmd.Output()
	d.LocalGo = "unavailable"
	if err == nil && version.IsValid(strings.TrimSpace(string(b))) {
		d.LocalGo = strings.TrimSpace(string(b))
	}
	for _, m := range s.Modules {
		d.Floors[m.Dir] = m.Go
		if version.Compare(d.LocalGo, plan.Floor(m.Go)) < 0 {
			d.BelowFloor = append(d.BelowFloor, m.Dir)
		}
	}
	_, err = exec.LookPath("gh")
	d.GH = err == nil
	if signers == "" {
		d.SignersSource = "git-config"
		data, err := exec.Command("git", "-C", repo, "config", "--path", "--get", "gpg.ssh.allowedSignersFile").Output()
		if err != nil || len(data) == 0 {
			d.SignersSource = "none"
			return d
		}
		signers = strings.TrimSuffix(string(data), "\n")
		if !filepath.IsAbs(signers) {
			signers = filepath.Join(repo, signers)
		}
	}
	// Do not read key material or infer signature trust from file access.
	if info, err := os.Stat(signers); err == nil && info.Mode().IsRegular() {
		if f, err := os.Open(signers); err == nil {
			f.Close()
			d.Signers = "readable"
		}
	}
	return d
}
