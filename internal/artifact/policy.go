// Package artifact plans and verifies existing release archives. It does not
// build, execute or publish their contents.
package artifact

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"path"
	"regexp"
	"sort"
	"strings"

	"github.com/fastabc/fastrelease/internal/inventory"
	"golang.org/x/mod/semver"
)

const (
	maxMatrix   = 128
	maxEntries  = 256
	maxSmall    = int64(4 << 20)
	maxBinary   = int64(512 << 20)
	maxArchive  = int64(600 << 20)
	maxExpanded = int64(600 << 20)
)

type Policy struct {
	Product   string          `json:"product"`
	Checksums string          `json:"checksums"`
	Manifest  *ManifestPolicy `json:"manifest,omitempty"`
	Bundle    *BundlePolicy   `json:"bundle,omitempty"`
	Variants  []Variant       `json:"variants"`
	// Reserved for an explicit decision. Never silently accept extra files.
	AllowExtra bool `json:"allow_extra,omitempty"`
}

// ManifestPolicy describes the existing distribution-v1 format shared by
// single- and multi-variant producers. The manifest is optional; checksums are
// always required. A published source claim also binds a local tag to the ref.
type ManifestPolicy struct {
	File               string `json:"file"`
	TagPrefix          string `json:"tag_prefix"`
	VariantField       bool   `json:"variant_field,omitempty"`
	CanonicalChecksums bool   `json:"canonical_checksums,omitempty"`
}

type BundlePolicy struct {
	File       string   `json:"file"`
	CommitFile string   `json:"commit_file"`
	Notes      []string `json:"notes"`
}

type Variant struct {
	Role                string           `json:"role"`
	Variant             string           `json:"variant,omitempty"`
	OS                  []string         `json:"os"`
	Arch                []string         `json:"arch"`
	Format              string           `json:"format"`
	Archive             string           `json:"archive,omitempty"`
	Binary              string           `json:"binary"`
	Files               []string         `json:"files"`
	RequiredDirectories []string         `json:"required_directories,omitempty"`
	SBOM                *SBOMPolicy      `json:"sbom,omitempty"`
	BuildInfo           *BuildInfoPolicy `json:"build_info,omitempty"`
}

type SBOMPolicy struct {
	File    string `json:"file"`    // e.g. "{archive}.sbom.json"
	Package string `json:"package"` // an expected Go package/module name
}

// BuildInfoPolicy matches Go's embedded metadata without executing the binary.
// A claimed version does not by itself authenticate where machine code came
// from. The caller still needs trusted build provenance and native smoke tests.
type BuildInfoPolicy struct {
	Path               string            `json:"path,omitempty"`
	Module             string            `json:"module"`
	Version            string            `json:"version"`
	RequireSum         bool              `json:"require_sum,omitempty"`
	Tags               *string           `json:"tags,omitempty"`
	CGO                *string           `json:"cgo,omitempty"`
	RequireVCSRevision bool              `json:"require_vcs_revision,omitempty"`
	Dependencies       map[string]string `json:"dependencies,omitempty"`
	SameVersionPrefix  string            `json:"same_version_prefix,omitempty"`
	ForbidModules      []string          `json:"forbid_modules,omitempty"`
}

type Target struct {
	Role                string           `json:"role"`
	Variant             string           `json:"variant,omitempty"`
	OS                  string           `json:"os"`
	Arch                string           `json:"arch"`
	Format              string           `json:"format"`
	Base                string           `json:"base"`
	Archive             string           `json:"archive"`
	Binary              string           `json:"binary"`
	Files               []string         `json:"files"`
	RequiredDirectories []string         `json:"required_directories,omitempty"`
	SBOM                *SBOMPolicy      `json:"sbom,omitempty"`
	BuildInfo           *BuildInfoPolicy `json:"build_info,omitempty"`
}

type Report struct {
	Scope          string           `json:"scope"`
	Commit         string           `json:"commit"`
	Version        string           `json:"version"`
	PolicySHA256   string           `json:"policy_sha256"`
	PolicyBlob     string           `json:"policy_blob,omitempty"`
	Product        string           `json:"product"`
	Targets        []Target         `json:"targets"`
	ExpectedFiles  []string         `json:"expected_files"`
	Verified       []VerifiedTarget `json:"verified,omitempty"`
	SourceMode     string           `json:"source_mode,omitempty"`
	BundleVerified bool             `json:"bundle_verified,omitempty"`
}

type VerifiedTarget struct {
	Archive           string `json:"archive"`
	SHA256            string `json:"sha256"`
	SBOMVerified      bool   `json:"sbom_verified,omitempty"`
	BuildInfoVerified bool   `json:"build_info_verified,omitempty"`
}

var identifier = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.+-]{0,127}$`)
var platformName = regexp.MustCompile(`^[a-z0-9][a-z0-9_]{0,31}$`)
var digestRE = regexp.MustCompile(`^[0-9a-f]{64}$`)
var moduleSumRE = regexp.MustCompile(`^h1:[A-Za-z0-9+/]{43}=$`)

func versionOK(s string) bool {
	return len(s) <= 96 && semver.IsValid(s) && semver.Canonical(s) == s && s != "v0.0.0"
}

// Portable exact member names avoid case/path aliases even on filesystems
// that differ from the validating host.
func safePath(s string) bool {
	if s == "" || len(s) > 512 || strings.ContainsAny(s, "\\:\x00\r\n") || path.Clean(s) != s || strings.HasPrefix(s, "/") {
		return false
	}
	for _, p := range strings.Split(s, "/") {
		if !identifier.MatchString(p) || strings.HasSuffix(p, ".") {
			return false
		}
		stem := strings.ToUpper(strings.SplitN(p, ".", 2)[0])
		if stem == "CON" || stem == "PRN" || stem == "AUX" || stem == "NUL" || (len(stem) == 4 && (strings.HasPrefix(stem, "COM") || strings.HasPrefix(stem, "LPT")) && stem[3] >= '0' && stem[3] <= '9') {
			return false
		}
	}
	return true
}
func safeName(s string) bool { return safePath(s) && !strings.Contains(s, "/") }

// uniqueJSON rejects duplicate and folded-key aliases before encoding/json
// would otherwise silently replace values. Limit nesting and total input.
func uniqueJSON(raw []byte) error {
	if int64(len(raw)) > maxSmall {
		return errors.New("oversized JSON")
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	var walk func(int) error
	walk = func(depth int) error {
		if depth > 64 {
			return errors.New("JSON nesting exceeds limit")
		}
		tok, err := d.Token()
		if err != nil {
			return err
		}
		if tok != json.Delim('{') && tok != json.Delim('[') {
			return nil
		}
		seen := map[string]bool{}
		for d.More() {
			if tok == json.Delim('{') {
				key, err := d.Token()
				if err != nil {
					return err
				}
				k, ok := key.(string)
				if !ok || seen[strings.ToLower(k)] {
					return fmt.Errorf("duplicate JSON key %q", k)
				}
				seen[strings.ToLower(k)] = true
			}
			if err := walk(depth + 1); err != nil {
				return err
			}
		}
		_, err = d.Token()
		return err
	}
	if err := walk(0); err != nil {
		return err
	}
	if _, err := d.Token(); err != io.EOF {
		return errors.New("trailing JSON content")
	}
	return nil
}

func ParsePolicy(raw []byte) (Policy, error) {
	var envelope map[string]json.RawMessage
	if err := uniqueJSON(raw); err != nil {
		return Policy{}, err
	}
	if err := json.Unmarshal(raw, &envelope); err != nil {
		return Policy{}, err
	}
	body := envelope["artifacts"]
	if len(body) == 0 {
		return Policy{}, errors.New("reviewed policy requires an artifacts object")
	}
	var p Policy
	d := json.NewDecoder(bytes.NewReader(body))
	d.DisallowUnknownFields()
	if err := d.Decode(&p); err != nil {
		return p, err
	}
	return p, nil
}

func expand(s string, pairs ...string) (string, error) {
	v := strings.NewReplacer(pairs...).Replace(s)
	if strings.ContainsAny(v, "{}") {
		return "", fmt.Errorf("unknown template in %q", s)
	}
	return v, nil
}

// Plan creates a stable, exact asset set. The release policy is explicit;
// platform availability or leftover files in dist cannot alter the matrix.
func Plan(p Policy, version string, bundle bool) ([]Target, []string, error) {
	if !versionOK(version) || !safeName(p.Product) || !safeName(p.Checksums) || p.AllowExtra || len(p.Variants) == 0 {
		return nil, nil, errors.New("invalid product/version/checksums or empty/inexact artifacts policy")
	}
	names := map[string]string{}
	add := func(n string) error {
		if !safeName(n) {
			return fmt.Errorf("invalid asset name %q", n)
		}
		k := strings.ToLower(n)
		if prev := names[k]; prev != "" {
			return fmt.Errorf("duplicate or case-aliased asset %q and %q", prev, n)
		}
		names[k] = n
		return nil
	}
	if err := add(p.Checksums); err != nil {
		return nil, nil, err
	}
	if p.Manifest != nil {
		if err := add(p.Manifest.File); err != nil {
			return nil, nil, err
		}
		prefix := p.Manifest.TagPrefix
		if prefix != "" && (!strings.HasSuffix(prefix, "/") || !safePath(strings.TrimSuffix(prefix, "/"))) {
			return nil, nil, errors.New("invalid manifest tag prefix")
		}
	}
	if bundle {
		if p.Bundle == nil || p.Manifest == nil || len(p.Bundle.Notes) == 0 {
			return nil, nil, errors.New("bundle requires reviewed manifest and nonempty notes specification")
		}
		for _, n := range append([]string{p.Bundle.File, p.Bundle.CommitFile}, p.Bundle.Notes...) {
			if err := add(n); err != nil {
				return nil, nil, err
			}
		}
	}
	var targets []Target
	keys := map[string]bool{}
	for _, v := range p.Variants {
		if !safeName(v.Role) || (v.Variant != "" && !safeName(v.Variant)) || len(v.OS) == 0 || len(v.Arch) == 0 || len(v.Files) == 0 || len(v.Files)+len(v.RequiredDirectories) > maxEntries {
			return nil, nil, errors.New("invalid or incomplete artifact variant")
		}
		for _, osname := range v.OS {
			for _, arch := range v.Arch {
				if len(targets) >= maxMatrix || !platformName.MatchString(osname) || !platformName.MatchString(arch) {
					return nil, nil, errors.New("invalid or excessive artifact platform matrix")
				}
				key := strings.Join([]string{v.Role, v.Variant, osname, arch}, "/")
				if keys[key] {
					return nil, nil, fmt.Errorf("repeated artifact target %s", key)
				}
				keys[key] = true
				format := v.Format
				if format == "auto" {
					format = "tar.gz"
					if osname == "windows" {
						format = "zip"
					}
				}
				if format != "tar.gz" && format != "zip" {
					return nil, nil, fmt.Errorf("unsupported archive format %q", format)
				}
				binaryExt := ""
				if osname == "windows" {
					binaryExt = ".exe"
				}
				pairs := []string{"{product}", p.Product, "{version}", version, "{version_no_v}", strings.TrimPrefix(version, "v"), "{role}", v.Role, "{variant}", v.Variant, "{os}", osname, "{arch}", arch, "{ext}", format, "{binary_ext}", binaryExt}
				template := v.Archive
				if template == "" {
					template = "{product}_{version}_{os}_{arch}.{ext}"
				}
				archive, err := expand(template, pairs...)
				if err != nil {
					return nil, nil, err
				}
				if err := add(archive); err != nil {
					return nil, nil, err
				}
				if !strings.HasSuffix(archive, "."+format) {
					return nil, nil, fmt.Errorf("%s: archive extension does not match format", archive)
				}
				base := strings.TrimSuffix(archive, "."+format)
				if !safeName(base) {
					return nil, nil, errors.New("invalid base name")
				}
				pairs = append(pairs, "{base}", base, "{archive}", archive)
				binary, err := expand(v.Binary, pairs...)
				if err != nil || !safePath(binary) {
					return nil, nil, errors.New("invalid binary path")
				}
				pairs = append(pairs, "{binary}", binary)
				target := Target{Role: v.Role, Variant: v.Variant, OS: osname, Arch: arch, Format: format, Base: base, Archive: archive, Binary: binary, BuildInfo: v.BuildInfo}
				memberKeys := map[string]string{}
				for _, s := range v.Files {
					n, e := expand(s, pairs...)
					if e != nil || !safePath(n) {
						return nil, nil, fmt.Errorf("invalid member template %q", s)
					}
					k := strings.ToLower(n)
					if memberKeys[k] != "" {
						return nil, nil, fmt.Errorf("duplicate member %q", n)
					}
					memberKeys[k] = n
					target.Files = append(target.Files, n)
				}
				if memberKeys[strings.ToLower(binary)] != binary {
					return nil, nil, errors.New("binary must appear in exact files list")
				}
				directoryKeys := map[string]string{}
				for _, n := range target.Files {
					for d := path.Dir(n); d != "."; d = path.Dir(d) {
						k := strings.ToLower(d)
						if memberKeys[k] != "" || (directoryKeys[k] != "" && directoryKeys[k] != d) {
							return nil, nil, errors.New("file/directory or directory case collision")
						}
						directoryKeys[k] = d
					}
				}
				required := map[string]bool{}
				for _, s := range v.RequiredDirectories {
					n, e := expand(s, pairs...)
					if e != nil || directoryKeys[strings.ToLower(n)] != n || required[n] {
						return nil, nil, fmt.Errorf("invalid required directory %q", s)
					}
					required[n] = true
					target.RequiredDirectories = append(target.RequiredDirectories, n)
				}
				if v.SBOM != nil {
					n, e := expand(v.SBOM.File, pairs...)
					if e != nil || v.SBOM.Package == "" {
						return nil, nil, errors.New("invalid SBOM specification")
					}
					if e := add(n); e != nil {
						return nil, nil, e
					}
					target.SBOM = &SBOMPolicy{File: n, Package: v.SBOM.Package}
				}
				if v.BuildInfo != nil && (v.BuildInfo.Module == "" || v.BuildInfo.Version == "") {
					return nil, nil, errors.New("build_info requires module and version")
				}
				sort.Strings(target.Files)
				sort.Strings(target.RequiredDirectories)
				targets = append(targets, target)
			}
		}
	}
	sort.Slice(targets, func(i, j int) bool { return targets[i].Archive < targets[j].Archive })
	files := make([]string, 0, len(names))
	for _, n := range names {
		files = append(files, n)
	}
	sort.Strings(files)
	return targets, files, nil
}

// Run is the CLI entry point; no network operations or worktree reads are
// implicit. Explicit policy files are accepted like other FastRelease gates.
func Run(args []string, out io.Writer) error {
	if len(args) == 0 {
		return errors.New("usage: artifacts plan|verify [flags]")
	}
	fs := flag.NewFlagSet("artifacts "+args[0], flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	repo := fs.String("repo", ".", "repository")
	ref := fs.String("ref", "HEAD", "frozen source ref")
	pf := fs.String("policy", "", "reviewed policy file")
	pp := fs.String("policy-path", "", "committed policy path")
	pr := fs.String("policy-ref", "", "policy ref (default source ref)")
	ver := fs.String("version", "", "release version")
	dist := fs.String("dist-dir", "", "existing distribution directory")
	bundle := fs.Bool("bundle", false, "require bundle metadata and notes")
	mode := fs.String("source-mode", "", "require manifest source mode")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	if fs.NArg() != 0 || (args[0] != "plan" && args[0] != "verify") || (args[0] == "plan" && (*dist != "" || *mode != "")) || (args[0] == "verify" && *dist == "") || (*mode != "" && *mode != "checkout" && *mode != "published") {
		return errors.New("usage: artifacts plan|verify --version VERSION --policy FILE|--policy-path PATH [--dist-dir DIR]")
	}
	commit, err := inventory.Resolve(*repo, *ref)
	if err != nil {
		return err
	}
	if *pf == "" && *pp == "" {
		*pp = "tools/release-policy.json"
	}
	if *pp != "" && *pr == "" {
		*pr = commit
	}
	raw, source, err := inventory.LoadPolicy(*repo, *pf, *pp, *pr)
	if err != nil {
		return err
	}
	p, err := ParsePolicy(raw)
	if err != nil {
		return err
	}
	targets, files, err := Plan(p, *ver, *bundle)
	if err != nil {
		return err
	}
	r := Report{Scope: "artifact-plan", Commit: commit, Version: *ver, Product: p.Product, PolicySHA256: fmt.Sprintf("%x", sha256.Sum256(raw)), PolicyBlob: source.Blob, Targets: targets, ExpectedFiles: files}
	if args[0] == "verify" {
		if err := Verify(*repo, *dist, p, *bundle, *mode, &r); err != nil {
			return err
		}
	}
	return json.NewEncoder(out).Encode(r)
}
