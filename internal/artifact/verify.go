package artifact

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"reflect"
	"strings"
	"unicode/utf8"

	"github.com/fastabc/fastrelease/internal/inventory"
)

func openRegular(root *os.Root, name string, limit int64) (*os.File, int64, error) {
	st, err := root.Lstat(name)
	if err != nil || !st.Mode().IsRegular() || st.Size() < 0 || st.Size() > limit {
		return nil, 0, fmt.Errorf("%s: expected bounded regular file", name)
	}
	f, err := root.Open(name)
	if err != nil {
		return nil, 0, err
	}
	state, err := f.Stat()
	if err != nil || !state.Mode().IsRegular() || !os.SameFile(st, state) || state.Size() != st.Size() {
		f.Close()
		return nil, 0, fmt.Errorf("%s: input changed during read", name)
	}
	return f, state.Size(), nil
}
func readBounded(root *os.Root, name string, limit int64) ([]byte, error) {
	f, size, err := openRegular(root, name, limit)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) != size || int64(len(b)) > limit {
		return nil, fmt.Errorf("%s: truncated or oversized", name)
	}
	return b, nil
}
func requireExact(root *os.Root, expected []string) error {
	dir, err := root.Open(".")
	if err != nil {
		return err
	}
	defer dir.Close()
	// At most one extra name is needed to reject a large unrelated directory.
	actual, err := dir.Readdirnames(len(expected) + 1)
	if err != nil && err != io.EOF {
		return err
	}
	if len(actual) != len(expected) {
		return fmt.Errorf("artifact directory exact file count: got %d, want %d", len(actual), len(expected))
	}
	want := map[string]bool{}
	for _, n := range expected {
		want[n] = true
	}
	for _, n := range actual {
		if !want[n] {
			return fmt.Errorf("unexpected distribution entry %q", n)
		}
		delete(want, n)
		st, e := root.Lstat(n)
		if e != nil || !st.Mode().IsRegular() {
			return fmt.Errorf("not a regular distribution file: %q", n)
		}
	}
	return nil
}
func digest(raw []byte) string { return fmt.Sprintf("%x", sha256.Sum256(raw)) }
func checksumSet(raw []byte, targets []Target) (map[string]string, error) {
	expected := map[string]bool{}
	for _, t := range targets {
		expected[t.Archive] = true
		if t.SBOM != nil {
			expected[t.SBOM.File] = true
		}
	}
	found := map[string]string{}
	s := string(raw)
	if s == "" || !strings.HasSuffix(s, "\n") {
		return nil, errors.New("checksum list must end in newline")
	}
	for _, line := range strings.Split(strings.TrimSuffix(s, "\n"), "\n") {
		line = strings.TrimSuffix(line, "\r")
		if len(line) < 67 || !digestRE.MatchString(line[:64]) || (line[64:66] != "  " && line[64:66] != " *") {
			return nil, errors.New("invalid SHA-256 checksum record")
		}
		name := line[66:]
		if !expected[name] || found[name] != "" {
			return nil, fmt.Errorf("unexpected or duplicate checksum record %q", name)
		}
		found[name] = line[:64]
	}
	if len(found) != len(expected) {
		return nil, errors.New("checksum list omits expected asset")
	}
	return found, nil
}

type sourceManifest struct {
	Schema         json.Number
	Version        string
	Tag            string
	ArchiveVersion string
	Commit         string
	Dirty          bool
	SourceMode     string
}

func decodeObject(raw []byte) (map[string]any, error) {
	if err := uniqueJSON(raw); err != nil {
		return nil, err
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	var m map[string]any
	if err := d.Decode(&m); err != nil || m == nil {
		return nil, errors.New("expected JSON object")
	}
	return m, nil
}

func manifestCheck(repo string, raw, sumsRaw []byte, p ManifestPolicy, r *Report, sums map[string]string, expectedMode string) (sourceManifest, error) {
	m, e := decodeObject(raw)
	if e != nil {
		return sourceManifest{}, e
	}
	mode, ok := m["source_mode"].(string)
	if !ok || (mode != "published" && mode != "checkout") || (expectedMode != "" && mode != expectedMode) {
		return sourceManifest{}, errors.New("invalid or unexpected manifest source mode")
	}
	meta := sourceManifest{Schema: json.Number("1"), Version: r.Version, Tag: p.TagPrefix + r.Version, ArchiveVersion: strings.TrimPrefix(r.Version, "v"), Commit: r.Commit, SourceMode: mode}
	var entries []any
	var canonical strings.Builder
	for _, t := range r.Targets {
		row := map[string]any{"platform": t.OS + "/" + t.Arch, "goos": t.OS, "goarch": t.Arch, "base": t.Base, "archive": t.Archive, "binary": t.Binary, "sha256": sums[t.Archive]}
		// Existing v1 manifests store the binary leaf, not its path in the archive.
		if k := strings.LastIndex(t.Binary, "/"); k >= 0 {
			row["binary"] = t.Binary[k+1:]
		}
		if p.VariantField {
			row["variant"] = t.Variant
		}
		entries = append(entries, row)
		fmt.Fprintf(&canonical, "%s  %s\n", sums[t.Archive], t.Archive)
	}
	want := map[string]any{"schema": meta.Schema, "version": meta.Version, "tag": meta.Tag, "archive_version": meta.ArchiveVersion, "commit": meta.Commit, "dirty": false, "source_mode": meta.SourceMode, "artifacts": entries}
	if !reflect.DeepEqual(m, want) {
		return sourceManifest{}, errors.New("manifest schema, source identity, artifact matrix or checksums mismatch")
	}
	if p.CanonicalChecksums && !bytes.Equal(sumsRaw, []byte(canonical.String())) {
		return sourceManifest{}, errors.New("checksum file disagrees with canonical manifest order")
	}
	if mode == "published" {
		sha, exists, err := inventory.ResolveRefOptional(repo, "refs/tags/"+meta.Tag)
		if err != nil || !exists || sha != r.Commit {
			return sourceManifest{}, errors.New("published manifest tag does not resolve to frozen source commit")
		}
	}
	return meta, nil
}

func verifyBundle(root *os.Root, p BundlePolicy, manifest sourceManifest, manifestRaw, sumsRaw []byte) error {
	commitRaw, err := readBounded(root, p.CommitFile, maxSmall)
	if err != nil || string(commitRaw) != manifest.Commit+"\n" {
		return errors.New("invalid bundle COMMIT")
	}
	notes := map[string]any{}
	for _, n := range p.Notes {
		b, e := readBounded(root, n, maxSmall)
		if e != nil || !utf8.Valid(b) || strings.TrimSpace(string(b)) == "" {
			return fmt.Errorf("missing or invalid UTF-8 bundle notes %q", n)
		}
		notes[n] = digest(b)
	}
	b, e := readBounded(root, p.File, maxSmall)
	if e != nil {
		return e
	}
	actual, e := decodeObject(b)
	if e != nil {
		return e
	}
	want := map[string]any{"schema": json.Number("1"), "commit": manifest.Commit, "version": manifest.Version, "tag": manifest.Tag, "source_mode": manifest.SourceMode, "manifest_sha256": digest(manifestRaw), "checksums_sha256": digest(sumsRaw), "notes": notes}
	if !reflect.DeepEqual(actual, want) {
		return errors.New("bundle metadata, checksums or notes do not match")
	}
	return nil
}

func verifySBOM(root *os.Root, target Target, sums map[string]string) error {
	spec := target.SBOM
	raw, e := readBounded(root, spec.File, maxSmall)
	if e != nil {
		return e
	}
	if digest(raw) != sums[spec.File] {
		return fmt.Errorf("%s: checksum mismatch", spec.File)
	}
	m, e := decodeObject(raw)
	if e != nil {
		return e
	}
	version, _ := m["spdxVersion"].(string)
	if !strings.HasPrefix(version, "SPDX-") || m["name"] != target.Archive {
		return errors.New("invalid SPDX SBOM identity")
	}
	pkgs, ok := m["packages"].([]any)
	if !ok || len(pkgs) == 0 {
		return errors.New("SBOM contains no packages")
	}
	bindings, module := 0, false
	for _, x := range pkgs {
		pkg, ok := x.(map[string]any)
		if !ok {
			return errors.New("invalid SBOM package")
		}
		name, _ := pkg["name"].(string)
		if name == spec.Package {
			module = true
		}
		if name != target.Archive {
			continue
		}
		bindings++
		list, ok := pkg["checksums"].([]any)
		if !ok {
			return errors.New("SBOM archive checksums missing")
		}
		matches := 0
		for _, x := range list {
			c, ok := x.(map[string]any)
			if !ok {
				return errors.New("invalid SBOM checksum")
			}
			if c["algorithm"] == "SHA256" {
				if c["checksumValue"] != sums[target.Archive] {
					return errors.New("SBOM archive checksum mismatch")
				}
				matches++
			}
		}
		if matches != 1 {
			return errors.New("SBOM requires exactly one archive SHA-256")
		}
	}
	if bindings != 1 || !module {
		return errors.New("SBOM does not uniquely bind the archive and expected package")
	}
	return nil
}

// snapshotArchive hashes the bytes copied into an owned private temporary file.
// Verification never reads an archive twice from a mutable producer directory.
func snapshotArchive(root *os.Root, name, want string) (*os.File, error) {
	orig, n, err := openRegular(root, name, maxArchive)
	if err != nil {
		return nil, err
	}
	defer orig.Close()
	tmp, err := os.CreateTemp("", "fastrelease-archive-*")
	if err != nil {
		return nil, err
	}
	success := false
	defer func() {
		if !success {
			tmp.Close()
			os.Remove(tmp.Name())
		}
	}()
	hash := sha256.New()
	copied, err := io.Copy(io.MultiWriter(tmp, hash), io.LimitReader(orig, maxArchive+1))
	if err != nil || copied != n || copied == 0 || copied > maxArchive {
		return nil, fmt.Errorf("%s: truncated or oversized input", name)
	}
	if fmt.Sprintf("%x", hash.Sum(nil)) != want {
		return nil, fmt.Errorf("%s: checksum mismatch", name)
	}
	if _, err := tmp.Seek(0, io.SeekStart); err != nil {
		return nil, err
	}
	success = true
	return tmp, nil
}

// Verify validates only local artifacts, bound to a reviewed policy and exact
// source identity. It does not claim that binaries are runnable, hermetic,
// producer-authenticated or that a remote release exists.
func Verify(repo, dist string, p Policy, bundle bool, expectedMode string, r *Report) error {
	targets, expected, err := Plan(p, r.Version, bundle)
	if err != nil {
		return err
	}
	r.Targets = targets
	r.ExpectedFiles = expected
	if expectedMode != "" && p.Manifest == nil {
		return errors.New("source mode requires manifest policy")
	}
	if expectedMode != "" && expectedMode != "checkout" && expectedMode != "published" {
		return errors.New("invalid source mode")
	}
	sha, e := inventory.Resolve(repo, r.Commit)
	if e != nil || sha != r.Commit {
		return errors.New("exact frozen Git commit required")
	}
	st, e := os.Lstat(dist)
	if e != nil || !st.IsDir() || st.Mode()&os.ModeSymlink != 0 {
		return errors.New("expected a real distribution directory")
	}
	root, e := os.OpenRoot(dist)
	if e != nil {
		return e
	}
	defer root.Close()
	dst, e := root.Stat(".")
	if e != nil || !os.SameFile(st, dst) {
		return errors.New("distribution directory changed")
	}
	if e := requireExact(root, expected); e != nil {
		return e
	}
	sumsRaw, e := readBounded(root, p.Checksums, maxSmall)
	if e != nil {
		return e
	}
	sums, e := checksumSet(sumsRaw, targets)
	if e != nil {
		return e
	}
	var sourceMode string
	if p.Manifest != nil {
		raw, e := readBounded(root, p.Manifest.File, maxSmall)
		if e != nil {
			return e
		}
		manifest, e := manifestCheck(repo, raw, sumsRaw, *p.Manifest, r, sums, expectedMode)
		if e != nil {
			return e
		}
		sourceMode = manifest.SourceMode
		if bundle {
			if e := verifyBundle(root, *p.Bundle, manifest, raw, sumsRaw); e != nil {
				return e
			}
		}
	}
	var verified []VerifiedTarget
	for _, t := range targets {
		f, e := snapshotArchive(root, t.Archive, sums[t.Archive])
		if e != nil {
			return e
		}
		e = verifyArchive(f, t, r.Version, r.Commit)
		f.Close()
		os.Remove(f.Name())
		if e != nil {
			return fmt.Errorf("%s: %w", t.Archive, e)
		}
		row := VerifiedTarget{Archive: t.Archive, SHA256: sums[t.Archive], BuildInfoVerified: t.BuildInfo != nil}
		if t.SBOM != nil {
			if e := verifySBOM(root, t, sums); e != nil {
				return e
			}
			row.SBOMVerified = true
		}
		verified = append(verified, row)
	}
	if e := requireExact(root, expected); e != nil {
		return e
	}
	r.Verified = verified
	r.SourceMode = sourceMode
	r.BundleVerified = bundle
	r.Scope = "local-artifact-structure-and-digests"
	return nil
}
