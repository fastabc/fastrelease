package artifact

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func fixtureRepo(t *testing.T) (string, string) {
	t.Helper()
	d := t.TempDir()
	run := func(args ...string) string {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", d, "-c", "user.name=Fixture", "-c", "user.email=fixture@example.test", "-c", "commit.gpgSign=false", "-c", "tag.gpgSign=false"}, args...)...)
		out, e := cmd.CombinedOutput()
		if e != nil {
			t.Fatalf("git %v: %v %s", args, e, out)
		}
		return strings.TrimSpace(string(out))
	}
	run("init", "-q")
	run("commit", "--allow-empty", "-qm", "fixture")
	commit := run("rev-parse", "HEAD")
	run("tag", "cmd/fastcert/v0.4.0")
	return d, commit
}
func fixturePolicy() Policy {
	p := Policy{Product: "fastcert", Checksums: "SHA256SUMS", Manifest: &ManifestPolicy{File: "manifest.json", TagPrefix: "cmd/fastcert/", VariantField: true, CanonicalChecksums: true}, Bundle: &BundlePolicy{File: "bundle.json", CommitFile: "COMMIT", Notes: []string{"SDK.md", "CLI.md"}}}
	for _, v := range []string{"full", "lite"} {
		prefix := "fastcert"
		if v == "lite" {
			prefix += "-lite"
		}
		p.Variants = append(p.Variants, Variant{Role: "cli", Variant: v, OS: []string{"linux", "darwin", "windows"}, Arch: []string{"amd64", "arm64"}, Format: "auto", Archive: prefix + "_{version_no_v}_{os}_{arch}.{ext}", Binary: "{base}/fastcert{binary_ext}", Files: []string{"{binary}", "{base}/LICENSE", "{base}/README.md", "{base}/README.zh.md"}, RequiredDirectories: []string{"{base}"}})
	}
	return p
}
func write(t *testing.T, d, n string, b []byte) {
	t.Helper()
	if e := os.WriteFile(filepath.Join(d, n), b, 0600); e != nil {
		t.Fatal(e)
	}
}
func jsonBytes(t *testing.T, x any) []byte {
	t.Helper()
	b, e := json.Marshal(x)
	if e != nil {
		t.Fatal(e)
	}
	return b
}
func tarFixture(t *testing.T, target Target, extra string, badType byte, content []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for _, dir := range target.RequiredDirectories {
		if e := tw.WriteHeader(&tar.Header{Name: dir + "/", Typeflag: tar.TypeDir, Mode: 0755}); e != nil {
			t.Fatal(e)
		}
	}
	for _, n := range target.Files {
		data := []byte("fixture")
		if n == target.Binary && content != nil {
			data = content
		}
		if e := tw.WriteHeader(&tar.Header{Name: n, Typeflag: tar.TypeReg, Mode: 0755, Size: int64(len(data))}); e != nil {
			t.Fatal(e)
		}
		if _, e := tw.Write(data); e != nil {
			t.Fatal(e)
		}
	}
	if extra != "" {
		hdr := &tar.Header{Name: extra, Typeflag: badType, Mode: 0755}
		if badType == tar.TypeSymlink || badType == tar.TypeLink {
			hdr.Linkname = "outside"
		}
		if e := tw.WriteHeader(hdr); e != nil {
			t.Fatal(e)
		}
	}
	if e := tw.Close(); e != nil {
		t.Fatal(e)
	}
	if e := gz.Close(); e != nil {
		t.Fatal(e)
	}
	return buf.Bytes()
}
func zipFixture(t *testing.T, target Target, extra string, symlink bool) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, d := range target.RequiredDirectories {
		if _, e := zw.Create(d + "/"); e != nil {
			t.Fatal(e)
		}
	}
	for _, n := range target.Files {
		f, e := zw.Create(n)
		if e != nil {
			t.Fatal(e)
		}
		if _, e := f.Write([]byte("fixture")); e != nil {
			t.Fatal(e)
		}
	}
	if extra != "" {
		h := &zip.FileHeader{Name: extra}
		if symlink {
			h.SetMode(os.ModeSymlink | 0777)
		}
		if _, e := zw.CreateHeader(h); e != nil {
			t.Fatal(e)
		}
	}
	if e := zw.Close(); e != nil {
		t.Fatal(e)
	}
	return buf.Bytes()
}

func writeDistribution(t *testing.T, d string, p Policy, r Report, bundle bool, mutate func(Target, []byte) []byte) {
	t.Helper()
	var rows []any
	var sums strings.Builder
	for _, target := range r.Targets {
		var raw []byte
		if target.Format == "zip" {
			raw = zipFixture(t, target, "", false)
		} else {
			raw = tarFixture(t, target, "", 0, nil)
		}
		if mutate != nil {
			raw = mutate(target, raw)
		}
		h := digest(raw)
		write(t, d, target.Archive, raw)
		fmt.Fprintf(&sums, "%s  %s\n", h, target.Archive)
		row := map[string]any{"platform": target.OS + "/" + target.Arch, "goos": target.OS, "goarch": target.Arch, "base": target.Base, "archive": target.Archive, "binary": filepath.Base(target.Binary), "sha256": h}
		if p.Manifest != nil && p.Manifest.VariantField {
			row["variant"] = target.Variant
		}
		rows = append(rows, row)
		if target.SBOM != nil {
			sbom := jsonBytes(t, map[string]any{"spdxVersion": "SPDX-2.3", "name": target.Archive, "packages": []any{map[string]any{"name": target.Archive, "checksums": []any{map[string]any{"algorithm": "SHA256", "checksumValue": h}}}, map[string]any{"name": target.SBOM.Package}}})
			write(t, d, target.SBOM.File, sbom)
			fmt.Fprintf(&sums, "%s  %s\n", digest(sbom), target.SBOM.File)
		}
	}
	sumsRaw := []byte(sums.String())
	write(t, d, p.Checksums, sumsRaw)
	if p.Manifest == nil {
		return
	}
	tag := p.Manifest.TagPrefix + r.Version
	meta := jsonBytes(t, map[string]any{"schema": 1, "version": r.Version, "tag": tag, "archive_version": strings.TrimPrefix(r.Version, "v"), "commit": r.Commit, "dirty": false, "source_mode": "published", "artifacts": rows})
	write(t, d, p.Manifest.File, meta)
	if bundle {
		write(t, d, p.Bundle.CommitFile, []byte(r.Commit+"\n"))
		notes := map[string]any{}
		for _, n := range p.Bundle.Notes {
			raw := []byte("release notes\n")
			write(t, d, n, raw)
			notes[n] = digest(raw)
		}
		write(t, d, p.Bundle.File, jsonBytes(t, map[string]any{"schema": 1, "commit": r.Commit, "version": r.Version, "tag": tag, "source_mode": "published", "manifest_sha256": digest(meta), "checksums_sha256": digest(sumsRaw), "notes": notes}))
	}
}
func testReport(t *testing.T, p Policy, commit string, bundle bool) Report {
	t.Helper()
	targets, files, e := Plan(p, "v0.4.0", bundle)
	if e != nil {
		t.Fatal(e)
	}
	return Report{Commit: commit, Version: "v0.4.0", Targets: targets, ExpectedFiles: files}
}
func TestFastCertCohortAndBundle(t *testing.T) {
	repo, commit := fixtureRepo(t)
	p := fixturePolicy()
	r := testReport(t, p, commit, true)
	d := t.TempDir()
	if len(r.Targets) != 12 || len(r.ExpectedFiles) != 18 {
		t.Fatalf("wrong matrix %d / %d", len(r.Targets), len(r.ExpectedFiles))
	}
	writeDistribution(t, d, p, r, true, nil)
	if e := Verify(repo, d, p, true, "published", &r); e != nil {
		t.Fatal(e)
	}
	if len(r.Verified) != 12 || !r.BundleVerified || r.Scope != "local-artifact-structure-and-digests" {
		t.Fatalf("invalid report %+v", r)
	}
	write(t, d, "CLI.md", []byte("tampered notes"))
	if e := Verify(repo, d, p, true, "published", &r); e == nil {
		t.Fatal("accepted modified bundle notes")
	}
}

func TestRejectMaliciousOrInexactDistributions(t *testing.T) {
	repo, commit := fixtureRepo(t)
	p := fixturePolicy()
	p.Variants = p.Variants[:1]
	p.Variants[0].OS = []string{"linux"}
	p.Variants[0].Arch = []string{"amd64"}
	for _, tc := range []string{"extra", "missing", "checksum", "duplicate sum", "duplicate manifest", "wrong commit", "wrong mode", "symlink archive", "path traversal", "absolute path", "symlink member", "hardlink member", "duplicate member", "oversized member", "trailing gzip", "bad gzip crc", "bad tar end", "wrong tag"} {
		t.Run(tc, func(t *testing.T) {
			d := t.TempDir()
			r := testReport(t, p, commit, false)
			target := r.Targets[0]
			mutate := func(tarTarget Target, raw []byte) []byte {
				switch tc {
				case "path traversal":
					return tarFixture(t, tarTarget, "../outside", tar.TypeReg, nil)
				case "absolute path":
					return tarFixture(t, tarTarget, "/outside", tar.TypeReg, nil)
				case "symlink member":
					return tarFixture(t, tarTarget, "unexpected", tar.TypeSymlink, nil)
				case "hardlink member":
					return tarFixture(t, tarTarget, "unexpected", tar.TypeLink, nil)
				case "duplicate member":
					return tarFixture(t, tarTarget, target.Files[0], tar.TypeReg, nil)
				case "oversized member":
					var buf bytes.Buffer
					g := gzip.NewWriter(&buf)
					tw := tar.NewWriter(g)
					if e := tw.WriteHeader(&tar.Header{Name: target.Binary, Typeflag: tar.TypeReg, Size: maxBinary + 1, Mode: 0755}); e != nil {
						t.Fatal(e)
					}
					// Header alone must be rejected without consuming the declared body.
					if e := g.Close(); e != nil {
						t.Fatal(e)
					}
					return buf.Bytes()
				case "trailing gzip":
					return append(raw, raw...)
				case "bad gzip crc":
					raw[len(raw)-5] ^= 1
					return raw
				case "bad tar end":
					var buf bytes.Buffer
					g := gzip.NewWriter(&buf)
					tw := tar.NewWriter(g)
					for _, n := range target.Files {
						if e := tw.WriteHeader(&tar.Header{Name: n, Size: 3, Mode: 0755}); e != nil {
							t.Fatal(e)
						}
						if _, e := tw.Write([]byte("abc")); e != nil {
							t.Fatal(e)
						}
					}
					if e := g.Close(); e != nil {
						t.Fatal(e)
					}
					return buf.Bytes()
				}
				return raw
			}
			writeDistribution(t, d, p, r, false, mutate)
			read := func(n string) []byte {
				b, e := os.ReadFile(filepath.Join(d, n))
				if e != nil {
					t.Fatal(e)
				}
				return b
			}
			switch tc {
			case "extra":
				write(t, d, "stray", []byte("x"))
			case "missing":
				if e := os.Remove(filepath.Join(d, target.Archive)); e != nil {
					t.Fatal(e)
				}
			case "checksum":
				write(t, d, target.Archive, []byte("modified"))
			case "duplicate sum":
				write(t, d, p.Checksums, bytes.Repeat(read(p.Checksums), 2))
			case "duplicate manifest":
				write(t, d, p.Manifest.File, append([]byte(`{"schema":1,`), read(p.Manifest.File)[1:]...))
			case "wrong commit":
				write(t, d, p.Manifest.File, bytes.Replace(read(p.Manifest.File), []byte(commit), []byte(strings.Repeat("a", 40)), 1))
			case "wrong mode":
				write(t, d, p.Manifest.File, bytes.Replace(read(p.Manifest.File), []byte("published"), []byte("checkout"), 1))
			case "wrong tag":
				write(t, d, p.Manifest.File, bytes.Replace(read(p.Manifest.File), []byte("cmd/fastcert/"), []byte("cmd/else/"), 1))
			case "symlink archive":
				src := filepath.Join(d, target.Archive)
				other := filepath.Join(t.TempDir(), "archive")
				data := read(target.Archive)
				if e := os.WriteFile(other, data, 0600); e != nil {
					t.Fatal(e)
				}
				if e := os.Remove(src); e != nil {
					t.Fatal(e)
				}
				if e := os.Symlink(other, src); e != nil {
					t.Skipf("symlink unsupported: %v", e)
				}
			}
			if e := Verify(repo, d, p, false, "published", &r); e == nil {
				t.Fatalf("accepted %s", tc)
			}
		})
	}
}

func TestZIPTraversalSymlinkDuplicate(t *testing.T) {
	target := Target{OS: "windows", Format: "zip", Binary: "bin.exe", Files: []string{"bin.exe", "README.md"}}
	for _, tc := range []struct {
		name    string
		symlink bool
	}{{"..\\bad", false}, {"../bad", false}, {"bad", true}, {"bin.exe", false}, {"README.md", true}} {
		raw := zipFixture(t, target, tc.name, tc.symlink)
		f, e := os.CreateTemp(t.TempDir(), "zip")
		if e != nil {
			t.Fatal(e)
		}
		if _, e := f.Write(raw); e != nil {
			t.Fatal(e)
		}
		if e := verifyZIP(f, newMembers(target, "v0.4.0", "")); e == nil {
			t.Fatalf("ZIP accepted %#v", tc)
		}
		f.Close()
	}
}
func TestSPDXBinding(t *testing.T) {
	repo, commit := fixtureRepo(t)
	p := Policy{Product: "gate", Checksums: "checksums.txt", Variants: []Variant{{Role: "cli", OS: []string{"linux"}, Arch: []string{"amd64"}, Format: "tar.gz", Binary: "gate", Files: []string{"{binary}", "examples/gate.yaml"}, SBOM: &SBOMPolicy{File: "{archive}.sbom.json", Package: "example.test/gate"}}}}
	d := t.TempDir()
	r := testReport(t, p, commit, false)
	writeDistribution(t, d, p, r, false, nil)
	if e := Verify(repo, d, p, false, "", &r); e != nil {
		t.Fatal(e)
	}
	if !r.Verified[0].SBOMVerified {
		t.Fatal("SBOM result missing")
	}
	target := r.Targets[0]
	sbomPath := filepath.Join(d, target.SBOM.File)
	original, e := os.ReadFile(sbomPath)
	if e != nil {
		t.Fatal(e)
	}
	altered := bytes.Replace(original, []byte(r.Verified[0].SHA256), []byte(strings.Repeat("0", 64)), 1)
	write(t, d, target.SBOM.File, altered)
	sums, e := os.ReadFile(filepath.Join(d, p.Checksums))
	if e != nil {
		t.Fatal(e)
	}
	write(t, d, p.Checksums, bytes.Replace(sums, []byte(digest(original)), []byte(digest(altered)), 1))
	if e := Verify(repo, d, p, false, "", &r); e == nil {
		t.Fatal("accepted wrong SBOM archive digest")
	}
}

func TestEmbeddedBuildInfo(t *testing.T) {
	d := t.TempDir()
	write(t, d, "go.mod", []byte("module example.test/tool\n\ngo 1.25.0\n"))
	write(t, d, "main.go", []byte("package main\nfunc main(){}\n"))
	binaryPath := filepath.Join(d, "built")
	cmd := exec.Command("go", "build", "-mod=readonly", "-trimpath", "-buildvcs=false", "-o", binaryPath, ".")
	cmd.Dir = d
	cmd.Env = append(os.Environ(), "GOWORK=off", "GOENV=off", "GOFLAGS=", "GOPROXY=off", "GOTOOLCHAIN=local", "CGO_ENABLED=0")
	if out, e := cmd.CombinedOutput(); e != nil {
		t.Fatalf("build fixture: %v: %s", e, out)
	}
	b, e := os.ReadFile(binaryPath)
	if e != nil {
		t.Fatal(e)
	}
	cgo := "0"
	tags := ""
	target := Target{OS: runtime.GOOS, Arch: runtime.GOARCH, Format: "tar.gz", Binary: "tool", Files: []string{"tool"}, BuildInfo: &BuildInfoPolicy{Path: "example.test/tool", Module: "example.test/tool", Version: "(devel)", CGO: &cgo, Tags: &tags}}
	raw := tarFixture(t, target, "", 0, b)
	f, e := os.CreateTemp(t.TempDir(), "archive")
	if e != nil {
		t.Fatal(e)
	}
	defer f.Close()
	if _, e := f.Write(raw); e != nil {
		t.Fatal(e)
	}
	if _, e := f.Seek(0, 0); e != nil {
		t.Fatal(e)
	}
	if e := verifyArchive(f, target, "v0.4.0", "fake"); e != nil {
		t.Fatal(e)
	}
	target.Arch = "invalid"
	if _, e := f.Seek(0, 0); e != nil {
		t.Fatal(e)
	}
	if e := verifyArchive(f, target, "v0.4.0", "fake"); e == nil {
		t.Fatal("accepted wrong GOARCH")
	}
	target.Arch = runtime.GOARCH
	target.BuildInfo.Version = "{version}"
	if _, e := f.Seek(0, 0); e != nil {
		t.Fatal(e)
	}
	if e := verifyArchive(f, target, "v0.4.0", "fake"); e == nil {
		t.Fatal("accepted wrong module version")
	}
}
func TestPolicyRejectsDuplicatesAndUnknowns(t *testing.T) {
	for _, raw := range []string{`{"artifacts":{"product":"a","Product":"b"}}`, `{"artifacts":{"surprise":1}}`, `{"module":"example.test/x"}`} {
		if _, e := ParsePolicy([]byte(raw)); e == nil {
			t.Fatal("accepted invalid policy", raw)
		}
	}
	p := fixturePolicy()
	p.Variants[0].OS = append(p.Variants[0].OS, "linux")
	if _, _, e := Plan(p, "v0.4.0", false); e == nil {
		t.Fatal("accepted repeated platform")
	}
	p = fixturePolicy()
	p.Variants[0].Files = append(p.Variants[0].Files, "{base}/readme.md")
	if _, _, e := Plan(p, "v0.4.0", false); e == nil {
		t.Fatal("accepted case alias")
	}
	p = fixturePolicy()
	p.AllowExtra = true
	if _, _, e := Plan(p, "v0.4.0", false); e == nil {
		t.Fatal("accepted inexact policy")
	}
}

func TestZIPMismatchedLocalName(t *testing.T) {
	target := Target{OS: "windows", Format: "zip", Binary: "bin.exe", Files: []string{"bin.exe"}}
	raw := zipFixture(t, target, "", false)
	// Keep local record length identical and leave the central directory intact.
	copy(raw[30:37], "bad.exe")
	f, e := os.CreateTemp(t.TempDir(), "zip")
	if e != nil {
		t.Fatal(e)
	}
	defer f.Close()
	if _, e := f.Write(raw); e != nil {
		t.Fatal(e)
	}
	if e := verifyZIP(f, newMembers(target, "v0.4.0", "")); e == nil || !strings.Contains(e.Error(), "local/central member name mismatch") {
		t.Fatalf("bad ZIP local name: %v", e)
	}
}
