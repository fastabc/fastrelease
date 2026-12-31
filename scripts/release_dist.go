//go:build ignore

// Package main builds, verifies and smoke-tests reproducible multi-platform
// release archives and extracts pinned CHANGELOG notes for fastrelease.
package main

import (
	"archive/tar"
	"archive/zip"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/fastabc/fastrelease/internal/artifact"
	"github.com/fastabc/fastrelease/internal/inventory"
	"github.com/fastabc/fastrelease/internal/releasedocs"
	"golang.org/x/mod/semver"
)

// Use one matrix for packaging, static verification and native smoke.
func distribution() artifact.Policy {
	cgo := "0"
	const module = "github.com/fastabc/fastrelease"
	return artifact.Policy{Product: "fastrelease", Checksums: "SHA256SUMS", Variants: []artifact.Variant{{
		Role: "cli", OS: []string{"darwin", "linux", "windows"}, Arch: []string{"amd64", "arm64"}, Format: "auto",
		Binary: "{base}/{product}{binary_ext}",
		Files:  []string{"{binary}", "{base}/LICENSE", "{base}/README.md", "{base}/README.zh.md"},
		// -buildvcs=false builds have no VCS version. The CLI version is
		// checked separately by smoke on the native runner.
		BuildInfo: &artifact.BuildInfoPolicy{Path: module + "/cmd/fastrelease", Module: module, Version: "(devel)", CGO: &cgo},
	}}}
}

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "release-dist:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) == 0 {
		return errors.New("usage: release_dist.go <build|verify|smoke|notes> [flags]")
	}
	cmd := args[0]
	fs := flag.NewFlagSet(cmd, flag.ContinueOnError)
	ver := fs.String("version", "", "canonical version (e.g. v0.1.0)")
	out := fs.String("out", "dist", "artifact directory")
	changelog := fs.String("changelog", "CHANGELOG.md", "changelog file")
	expectVer := fs.String("expect-version", "", "require extracted binary version to equal this value")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	if fs.NArg() != 0 || !semver.IsValid(*ver) || semver.Canonical(*ver) != *ver {
		return errors.New("canonical --version with v prefix is required")
	}
	switch cmd {
	case "build":
		return build(*ver, *out)
	case "verify":
		return verify(*ver, *out)
	case "smoke":
		return smoke(*ver, *out, *expectVer)
	case "notes":
		return notes(*ver, *changelog)
	default:
		return fmt.Errorf("unknown subcommand %q", cmd)
	}
}

func commitEpoch() (time.Time, error) {
	if v := strings.TrimSpace(os.Getenv("SOURCE_DATE_EPOCH")); v != "" {
		sec, err := strconv.ParseInt(v, 10, 64)
		if err != nil {
			return time.Time{}, err
		}
		return time.Unix(sec, 0).UTC(), nil
	}
	out, err := exec.Command("git", "log", "-1", "--format=%ct", "HEAD").Output()
	if err != nil {
		return time.Time{}, fmt.Errorf("read HEAD commit time: %w", err)
	}
	sec, err := strconv.ParseInt(strings.TrimSpace(string(out)), 10, 64)
	if err != nil {
		return time.Time{}, err
	}
	return time.Unix(sec, 0).UTC(), nil
}

func build(ver, outDir string) error {
	mtime, err := commitEpoch()
	if err != nil {
		return err
	}
	p := distribution()
	targets, _, err := artifact.Plan(p, ver, false)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(outDir, 0755); err != nil {
		return err
	}
	st, err := os.Lstat(outDir)
	if err != nil || !st.IsDir() {
		return errors.New("expected a real output directory")
	}
	if entries, err := os.ReadDir(outDir); err != nil || len(entries) != 0 {
		return errors.New("build requires an empty output directory")
	}
	stage, err := os.MkdirTemp("", "fastrelease-dist-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(stage)

	var sumLines []string
	for _, t := range targets {
		binFile := filepath.Base(t.Binary)
		binPath := filepath.Join(stage, t.OS+"-"+t.Arch, binFile)
		if err := os.MkdirAll(filepath.Dir(binPath), 0755); err != nil {
			return err
		}
		cmd := exec.Command("go", "build", "-mod=readonly", "-trimpath", "-buildvcs=false", "-ldflags=-s -w", "-o", binPath, "./cmd/fastrelease")
		cmd.Env = append(os.Environ(),
			"CGO_ENABLED=0",
			"GOWORK=off",
			"GOTOOLCHAIN=local",
			"GOOS="+t.OS,
			"GOARCH="+t.Arch,
		)
		if out, err := cmd.CombinedOutput(); err != nil {
			return fmt.Errorf("build %s/%s: %w\n%s", t.OS, t.Arch, err, out)
		}
		name := t.Archive
		dst := filepath.Join(outDir, name)
		var entries []archiveEntry
		for _, member := range t.Files {
			entry := archiveEntry{name: member, src: filepath.Base(member), mode: 0644}
			if member == t.Binary {
				entry.src, entry.mode = binPath, 0755
			}
			entries = append(entries, entry)
		}
		if t.Format == "tar.gz" {
			err = writeTarGz(dst, entries, mtime)
		} else {
			err = writeZip(dst, entries, mtime)
		}
		if err != nil {
			return err
		}
		digest, err := fileSHA256(dst)
		if err != nil {
			return err
		}
		sumLines = append(sumLines, fmt.Sprintf("%s  %s\n", digest, name))
	}
	f, err := os.OpenFile(filepath.Join(outDir, p.Checksums), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0644)
	if err != nil {
		return err
	}
	_, err = io.WriteString(f, strings.Join(sumLines, ""))
	return errors.Join(err, f.Close())
}

type archiveEntry struct {
	name, src string
	mode      int64
}

func writeTarGz(dst string, entries []archiveEntry, mtime time.Time) error {
	f, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0644)
	if err != nil {
		return err
	}
	defer f.Close()
	gw, err := gzip.NewWriterLevel(f, gzip.BestCompression)
	if err != nil {
		return err
	}
	gw.Header.ModTime = time.Unix(0, 0)
	gw.Header.OS = 255
	tw := tar.NewWriter(gw)
	for _, e := range entries {
		data, err := os.ReadFile(e.src)
		if err != nil {
			return err
		}
		hdr := &tar.Header{
			Name:     e.name,
			Mode:     e.mode,
			Size:     int64(len(data)),
			ModTime:  mtime,
			Typeflag: tar.TypeReg,
			Format:   tar.FormatPAX,
		}
		if err := tw.WriteHeader(hdr); err != nil {
			return err
		}
		if _, err := tw.Write(data); err != nil {
			return err
		}
	}
	if err := tw.Close(); err != nil {
		return err
	}
	if err := gw.Close(); err != nil {
		return err
	}
	return f.Close()
}

func writeZip(dst string, entries []archiveEntry, mtime time.Time) error {
	f, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0644)
	if err != nil {
		return err
	}
	defer f.Close()
	zw := zip.NewWriter(f)
	for _, e := range entries {
		data, err := os.ReadFile(e.src)
		if err != nil {
			return err
		}
		hdr := &zip.FileHeader{
			Name:     e.name,
			Method:   zip.Deflate,
			Modified: mtime,
		}
		hdr.SetMode(os.FileMode(e.mode))
		w, err := zw.CreateHeader(hdr)
		if err != nil {
			return err
		}
		if _, err := w.Write(data); err != nil {
			return err
		}
	}
	if err := zw.Close(); err != nil {
		return err
	}
	return f.Close()
}

func fileSHA256(p string) (string, error) {
	f, err := os.Open(p)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func verify(ver, outDir string) error {
	commit, err := inventory.Resolve(".", "HEAD")
	if err != nil {
		return err
	}
	return artifact.Verify(".", outDir, distribution(), false, "", &artifact.Report{Commit: commit, Version: ver})
}

func smoke(ver, outDir, expectVer string) error {
	targets, _, err := artifact.Plan(distribution(), ver, false)
	if err != nil {
		return err
	}
	i := slices.IndexFunc(targets, func(t artifact.Target) bool { return t.OS == runtime.GOOS && t.Arch == runtime.GOARCH })
	if i < 0 {
		return fmt.Errorf("no release archive matches host %s/%s", runtime.GOOS, runtime.GOARCH)
	}
	host := targets[i]
	tmp, err := os.MkdirTemp("", "fastrelease-smoke-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	arch := filepath.Join(outDir, host.Archive)
	binRel := host.Binary
	binPath := filepath.Join(tmp, filepath.Base(binRel))
	if host.Format == "tar.gz" {
		f, err := os.Open(arch)
		if err != nil {
			return err
		}
		defer f.Close()
		gr, err := gzip.NewReader(f)
		if err != nil {
			return err
		}
		defer gr.Close()
		tr := tar.NewReader(gr)
		for {
			h, err := tr.Next()
			if errors.Is(err, io.EOF) {
				break
			}
			if err != nil {
				return err
			}
			if h.Name == binRel {
				b, err := io.ReadAll(tr)
				if err != nil {
					return err
				}
				if err := os.WriteFile(binPath, b, 0755); err != nil {
					return err
				}
				break
			}
		}
	} else {
		zr, err := zip.OpenReader(arch)
		if err != nil {
			return err
		}
		defer zr.Close()
		for _, f := range zr.File {
			if f.Name == binRel {
				rc, err := f.Open()
				if err != nil {
					return err
				}
				b, err := io.ReadAll(rc)
				_ = rc.Close()
				if err != nil {
					return err
				}
				if err := os.WriteFile(binPath, b, 0755); err != nil {
					return err
				}
				break
			}
		}
	}
	vOut, err := exec.Command(binPath, "version").Output()
	if err != nil {
		return fmt.Errorf("smoke version: %w", err)
	}
	gotVer := strings.TrimSpace(string(vOut))
	if expectVer != "" && gotVer != expectVer {
		return fmt.Errorf("binary version %q != expected tag %q", gotVer, expectVer)
	}
	modOut, err := exec.Command(binPath, "modules", "--repo", ".", "--ref", "HEAD").Output()
	if err != nil {
		return fmt.Errorf("smoke modules: %w", err)
	}
	var snap struct {
		Modules []struct{ Path string } `json:"modules"`
	}
	if err := json.Unmarshal(modOut, &snap); err != nil || len(snap.Modules) != 1 || snap.Modules[0].Path != "github.com/fastabc/fastrelease" {
		return fmt.Errorf("unexpected smoke modules output: %s", modOut)
	}
	return nil
}

func notes(ver, file string) error {
	text, err := releasedocs.ChangelogSection(".", "HEAD", file, ver)
	if err != nil {
		return err
	}
	heading, _, _ := strings.Cut(text, "\n")
	if !strings.HasPrefix(heading, "## ["+ver+"]") || strings.Contains(strings.ToLower(heading), "release candidate") {
		return fmt.Errorf("invalid or candidate release heading for %s", ver)
	}
	if strings.Contains(text, "No release is asserted") || len(strings.Split(strings.TrimSpace(text), "\n")) < 3 {
		return fmt.Errorf("CHANGELOG section for %s is incomplete or marked unreleased", ver)
	}
	_, err = io.WriteString(os.Stdout, text)
	return err
}
