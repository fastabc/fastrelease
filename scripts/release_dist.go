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
)

type target struct {
	goos, goarch, ext string
}

var targets = []target{
	{"darwin", "amd64", "tar.gz"},
	{"darwin", "arm64", "tar.gz"},
	{"linux", "amd64", "tar.gz"},
	{"linux", "arm64", "tar.gz"},
	{"windows", "amd64", "zip"},
	{"windows", "arm64", "zip"},
}

var docFiles = []string{"LICENSE", "README.md", "README.zh.md"}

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
	if fs.NArg() != 0 || *ver == "" || !strings.HasPrefix(*ver, "v") || strings.ContainsAny(*ver, "/\\ \t\n") {
		return errors.New("valid --version with v prefix is required")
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

func archiveName(ver string, t target) string {
	return fmt.Sprintf("fastrelease_%s_%s_%s.%s", ver, t.goos, t.goarch, t.ext)
}

func binaryName(goos string) string {
	if goos == "windows" {
		return "fastrelease.exe"
	}
	return "fastrelease"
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
	for _, doc := range docFiles {
		if _, err := os.Stat(doc); err != nil {
			return fmt.Errorf("required release file %s: %w", doc, err)
		}
	}
	if err := os.RemoveAll(outDir); err != nil {
		return err
	}
	if err := os.MkdirAll(outDir, 0755); err != nil {
		return err
	}
	stage, err := os.MkdirTemp("", "fastrelease-dist-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(stage)

	var sumLines []string
	for _, t := range targets {
		binFile := binaryName(t.goos)
		binPath := filepath.Join(stage, t.goos+"-"+t.goarch, binFile)
		if err := os.MkdirAll(filepath.Dir(binPath), 0755); err != nil {
			return err
		}
		cmd := exec.Command("go", "build", "-mod=readonly", "-trimpath", "-buildvcs=false", "-ldflags=-s -w", "-o", binPath, "./cmd/fastrelease")
		cmd.Env = append(os.Environ(),
			"CGO_ENABLED=0",
			"GOWORK=off",
			"GOTOOLCHAIN=local",
			"GOOS="+t.goos,
			"GOARCH="+t.goarch,
		)
		if out, err := cmd.CombinedOutput(); err != nil {
			return fmt.Errorf("build %s/%s: %w\n%s", t.goos, t.goarch, err, out)
		}
		name := archiveName(ver, t)
		dst := filepath.Join(outDir, name)
		root := strings.TrimSuffix(name, "."+t.ext)
		entries := []archiveEntry{{name: root + "/" + binFile, src: binPath, mode: 0755}}
		for _, doc := range docFiles {
			entries = append(entries, archiveEntry{name: root + "/" + doc, src: doc, mode: 0644})
		}
		slices.SortFunc(entries, func(a, b archiveEntry) int { return strings.Compare(a.name, b.name) })
		if t.ext == "tar.gz" {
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
	return os.WriteFile(filepath.Join(outDir, "SHA256SUMS"), []byte(strings.Join(sumLines, "")), 0644)
}

type archiveEntry struct {
	name, src string
	mode      int64
}

func writeTarGz(dst string, entries []archiveEntry, mtime time.Time) error {
	f, err := os.Create(dst)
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
	f, err := os.Create(dst)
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
	wantFiles := map[string]target{}
	for _, t := range targets {
		wantFiles[archiveName(ver, t)] = t
	}
	entries, err := os.ReadDir(outDir)
	if err != nil {
		return err
	}
	gotNames := map[string]bool{}
	for _, e := range entries {
		gotNames[e.Name()] = true
	}
	if len(gotNames) != len(wantFiles)+1 || !gotNames["SHA256SUMS"] {
		return fmt.Errorf("unexpected artifact directory contents (%d files)", len(gotNames))
	}
	raw, err := os.ReadFile(filepath.Join(outDir, "SHA256SUMS"))
	if err != nil {
		return err
	}
	checked := map[string]bool{}
	for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		f := strings.Fields(line)
		if len(f) != 2 || len(f[0]) != 64 {
			return fmt.Errorf("malformed SHA256SUMS line: %q", line)
		}
		t, ok := wantFiles[f[1]]
		if !ok || checked[f[1]] {
			return fmt.Errorf("unexpected or duplicate SHA256SUMS entry %q", f[1])
		}
		actual, err := fileSHA256(filepath.Join(outDir, f[1]))
		if err != nil {
			return err
		}
		if actual != f[0] {
			return fmt.Errorf("%s: sha256 mismatch: got %s, want %s", f[1], actual, f[0])
		}
		if err := verifyArchiveMembers(filepath.Join(outDir, f[1]), ver, t); err != nil {
			return err
		}
		checked[f[1]] = true
	}
	if len(checked) != len(wantFiles) {
		return fmt.Errorf("verified %d archives, want %d", len(checked), len(wantFiles))
	}
	return nil
}

func verifyArchiveMembers(p, ver string, t target) error {
	root := strings.TrimSuffix(archiveName(ver, t), "."+t.ext)
	want := []string{root + "/" + binaryName(t.goos)}
	for _, doc := range docFiles {
		want = append(want, root+"/"+doc)
	}
	slices.Sort(want)
	var got []string
	if t.ext == "tar.gz" {
		f, err := os.Open(p)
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
			if h.Size == 0 {
				return fmt.Errorf("%s: empty archive member %s", p, h.Name)
			}
			got = append(got, h.Name)
		}
	} else {
		zr, err := zip.OpenReader(p)
		if err != nil {
			return err
		}
		defer zr.Close()
		for _, f := range zr.File {
			if f.UncompressedSize64 == 0 {
				return fmt.Errorf("%s: empty archive member %s", p, f.Name)
			}
			got = append(got, f.Name)
		}
	}
	slices.Sort(got)
	if !slices.Equal(got, want) {
		return fmt.Errorf("%s: members=%v, want %v", p, got, want)
	}
	return nil
}

func smoke(ver, outDir, expectVer string) error {
	var host *target
	for i := range targets {
		if targets[i].goos == runtime.GOOS && targets[i].goarch == runtime.GOARCH {
			host = &targets[i]
			break
		}
	}
	if host == nil {
		return fmt.Errorf("no release archive matches host %s/%s", runtime.GOOS, runtime.GOARCH)
	}
	tmp, err := os.MkdirTemp("", "fastrelease-smoke-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	arch := filepath.Join(outDir, archiveName(ver, *host))
	binRel := strings.TrimSuffix(archiveName(ver, *host), "."+host.ext) + "/" + binaryName(host.goos)
	binPath := filepath.Join(tmp, binaryName(host.goos))
	if host.ext == "tar.gz" {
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
	raw, err := os.ReadFile(file)
	if err != nil {
		return err
	}
	lines := strings.Split(string(raw), "\n")
	prefix := "## [" + ver + "]"
	matches := 0
	var body []string
	capturing := false
	for _, line := range lines {
		if strings.HasPrefix(line, "## ") {
			if strings.HasPrefix(line, prefix) && (len(line) == len(prefix) || line[len(prefix)] == ' ') {
				matches++
				if strings.Contains(strings.ToLower(line), "release candidate") {
					return fmt.Errorf("%s heading still marks release candidate: %s", ver, line)
				}
				capturing = true
				body = append(body, line)
				continue
			}
			capturing = false
		}
		if capturing {
			body = append(body, line)
		}
	}
	if matches != 1 {
		return fmt.Errorf("expected exactly one CHANGELOG section for %s, found %d", ver, matches)
	}
	text := strings.TrimSpace(strings.Join(body, "\n")) + "\n"
	if strings.Contains(text, "No release is asserted") || len(strings.Split(strings.TrimSpace(text), "\n")) < 3 {
		return fmt.Errorf("CHANGELOG section for %s is incomplete or marked unreleased", ver)
	}
	_, err = io.WriteString(os.Stdout, text)
	return err
}
