package prospective

import (
	"archive/zip"
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/mod/module"
	"golang.org/x/mod/sumdb/dirhash"
	modzip "golang.org/x/mod/zip"
)

// vcs owns a disposable Git object database and index. The source repository
// supplies immutable objects through an alternate; no refs or source files
// are written, and local/global archive attributes are deliberately excluded.
type vcs struct {
	dir, tmp string
	env      []string
}

func newVCS(ctx context.Context, repo, tmp string) (*vcs, error) {
	home := filepath.Join(tmp, "home")
	if err := os.Mkdir(home, 0700); err != nil {
		return nil, err
	}
	v := &vcs{dir: filepath.Join(tmp, "objects.git"), tmp: tmp}
	v.env = []string{
		"PATH=" + os.Getenv("PATH"), "HOME=" + home, "USERPROFILE=" + home,
		"GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=" + os.DevNull,
		"GIT_ATTR_NOSYSTEM=1", "GIT_NO_REPLACE_OBJECTS=1", "GIT_NO_LAZY_FETCH=1",
		"GIT_TERMINAL_PROMPT=0", "GIT_ALLOW_PROTOCOL=file",
	}
	for _, k := range []string{"SYSTEMROOT", "WINDIR", "TMPDIR", "TMP", "TEMP", "COMSPEC", "PATHEXT"} {
		if value, ok := os.LookupEnv(k); ok {
			v.env = append(v.env, k+"="+value)
		}
	}
	objects, err := v.output(ctx, nil, "-C", repo, "rev-parse", "--path-format=absolute", "--git-path", "objects")
	if err != nil {
		return nil, err
	}
	odb := strings.TrimSuffix(string(objects), "\n")
	odb = strings.TrimSuffix(odb, "\r")
	if !filepath.IsAbs(odb) || strings.ContainsAny(odb, "\r\n\x00") {
		return nil, fmt.Errorf("source object directory is not an absolute single-line path")
	}
	if info, e := os.Stat(odb); e != nil || !info.IsDir() {
		return nil, fmt.Errorf("source object directory is unavailable")
	}
	format, err := v.output(ctx, nil, "-C", repo, "rev-parse", "--show-object-format")
	if err != nil {
		return nil, err
	}
	hash := strings.TrimSpace(string(format))
	if hash != "sha1" && hash != "sha256" {
		return nil, fmt.Errorf("unsupported Git object format")
	}
	if _, err := v.output(ctx, nil, "init", "--bare", "--quiet", "--template=", "--object-format="+hash, v.dir); err != nil {
		return nil, err
	}
	if err := os.WriteFile(filepath.Join(v.dir, "objects", "info", "alternates"), []byte(filepath.ToSlash(odb)+"\n"), 0600); err != nil {
		return nil, err
	}
	return v, nil
}

func (v *vcs) command(ctx context.Context, args ...string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, "git", args...)
	cmd.Env = v.env
	return cmd
}

func (v *vcs) output(ctx context.Context, input []byte, args ...string) ([]byte, error) {
	cmd := v.command(ctx, args...)
	cmd.Stdin = bytes.NewReader(input)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("local Git command failed: %w: %s", err, strings.TrimSpace(stderr.String()))
	}
	return out, nil
}

func (v *vcs) git(ctx context.Context, input []byte, args ...string) ([]byte, error) {
	return v.output(ctx, input, append([]string{"--git-dir=" + v.dir}, args...)...)
}

func (v *vcs) tree(ctx context.Context) (string, error) {
	b, err := v.git(ctx, nil, "write-tree")
	return strings.TrimSpace(string(b)), err
}

// treeFile reports exact tree membership, including non-regular objects. Blob
// content is returned for regular files and symlinks; callers decide legality.
func (v *vcs) treeFile(ctx context.Context, tree, name string) (data []byte, mode string, exists bool, err error) {
	b, err := v.git(ctx, nil, "ls-tree", "-z", tree, "--", name)
	if err != nil {
		return nil, "", false, err
	}
	if len(b) == 0 {
		return nil, "", false, nil
	}
	line := strings.TrimSuffix(string(b), "\x00")
	header, found, ok := strings.Cut(line, "\t")
	fields := strings.Fields(header)
	if !ok || found != name || len(fields) != 3 {
		return nil, "", false, fmt.Errorf("unexpected Git tree entry for %s", name)
	}
	if fields[1] != "blob" {
		return nil, fields[0], true, nil
	}
	b, err = v.git(ctx, nil, "cat-file", "blob", fields[2])
	return b, fields[0], true, err
}

func (v *vcs) setSum(ctx context.Context, name, mode string, data []byte) error {
	if mode == "" {
		mode = "100644"
	}
	if mode != "100644" && mode != "100755" {
		return fmt.Errorf("%s is not a regular go.sum", name)
	}
	b, err := v.git(ctx, data, "hash-object", "-w", "--stdin")
	if err != nil {
		return err
	}
	_, err = v.git(ctx, nil, "update-index", "--add", "--cacheinfo", mode+","+strings.TrimSpace(string(b))+","+name)
	return err
}

type cappedWriter struct {
	w io.Writer
	n int64
}

func (w *cappedWriter) Write(p []byte) (int, error) {
	if int64(len(p)) > w.n {
		return 0, fmt.Errorf("Git archive exceeds prospective size limit")
	}
	n, err := w.w.Write(p)
	w.n -= int64(n)
	return n, err
}

type vcsFile struct {
	name string
	file *zip.File
}

func (f vcsFile) Path() string                 { return f.name }
func (f vcsFile) Lstat() (os.FileInfo, error)  { return f.file.FileInfo(), nil }
func (f vcsFile) Open() (io.ReadCloser, error) { return f.file.Open() }

type bytesFile struct {
	name string
	data []byte
}

func (f bytesFile) Path() string                 { return f.name }
func (f bytesFile) Lstat() (os.FileInfo, error)  { return f, nil }
func (f bytesFile) Open() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(f.data)), nil }
func (f bytesFile) Name() string                 { return path.Base(f.name) }
func (f bytesFile) Size() int64                  { return int64(len(f.data)) }
func (bytesFile) Mode() os.FileMode              { return 0600 }
func (bytesFile) ModTime() time.Time             { return time.Time{} }
func (bytesFile) IsDir() bool                    { return false }
func (bytesFile) Sys() any                       { return nil }

type Checksum struct {
	Sum      string `json:"expected_sum"`
	GoModSum string `json:"expected_go_mod_sum"`
}

// hashArchive mirrors the Git backend in x/mod/zip.CreateFromVCS and uses
// x/mod/zip.Create for canonical module filtering (nested modules, vendor,
// file modes, limits) and dirhash for the Go checksum. Git archive, rather
// than a directory walk, preserves committed export-ignore behavior.
func (v *vcs) hashArchive(ctx context.Context, tree, dir string, mv module.Version) (Checksum, error) {
	if err := module.Check(mv.Path, mv.Version); err != nil {
		return Checksum{}, err
	}
	raw, err := os.CreateTemp(v.tmp, "git-archive-*.zip")
	if err != nil {
		return Checksum{}, err
	}
	defer os.Remove(raw.Name())
	args := []string{"--git-dir=" + v.dir, "-c", "core.autocrlf=input", "-c", "core.eol=lf",
		"-c", "core.attributesFile=" + os.DevNull, "archive", "--format=zip", tree}
	prefix := ""
	if dir != "." {
		args = append(args, "--", dir)
		prefix = dir + "/"
	}
	cmd := v.command(ctx, args...)
	cmd.Stdout = &cappedWriter{w: raw, n: 2 * modzip.MaxZipFile}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	err = cmd.Run()
	closeErr := raw.Close()
	if err != nil {
		return Checksum{}, fmt.Errorf("Git module archive: %w: %s", err, strings.TrimSpace(stderr.String()))
	}
	if closeErr != nil {
		return Checksum{}, closeErr
	}
	zr, err := zip.OpenReader(raw.Name())
	if err != nil {
		return Checksum{}, err
	}
	defer zr.Close()

	var files []modzip.File
	var haveLicense, haveMod bool
	manifest, mode, exists, err := v.treeFile(ctx, tree, path.Join(dir, "go.mod"))
	if err != nil {
		return Checksum{}, err
	}
	if !exists || (mode != "100644" && mode != "100755") || len(manifest) > modzip.MaxGoMod {
		return Checksum{}, fmt.Errorf("%s: missing or invalid go.mod", dir)
	}
	for _, zf := range zr.File {
		name, ok := strings.CutPrefix(zf.Name, prefix)
		if !ok || name == "" || strings.HasSuffix(name, "/") {
			continue
		}
		files = append(files, vcsFile{name, zf})
		switch name {
		case "LICENSE":
			haveLicense = true
		case "go.mod":
			r, e := zf.Open()
			if e != nil {
				return Checksum{}, e
			}
			body, e := io.ReadAll(io.LimitReader(r, modzip.MaxGoMod+1))
			ce := r.Close()
			if e != nil || ce != nil || !bytes.Equal(body, manifest) || !zf.Mode().IsRegular() {
				return Checksum{}, fmt.Errorf("%s: archived go.mod differs from frozen manifest", dir)
			}
			haveMod = true
		}
	}
	if !haveMod {
		return Checksum{}, fmt.Errorf("%s: Git archive excludes go.mod", dir)
	}
	if !haveLicense && dir != "." {
		license, licenseMode, ok, err := v.treeFile(ctx, tree, "LICENSE")
		if err != nil {
			return Checksum{}, err
		}
		if ok && (licenseMode == "100644" || licenseMode == "100755" || licenseMode == "120000") {
			files = append(files, bytesFile{name: "LICENSE", data: license})
		}
	}

	archive, err := os.CreateTemp(v.tmp, "module-*.zip")
	if err != nil {
		return Checksum{}, err
	}
	defer os.Remove(archive.Name())
	err = modzip.Create(archive, mv, files)
	closeErr = archive.Close()
	if err != nil {
		return Checksum{}, err
	}
	if closeErr != nil {
		return Checksum{}, closeErr
	}
	sum, err := dirhash.HashZip(archive.Name(), dirhash.Hash1)
	if err != nil {
		return Checksum{}, err
	}
	modSum, err := dirhash.Hash1([]string{"go.mod"}, func(string) (io.ReadCloser, error) {
		return io.NopCloser(bytes.NewReader(manifest)), nil
	})
	return Checksum{Sum: sum, GoModSum: modSum}, err
}
