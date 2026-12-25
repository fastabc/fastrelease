package consumer

import (
	"archive/zip"
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"go/build"
	"go/parser"
	"go/token"
	"io"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"

	"github.com/fastabc/fastrelease/internal/inventory"
	"golang.org/x/mod/modfile"
	"golang.org/x/mod/module"
	"golang.org/x/mod/sumdb/dirhash"
	modzip "golang.org/x/mod/zip"
)

func blob(ctx context.Context, repo, oid string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, "git", "-C", repo, "cat-file", "blob", oid)
	cmd.Env = append(os.Environ(), "GIT_NO_LAZY_FETCH=1", "GIT_NO_REPLACE_OBJECTS=1", "GIT_TERMINAL_PROMPT=0")
	return cmd.Output()
}

// Materialize writes a frozen snapshot to a new trusted temporary directory.
// It streams raw blobs, not worktree files or export-subst-filtered git archives.
func Materialize(ctx context.Context, repo, dst string, t inventory.Snapshot) error {
	type item struct{ path, oid string }
	list := make([]item, 0, len(t.Files))
	for name, oid := range t.Files {
		if !filepath.IsLocal(filepath.FromSlash(name)) || strings.Contains(name, "\\") {
			return errors.New("unsafe frozen file name")
		}
		for _, seg := range strings.Split(name, "/") {
			if strings.EqualFold(seg, ".git") || seg == "" || seg == "." || seg == ".." {
				return errors.New("unsafe frozen path")
			}
		}
		list = append(list, item{name, oid})
	}
	slices.SortFunc(list, func(a, b item) int { return strings.Compare(a.path, b.path) })
	cmd := exec.CommandContext(ctx, "git", "-C", repo, "cat-file", "--batch")
	cmd.Env = append(os.Environ(), "GIT_NO_LAZY_FETCH=1", "GIT_NO_REPLACE_OBJECTS=1")
	var input strings.Builder
	for _, i := range list {
		fmt.Fprintln(&input, i.oid)
	}
	cmd.Stdin = strings.NewReader(input.String())
	r, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	if err = cmd.Start(); err != nil {
		return err
	}
	defer func() { _ = cmd.Process.Kill(); _ = cmd.Wait() }()
	rd := bufio.NewReader(r)
	var total int64
	for _, it := range list {
		line, e := rd.ReadString('\n')
		if e != nil {
			return e
		}
		parts := strings.Fields(line)
		if len(parts) != 3 || parts[0] != it.oid || parts[1] != "blob" {
			return errors.New("unexpected blob header")
		}
		n, e := strconv.ParseInt(parts[2], 10, 64)
		if e != nil || n < 0 || n > modzip.MaxZipFile || total+n > 2*modzip.MaxZipFile {
			return errors.New("candidate snapshot too large")
		}
		total += n
		dest := filepath.Join(dst, filepath.FromSlash(it.path))
		if e = os.MkdirAll(filepath.Dir(dest), 0700); e != nil {
			return e
		}
		file, e := os.OpenFile(dest, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if e != nil {
			return e
		}
		_, e = io.CopyN(file, rd, n)
		ce := file.Close()
		if e != nil {
			return e
		}
		if ce != nil {
			return ce
		}
		delim, e := rd.ReadByte()
		if e != nil || delim != '\n' {
			return errors.New("bad batch framing")
		}
	}
	return cmd.Wait()
}

type artifact struct {
	Path, Version, Sum, GoModSum, Zip, Info, GoMod string
	Origin                                         struct{ Hash string }
	Error                                          string
}

func validHash(h string) bool {
	if !strings.HasPrefix(h, "h1:") {
		return false
	}
	decoded, e := base64.StdEncoding.Strict().DecodeString(h[3:])
	return e == nil && len(decoded) == 32 && base64.StdEncoding.EncodeToString(decoded) == h[3:]
}
func checkDownload(a artifact, mod, ver string) error {
	if a.Path != mod || a.Version != ver || a.Error != "" || !validHash(a.Sum) || !validHash(a.GoModSum) {
		return fmt.Errorf("invalid downloaded module identity or missing checksums: %s", mod)
	}
	return nil
}
func confirm(public, direct artifact, mod, ver, sha string) error {
	if err := checkDownload(public, mod, ver); err != nil {
		return err
	}
	if err := checkDownload(direct, mod, ver); err != nil {
		return err
	}
	if direct.Origin.Hash != sha || public.Sum != direct.Sum || public.GoModSum != direct.GoModSum {
		return fmt.Errorf("public and direct provenance mismatch for %s", mod)
	}
	return nil
}

func proxyStem(base, p, v string) (string, error) {
	ep, e := module.EscapePath(p)
	if e != nil {
		return "", e
	}
	ev, e := module.EscapeVersion(v)
	if e != nil {
		return "", e
	}
	if e = module.Check(p, v); e != nil {
		return "", e
	}
	d := filepath.Join(base, filepath.FromSlash(ep), "@v")
	if e = os.MkdirAll(d, 0700); e != nil {
		return "", e
	}
	return filepath.Join(d, ev), nil
}

func candidateProxy(base, root, ver string, f frozen, paths map[string]string) (artifact, error) {
	mf, e := os.ReadFile(filepath.Join(root, "go.mod"))
	if e != nil {
		return artifact{}, e
	}
	m, e := modfile.Parse("go.mod", mf, nil)
	if e != nil {
		return artifact{}, e
	}
	for _, r := range m.Replace {
		if paths[r.Old.Path] == "" {
			return artifact{}, errors.New("replace outside selected closure")
		}
	}
	rewritten := len(m.Replace) > 0
	for _, r := range slices.Clone(m.Replace) {
		if e = m.DropReplace(r.Old.Path, r.Old.Version); e != nil {
			return artifact{}, e
		}
	}
	// SetRequire updates the syntax tree, preserving direct/indirect classification.
	// Keep committed go.mod bytes untouched when already release-ready so the zip
	// hash matches real VCS provenance byte-for-byte.
	reqs := make([]*modfile.Require, 0, len(f.mod.Manifest.Require))
	for _, r := range f.mod.Manifest.Require {
		v := r.Mod.Version
		if paths[r.Mod.Path] != "" && v != paths[r.Mod.Path] {
			v = paths[r.Mod.Path]
			rewritten = true
		}
		reqs = append(reqs, &modfile.Require{Mod: module.Version{Path: r.Mod.Path, Version: v}, Indirect: r.Indirect})
	}
	if rewritten {
		m.SetRequire(reqs)
		m.Cleanup()
		mf, e = m.Format()
		if e != nil {
			return artifact{}, e
		}
		if e = os.WriteFile(filepath.Join(root, "go.mod"), mf, 0600); e != nil {
			return artifact{}, e
		}
	}
	stem, e := proxyStem(base, f.mod.Path, ver)
	if e != nil {
		return artifact{}, e
	}
	if e = os.WriteFile(stem+".mod", mf, 0600); e != nil {
		return artifact{}, e
	}
	info, _ := json.Marshal(map[string]string{"Version": ver, "Time": "2000-01-01T00:00:00Z"})
	if e = os.WriteFile(stem+".info", info, 0600); e != nil {
		return artifact{}, e
	}
	z, e := os.Create(stem + ".zip")
	if e != nil {
		return artifact{}, e
	}
	e = modzip.CreateFromDir(z, module.Version{Path: f.mod.Path, Version: ver}, root)
	ce := z.Close()
	if e != nil {
		return artifact{}, e
	}
	if ce != nil {
		return artifact{}, ce
	}
	sum, e := dirhash.HashZip(stem+".zip", dirhash.Hash1)
	if e != nil {
		return artifact{}, e
	}
	ms, e := dirhash.Hash1([]string{"go.mod"}, func(string) (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(mf)), nil })
	return artifact{Path: f.mod.Path, Version: ver, Sum: sum, GoModSum: ms, Zip: stem + ".zip", Info: stem + ".info", GoMod: stem + ".mod"}, e
}

type ledger map[string]string

func (l ledger) add(p, v, h string) error {
	if !validHash(h) || module.Check(p, strings.TrimSuffix(v, "/go.mod")) != nil {
		return errors.New("invalid tracked checksum")
	}
	key := p + " " + v
	if prev := l[key]; prev != "" && prev != h {
		return fmt.Errorf("conflicting checksum: %s", key)
	}
	l[key] = h
	return nil
}
func (l ledger) parse(data []byte, skip func(string, string) bool) error {
	for _, line := range strings.Split(string(data), "\n") {
		v := strings.Fields(line)
		if len(v) == 0 {
			continue
		}
		if len(v) != 3 {
			return errors.New("malformed go.sum")
		}
		if skip != nil && skip(v[0], v[1]) {
			continue
		}
		if e := l.add(v[0], v[1], v[2]); e != nil {
			return e
		}
	}
	return nil
}
func (l ledger) bytes() []byte {
	lines := make([]string, 0, len(l))
	for k, v := range l {
		lines = append(lines, k+" "+v+"\n")
	}
	slices.Sort(lines)
	return []byte(strings.Join(lines, ""))
}
func collect(ctx context.Context, repo string, closure []frozen, paths map[string]string, rootModule string) (ledger, error) {
	l := ledger{}
	rootPrefix, _, _ := module.SplitPathVersion(rootModule)
	sameRepo := func(p string) bool {
		return rootPrefix != "" && (p == rootPrefix || strings.HasPrefix(p, rootPrefix+"/"))
	}
	seenTrees := map[string]inventory.Snapshot{}
	closureSums := map[string]bool{}
	for _, n := range closure {
		sumPath := path.Join(n.mod.Dir, "go.sum")
		closureSums[n.ev.Commit+"\x00"+sumPath] = true
		seenTrees[n.ev.Commit] = n.tree
		oid := n.tree.Files[sumPath]
		if oid != "" {
			b, e := blob(ctx, repo, oid)
			if e != nil {
				return nil, e
			}
			if e = l.parse(b, func(p, v string) bool { return paths[p] != "" && strings.TrimSuffix(v, "/go.mod") == paths[p] }); e != nil {
				return nil, e
			}
		}
	}
	// Pre-Go-1.17 transitive modules (e.g. testify -> yaml.v3 -> check.v1) can
	// cause a fresh consumer's `go mod tidy` to verify an external `/go.mod`
	// checksum that the target's own pruned go.sum did not retain. Supplement
	// only non-conflicting external `/go.mod` checksums from other tracked
	// go.sum files in the exact same frozen commit(s); never same-repo modules
	// and never external zip hashes.
	for commit, tree := range seenTrees {
		var files []string
		for name := range tree.Files {
			if (name == "go.sum" || strings.HasSuffix(name, "/go.sum")) && !closureSums[commit+"\x00"+name] {
				files = append(files, name)
			}
		}
		slices.Sort(files)
		for _, name := range files {
			b, e := blob(ctx, repo, tree.Files[name])
			if e != nil {
				return nil, e
			}
			if e = l.parse(b, func(p, v string) bool {
				return sameRepo(p) || !strings.HasSuffix(v, "/go.mod")
			}); e != nil {
				return nil, e
			}
		}
	}
	return l, nil
}

// zipPackages enumerates every public, non-main Go package inside a module zip
// whose build constraints match the selected Go toolchain and current platform.
func zipPackages(zipPath, modPath, ver, gov string, cgoEnabled bool) ([]string, error) {
	zr, err := zip.OpenReader(zipPath)
	if err != nil {
		return nil, err
	}
	defer zr.Close()
	prefix := modPath + "@" + ver + "/"
	files := map[string]*zip.File{}
	dirs := map[string][]string{}
	for _, zf := range zr.File {
		if zf.FileInfo().IsDir() {
			continue
		}
		rel, ok := strings.CutPrefix(zf.Name, prefix)
		if !ok || !strings.HasSuffix(rel, ".go") || strings.HasSuffix(rel, "_test.go") {
			continue
		}
		dir := path.Dir(rel)
		if skipPackageDir(dir) {
			continue
		}
		files[rel] = zf
		dirs[dir] = append(dirs[dir], path.Base(rel))
	}
	ctx := build.Default
	ctx.GOOS = runtime.GOOS
	ctx.GOARCH = runtime.GOARCH
	ctx.CgoEnabled = cgoEnabled
	ctx.Compiler = runtime.Compiler
	if tags := releaseTags(gov); len(tags) > 0 {
		ctx.ReleaseTags = tags
	}
	ctx.JoinPath = path.Join
	ctx.OpenFile = func(p string) (io.ReadCloser, error) {
		zf, ok := files[p]
		if !ok {
			return nil, os.ErrNotExist
		}
		return zf.Open()
	}
	fset := token.NewFileSet()
	var pkgs []string
	for dir, names := range dirs {
		slices.Sort(names)
		pkgName := ""
		matched := false
		for _, name := range names {
			ok, err := ctx.MatchFile(dir, name)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", path.Join(dir, name), err)
			}
			if !ok {
				continue
			}
			matched = true
			if pkgName == "" {
				rc, err := files[path.Join(dir, name)].Open()
				if err != nil {
					return nil, err
				}
				f, parseErr := parser.ParseFile(fset, path.Join(dir, name), rc, parser.PackageClauseOnly)
				_ = rc.Close()
				if parseErr != nil {
					return nil, parseErr
				}
				pkgName = f.Name.Name
			}
		}
		if !matched || pkgName == "main" || strings.HasSuffix(pkgName, "_test") {
			continue
		}
		if dir == "." {
			pkgs = append(pkgs, modPath)
		} else {
			pkgs = append(pkgs, modPath+"/"+dir)
		}
	}
	slices.Sort(pkgs)
	return pkgs, nil
}

func skipPackageDir(dir string) bool {
	if dir == "." {
		return false
	}
	for _, seg := range strings.Split(dir, "/") {
		if seg == "internal" || seg == "testdata" || seg == "vendor" || strings.HasPrefix(seg, ".") || strings.HasPrefix(seg, "_") {
			return true
		}
	}
	return false
}

func releaseTags(gov string) []string {
	parts := strings.Split(strings.TrimPrefix(gov, "go"), ".")
	if len(parts) < 2 || parts[0] != "1" {
		return nil
	}
	minor, err := strconv.Atoi(parts[1])
	if err != nil || minor < 1 {
		return nil
	}
	tags := make([]string, 0, minor)
	for i := 1; i <= minor; i++ {
		tags = append(tags, fmt.Sprintf("go1.%d", i))
	}
	return tags
}
