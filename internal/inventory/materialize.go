package inventory

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	modzip "golang.org/x/mod/zip"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
)

// Materialize writes a frozen snapshot to a new trusted temporary directory.
// It streams raw blobs, not worktree files or export-subst-filtered git archives.
func Materialize(ctx context.Context, repo, dst string, t Snapshot) error {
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
