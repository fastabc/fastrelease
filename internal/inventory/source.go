package inventory

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"strings"
)

// MaxPolicyBytes bounds a reviewed policy read from a file or a Git blob.
const MaxPolicyBytes = 4 << 20

// PolicySource describes where a reviewed policy was read from without exposing
// local filesystem paths.
type PolicySource struct {
	Source string // "", "explicit-file", "git:<commit>:<path>", or "explicit-file+git:<commit>:<path>"
	Commit string
	Path   string
	Blob   string
}

// Blob returns the content of one Git blob object.
func Blob(repo, oid string) ([]byte, error) {
	return git(repo, "cat-file", "blob", oid)
}

// IsAncestor reports whether ancestor is reachable from descendant. A missing
// object or any Git failure other than "not an ancestor" is an error.
func IsAncestor(repo, ancestor, descendant string) (bool, error) {
	cmd := exec.Command("git", "-C", repo, "merge-base", "--is-ancestor", "--end-of-options", ancestor, descendant)
	cmd.Env = append(os.Environ(), "GIT_NO_LAZY_FETCH=1", "GIT_NO_REPLACE_OBJECTS=1", "GIT_TERMINAL_PROMPT=0")
	err := cmd.Run()
	var exit *exec.ExitError
	switch {
	case err == nil:
		return true, nil
	case errors.As(err, &exit) && exit.ExitCode() == 1:
		return false, nil
	default:
		return false, fmt.Errorf("git merge-base in %q: %w", repo, err)
	}
}

// LoadPolicy reads a reviewed policy from a local file, from a regular file in
// a frozen commit of repo, or from both (requiring byte-for-byte equality).
// It never reads an uncommitted file from the target worktree.
func LoadPolicy(repo, file, gitPath, gitRef string) ([]byte, PolicySource, error) {
	if gitRef != "" && gitPath == "" {
		return nil, PolicySource{}, errors.New("--policy-ref requires --policy-path")
	}
	if file == "" && gitPath == "" {
		return nil, PolicySource{}, nil
	}
	var fileRaw []byte
	if file != "" {
		info, err := os.Stat(file)
		if err != nil || !info.Mode().IsRegular() || info.Size() > MaxPolicyBytes {
			return nil, PolicySource{}, errors.New("cannot read policy: not a bounded regular file")
		}
		fileRaw, err = os.ReadFile(file)
		if err != nil {
			return nil, PolicySource{}, fmt.Errorf("cannot read policy: %w", err)
		}
	}
	if gitPath == "" {
		return fileRaw, PolicySource{Source: "explicit-file"}, nil
	}
	if !fs.ValidPath(gitPath) || gitPath == "." || strings.ContainsAny(gitPath, "\\:\x00") {
		return nil, PolicySource{}, fmt.Errorf("invalid repository policy path %q", gitPath)
	}
	if gitRef == "" {
		gitRef = "HEAD"
	}
	commit, err := Resolve(repo, gitRef)
	if err != nil {
		return nil, PolicySource{}, err
	}
	entry, err := git(repo, "ls-tree", "-z", "--full-tree", commit, "--", gitPath)
	if err != nil {
		return nil, PolicySource{}, err
	}
	header, name, ok := strings.Cut(strings.TrimSuffix(string(entry), "\x00"), "\t")
	fields := strings.Fields(header)
	if !ok || name != gitPath || len(fields) != 3 || fields[1] != "blob" || (fields[0] != "100644" && fields[0] != "100755") {
		return nil, PolicySource{}, fmt.Errorf("policy %s must be a regular file in commit %s", gitPath, commit)
	}
	size, err := git(repo, "cat-file", "-s", fields[2])
	if err != nil || len(bytes.TrimSpace(size)) == 0 || len(bytes.TrimSpace(size)) > 8 {
		return nil, PolicySource{}, errors.New("policy blob too large or unreadable")
	}
	var n int64
	if _, err := fmt.Sscan(string(size), &n); err != nil || n > MaxPolicyBytes {
		return nil, PolicySource{}, errors.New("policy blob too large or unreadable")
	}
	blobRaw, err := Blob(repo, fields[2])
	if err != nil {
		return nil, PolicySource{}, err
	}
	meta := PolicySource{Source: "git:" + commit + ":" + gitPath, Commit: commit, Path: gitPath, Blob: fields[2]}
	if file != "" {
		if !bytes.Equal(fileRaw, blobRaw) {
			return nil, PolicySource{}, fmt.Errorf("policy file differs from committed policy %s in %s", gitPath, commit)
		}
		meta.Source = "explicit-file+" + meta.Source
	}
	return blobRaw, meta, nil
}
