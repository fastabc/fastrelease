package releasecontrol

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path"
	"regexp"
	"strings"
	"time"

	"golang.org/x/mod/semver"
)

var aliasName = regexp.MustCompile("^[a-zA-Z0-9][a-zA-Z0-9.-]*$")

// Read only a conservative declarative ssh_config subset. Never run ssh -G:
// Match exec and includes in an SSH config are not commands to execute here.
// Only the actual readback transport (canonical public HTTPS) is authorized.
func githubAlias(filename, name string) bool {
	if filename == "" || !aliasName.MatchString(name) {
		return false
	}
	raw, err := smallFile(filename, 1<<20)
	if err != nil {
		return false
	}
	active := true
	resolved := ""
	for _, line := range strings.Split(string(raw), "\n") {
		line, _, _ = strings.Cut(line, "#")
		f := strings.Fields(strings.TrimSpace(line))
		if len(f) == 0 {
			continue
		}
		if strings.Contains(f[0], "=") {
			a, b, _ := strings.Cut(f[0], "=")
			f = append([]string{a, b}, f[1:]...)
		}
		if len(f) < 2 {
			return false
		}
		switch strings.ToLower(f[0]) {
		case "match", "include", "canonicalizehostname":
			return false
		case "host":
			active = false
			veto := false
			for _, pat := range f[1:] {
				p, neg := strings.CutPrefix(pat, "!")
				m, e := path.Match(strings.ToLower(p), strings.ToLower(name))
				if e != nil {
					return false
				}
				if m {
					if neg {
						veto = true
					} else {
						active = true
					}
				}
			}
			active = active && !veto
		case "hostname":
			if active && resolved == "" {
				if len(f) != 2 {
					return false
				}
				resolved = strings.ToLower(f[1])
			}
		}
	}
	return resolved == "github.com"
}
func aliasIdentity(v, config string) string {
	if s := identity(v); s != "" {
		return s
	}
	v = strings.TrimSuffix(v, ".git")
	var host, slug string
	if p, ok := strings.CutPrefix(v, "ssh://git@"); ok {
		host, slug, _ = strings.Cut(p, "/")
	} else if p, ok := strings.CutPrefix(v, "git@"); ok {
		host, slug, _ = strings.Cut(p, ":")
	}
	if !slugRE.MatchString(slug) || !githubAlias(config, host) {
		return ""
	}
	return strings.ToLower(slug)
}
func smallFile(name string, limit int64) ([]byte, error) {
	info, e := os.Stat(name)
	if e != nil || !info.Mode().IsRegular() || info.Size() > limit {
		return nil, errors.New("invalid or unavailable regular file")
	}
	f, e := os.Open(name)
	if e != nil {
		return nil, e
	}
	defer f.Close()
	b, e := io.ReadAll(io.LimitReader(f, limit+1))
	if e != nil || int64(len(b)) > limit {
		return nil, errors.New("file exceeds limit")
	}
	return b, nil
}

type releaseInfo struct {
	Name       *string `json:"name"`
	Tag        *string `json:"tag_name"`
	Prerelease *bool   `json:"prerelease"`
	Draft      *bool   `json:"draft"`
	Body       *string `json:"body"`
}

func checkRelease(client *http.Client, url, tag, title, version, digest string) string {
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	req, e := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if e != nil {
		return "unknown"
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	resp, e := client.Do(req)
	if e != nil {
		return "unknown"
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return "no_public_release_visible"
	}
	if resp.StatusCode != 200 {
		return "unknown"
	}
	body, e := io.ReadAll(io.LimitReader(resp.Body, (2<<20)+1))
	if e != nil || len(body) > 2<<20 {
		return "unknown"
	}
	var info releaseInfo
	dec := json.NewDecoder(bytes.NewReader(body))
	if dec.Decode(&info) != nil || dec.Decode(new(any)) != io.EOF || info.Tag == nil || info.Name == nil || info.Prerelease == nil || info.Draft == nil || info.Body == nil {
		return "unknown"
	}
	if *info.Tag != tag || *info.Name != title || *info.Prerelease != (semver.Prerelease(version) != "") || *info.Draft {
		return "metadata_conflict"
	}
	if digest == "" {
		return "metadata_matches_notes_not_verified"
	}
	if fmt.Sprintf("%x", sha256.Sum256([]byte(*info.Body))) != digest {
		return "notes_conflict"
	}
	return "metadata_and_notes_match"
}
