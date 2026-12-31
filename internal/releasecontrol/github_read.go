package releasecontrol

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"slices"
	"strings"
)

const maxGitHubResponse = 4 << 20

var errNotFound = errors.New("not publicly visible")

type githubGet func(context.Context, string, any) error

func readJSONResponse(b []byte, dst any) error {
	d := json.NewDecoder(bytes.NewReader(b))
	if err := d.Decode(dst); err != nil || d.Decode(new(any)) != io.EOF {
		return errors.New("invalid GitHub response")
	}
	return nil
}

func publicGet(client *http.Client) githubGet {
	return func(ctx context.Context, endpoint string, dst any) error {
		return readGitHubURL(ctx, client, "https://api.github.com/"+endpoint, dst)
	}
}

func readGitHubURL(ctx context.Context, client *http.Client, endpoint string, dst any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	resp, err := client.Do(req)
	if err != nil {
		return errors.New("GitHub readback unavailable")
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return errNotFound
	}
	if resp.StatusCode != http.StatusOK {
		return errors.New("GitHub readback unavailable")
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxGitHubResponse+1))
	if err != nil || len(b) > maxGitHubResponse {
		return errors.New("GitHub response exceeds bounds or cannot be read")
	}
	return readJSONResponse(b, dst)
}

type boundedResponse struct{ buf bytes.Buffer }

func (w *boundedResponse) Write(p []byte) (int, error) {
	if len(p) > maxGitHubResponse-w.buf.Len() {
		return 0, errors.New("GitHub response exceeds bounds")
	}
	return w.buf.Write(p)
}

// The authenticated provider is opt-in. It uses only GET requests to the
// fixed GitHub host and never executes target checkout scripts or exposes
// credentials to qualification children. An authenticated 404 is ambiguous.
func authenticatedGet(ctx context.Context, endpoint string, dst any) error {
	cmd := exec.CommandContext(ctx, "gh", "api", "--hostname", "github.com", "--method", "GET", endpoint)
	cmd.Env = append(os.Environ(), "GH_PROMPT_DISABLED=1")
	var w boundedResponse
	cmd.Stdout = &w
	if err := cmd.Run(); err != nil {
		return errors.New("authenticated GitHub readback unavailable")
	}
	return readJSONResponse(w.buf.Bytes(), dst)
}

type gitObject struct {
	Type string `json:"type"`
	SHA  string `json:"sha"`
}
type gitRef struct {
	Ref    string    `json:"ref"`
	Object gitObject `json:"object"`
}
type gitTag struct {
	SHA    string    `json:"sha"`
	Tag    string    `json:"tag"`
	Object gitObject `json:"object"`
}

func escapeTag(tag string) string {
	parts := strings.Split(tag, "/")
	for i, s := range parts {
		parts[i] = url.PathEscape(s)
	}
	return strings.Join(parts, "/")
}

// Read exact references using canonical repository identity and Git objects,
// not an SSH command taken from a checkout. A successful empty matching-refs
// response, not a possibly unauthorized 404, establishes absence.
func authenticatedRefs(ctx context.Context, get githubGet, slug string, tags []string) (map[string]observation, error) {
	if !slugRE.MatchString(slug) {
		return nil, errors.New("invalid repository identity")
	}
	base := "repos/" + slug
	var repo struct {
		ID   int64  `json:"id"`
		Name string `json:"full_name"`
	}
	if err := get(ctx, base, &repo); err != nil || repo.ID <= 0 || strings.ToLower(repo.Name) != slug {
		return nil, errors.New("authenticated repository identity unavailable")
	}
	m := map[string]observation{}
	for _, tag := range tags {
		if _, dup := m[tag]; dup {
			return nil, errors.New("duplicate expected remote tag")
		}
		endpoint := base + "/git/matching-refs/tags/" + escapeTag(tag)
		read := func() (observation, error) {
			var refs []gitRef
			if err := get(ctx, endpoint, &refs); err != nil || refs == nil {
				return observation{}, errors.New("authenticated refs unavailable")
			}
			o := observation{state: "absent"}
			for _, ref := range refs {
				if !strings.HasPrefix(ref.Ref, "refs/tags/"+tag) || !oidRE.MatchString(ref.Object.SHA) {
					return observation{}, errors.New("unexpected remote response")
				}
				if ref.Ref != "refs/tags/"+tag {
					continue
				}
				if o.state != "absent" {
					return observation{}, errors.New("duplicate exact remote ref")
				}
				o = observation{state: "unpeeled", object: ref.Object.SHA}
				if ref.Object.Type == "tag" {
					var v gitTag
					if err := get(ctx, base+"/git/tags/"+o.object, &v); err != nil || v.SHA != o.object || v.Tag != tag || !oidRE.MatchString(v.Object.SHA) {
						return observation{}, errors.New("invalid annotated tag")
					}
					if v.Object.Type == "commit" {
						o.state, o.commit = "present", v.Object.SHA
					}
				}
			}
			return o, nil
		}
		first, err := read()
		if err != nil {
			return nil, err
		}
		second, err := read()
		if err != nil || second != first {
			return nil, fmt.Errorf("remote tag changed during readback")
		}
		m[tag] = first
	}
	return m, nil
}

func sameRelease(a, b releaseInfo) bool {
	// Compare the full reviewed metadata, including ID and body. JSON literals
	// compare values rather than pointer addresses and preserve missing fields.
	x, _ := json.Marshal(a)
	y, _ := json.Marshal(b)
	return slices.Equal(x, y)
}
