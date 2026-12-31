package releasedocs

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func gitTest(t *testing.T, repo string, args ...string) string {
	t.Helper()
	c := exec.Command("git", append([]string{"-C", repo}, args...)...)
	c.Env = append(os.Environ(), "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null", "GIT_AUTHOR_NAME=Test", "GIT_AUTHOR_EMAIL=test@example.org", "GIT_COMMITTER_NAME=Test", "GIT_COMMITTER_EMAIL=test@example.org")
	b, err := c.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v: %s", args, err, b)
	}
	return strings.TrimSpace(string(b))
}

func put(t *testing.T, repo, name, value string) {
	t.Helper()
	p := filepath.Join(repo, filepath.FromSlash(name))
	if err := os.MkdirAll(filepath.Dir(p), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(value), 0600); err != nil {
		t.Fatal(err)
	}
}

const fixturePolicy = `{"include":["."],"exclude":{"docs/archive/":"historical links"},"changelog":"CHANGELOG.md","version_refs":[{"path":"README.md","modules":["example.org/project"],"changelog_link":true,"ignore_refs":{"example.org/project@v0.1.0":"explicit historical example"}}],"github":"https://github.com/example/project","cli_dir":"cmd/project"}`

const changelog = "# Changelog\n\n## [Unreleased]\n\nFuture.\n\n## [v0.2.0] — 2026-01-01\n\n### SDK\n- [guide](docs/guide.md#section-1).\n- [root](/README.md#overview).\n- [encoded](<docs/a%20b.md#配置>).\n- [external](https://example.org/external).\n- `[literal](missing.md)`\n\n[ref]: ./docs/guide.md\n\n```markdown\n## [v0.2.0]\n### CLI\n[code](not-a-link.md)\n```\n\n#### API\nSDK-only info.\n\n### CLI\n- [installer](cmd/project/README.md).\n\n~~~sh\n### CLI\n~~~\n\n## v0.1.0\nHistorical text.\n"

const readme = "# Overview\n\nCurrent [v0.2.0](CHANGELOG.md#v020--2026-01-01).\n\n[ok](docs/guide.md#section) [dup](docs/guide.md#section-1) [HTML](docs/guide.md#custom-anchor) [root](/docs/a%20b.md#配置) [directory](docs) [paren](docs/a(b).md)\n[external](https://example.org/no.md) [ref]: inline\n\n`[ignored](missing.md)` and `` ` [ignored](no.md) ``\n\n```sh\ngo install example.org/project/cmd/tool@v0.2.0\ngo get example.org/project@v0.1.0\ngo get example.org/other@v0.1.0\n[ignored](fake.md)\n```\n"

func fixture(t *testing.T) (string, string) {
	t.Helper()
	repo := t.TempDir()
	gitTest(t, repo, "init", "-q")
	put(t, repo, "README.md", readme)
	put(t, repo, "CHANGELOG.md", changelog)
	put(t, repo, "docs/guide.md", "# Intro\n\n## Section\n\n## Section\n\n<a id=\"custom-anchor\"></a>\n")
	put(t, repo, "docs/a b.md", "# 配置\n")
	put(t, repo, "docs/a(b).md", "# Parentheses\n")
	put(t, repo, "docs/archive/old.md", "[missing](ignored.md)\n")
	put(t, repo, "cmd/project/README.md", "# CLI\n")
	put(t, repo, "policy.json", `{"module":"example.org/project","docs":`+fixturePolicy+`}`)
	gitTest(t, repo, "add", ".")
	gitTest(t, repo, "-c", "commit.gpgsign=false", "commit", "-qm", "fixture")
	return repo, gitTest(t, repo, "rev-parse", "HEAD")
}

func TestFrozenCheck(t *testing.T) {
	repo, sha := fixture(t)
	// Worktree changes intentionally contradict the frozen release snapshot.
	put(t, repo, "README.md", "[broken](never.md)\n")
	put(t, repo, "policy.json", "{}")
	var out bytes.Buffer
	if err := Run("docs", []string{"check", "--repo", repo, "--ref", sha, "--policy-path", "policy.json", "--version", "v0.2.0"}, &out, &out); err != nil {
		t.Fatalf("%v: %s", err, out.String())
	}
	var r checkReport
	if err := json.Unmarshal(out.Bytes(), &r); err != nil {
		t.Fatal(err)
	}
	if r.Commit != sha || r.Checked != 6 || len(r.Excluded) != 1 || r.External != 2 || len(r.Issues) != 0 {
		t.Fatalf("unexpected report: %+v", r)
	}
}

func TestBrokenLinksAndVersions(t *testing.T) {
	repo, _ := fixture(t)
	put(t, repo, "README.md", readme+"\n[missing](not-committed.md) [anchor](#nonexistent) [escape](../../file.md) [encoded escape](%2e%2e/file.md) [case](DOCS/guide.md) [wrong](docs/guide.md#Section) [symlink](link.md)\n\n```sh\ngo install example.org/project/cmd/tool@v0.1.0\n```\n")
	if err := os.Symlink("docs/guide.md", filepath.Join(repo, "link.md")); err != nil {
		t.Skipf("symlink unsupported: %v", err)
	}
	gitTest(t, repo, "add", ".")
	gitTest(t, repo, "-c", "commit.gpgsign=false", "commit", "-qm", "negative controls")
	put(t, repo, "not-committed.md", "# not tracked\n")
	var out bytes.Buffer
	err := Run("docs", []string{"check", "--repo", repo, "--policy-path", "policy.json", "--version", "v0.2.0"}, &out, &out)
	if err == nil {
		t.Fatal("accepted broken docs")
	}
	var r checkReport
	if err := json.Unmarshal(out.Bytes(), &r); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"not-committed.md", "nonexistent", "../../file.md", "%2e%2e/file.md", "DOCS/guide.md", "#Section", "link.md", "example.org/project/cmd/tool@v0.1.0"} {
		found := false
		for _, i := range r.Issues {
			if strings.Contains(i.Message, want) {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("missing diagnostic %s: %+v", want, r.Issues)
		}
	}
}

func TestNotes(t *testing.T) {
	repo, sha := fixture(t)
	put(t, repo, "CHANGELOG.md", "## [v0.2.0]\n\nDirty notes.\n")
	section, err := ChangelogSection(repo, sha, "CHANGELOG.md", "v0.2.0")
	if err != nil || !strings.HasPrefix(section, "## [v0.2.0] — 2026-01-01") || !strings.Contains(section, "SDK-only info.") || strings.Contains(section, "Historical text") {
		t.Fatalf("wrong frozen section: %q, %v", section, err)
	}
	for _, component := range []string{"sdk", "cli", "all"} {
		var out bytes.Buffer
		err := Run("notes", []string{"extract", "--repo", repo, "--policy-path", "policy.json", "--version", "v0.2.0", "--component", component, "--format", "json"}, &out, &out)
		if err != nil {
			t.Fatalf("%s: %v: %s", component, err, out.String())
		}
		var r noteReport
		if err := json.Unmarshal(out.Bytes(), &r); err != nil {
			t.Fatal(err)
		}
		if r.Commit != sha || strings.Contains(r.Notes, "Historical text") || strings.Contains(r.Notes, "Future.") {
			t.Fatalf("wrong section: %+v", r)
		}
		switch component {
		case "sdk":
			for _, want := range []string{
				"/blob/" + sha + "/docs/guide.md#section-1", "/blob/" + sha + "/README.md#overview", "/blob/" + sha + "/docs/a%20b.md#%E9%85%8D%E7%BD%AE", "https://example.org/external", "`[literal](missing.md)`", "[code](not-a-link.md)", "[ref]: https://github.com/example/project/blob/" + sha + "/docs/guide.md", "See also [v0.2.0 (CLI)]",
			} {
				if !strings.Contains(r.Notes, want) {
					t.Errorf("missing %q: %s", want, r.Notes)
				}
			}
			if r.Title != "v0.2.0" || r.Tag != "v0.2.0" || r.Latest || strings.Contains(r.Notes, "installer") {
				t.Fatalf("bad SDK notes: %+v", r)
			}
		case "cli":
			if r.Title != "v0.2.0 (CLI)" || r.Tag != "cmd/project/v0.2.0" || !r.Latest || !strings.Contains(r.Notes, "See also [v0.2.0]") || strings.Contains(r.Notes, "SDK-only") {
				t.Fatalf("bad CLI notes: %+v", r)
			}
		case "all":
			if !strings.Contains(r.Notes, "### SDK") || !strings.Contains(r.Notes, "### CLI") {
				t.Fatalf("bad all notes: %+v", r)
			}
		}
	}
}

func TestPolicyControls(t *testing.T) {
	for _, raw := range []string{
		`{"include":["."],"include":["docs/"]}`,
		`{"include":["."] ,"exclude":{".":"hide all"}}`,
		`{"include":["."],"exclude":{"docs/archive/":""}}`,
		`{"include":["../outside"]}`,
		`{"GitHub":"https://github.com/example/project"}`,
		`{"github":"https://github.com.evil.example/example/project"}`,
		`{"github":"https://user@github.com/example/project"}`,
		`{"cli_dir":"../cmd/project"}`,
		`{"changelog":"CHANGELOG.md","version_refs":[{"Path":"README.md","modules":["example.org/project"]}]}`,
		`{"include":["."],"version_refs":[{"path":"README.md","modules":["example.org/project"],"ignore_refs":{"example.org/thirdparty@v0.1.0":"wrong scope"}}]}`,
	} {
		if _, err := parsePolicy([]byte(raw)); err == nil {
			t.Errorf("accepted invalid policy %q", raw)
		}
	}
	if _, err := parsePolicy([]byte(fixturePolicy)); err != nil {
		t.Fatal(err)
	}
}

func TestMalformedNotes(t *testing.T) {
	for _, s := range []string{
		"## v0.2.0\n### SDK\n\n### CLI\nhello",
		"## v0.2.0\n### SDK\nhello",
		"## v0.2.0\n### SDK\nhello\n### SDK\nrepeat\n### CLI\nhello",
		"## v0.2.0\n### SDK\nhello\n### CLI\nhello\n## v0.2.0\nagain",
		"## Unreleased\n### SDK\nhello\n### CLI\nhello",
		"## v0.2.0\n### SDK\nhello\n### CLI\n~~~\nunterminated",
	} {
		lines, err := markdownLines(s)
		if err == nil {
			var section versionSection
			section, err = findVersion(lines, "v0.2.0")
			if err == nil {
				_, err = componentSections(lines, section)
			}
		}
		if err == nil {
			t.Errorf("accepted malformed notes: %s", s)
		}
	}
	for _, v := range []string{"Unreleased", "0.2.0", "v01.2.3", "v1.2.3-01", "v1.2.3-", "v1.2.3+metadata", "v1.2.3/other"} {
		if validVersion(v) {
			t.Errorf("accepted malformed version %s", v)
		}
	}
}
