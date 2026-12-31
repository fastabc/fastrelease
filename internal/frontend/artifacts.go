package frontend

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"reflect"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

type Artifact struct {
	Commit            string            `json:"source_commit"`
	PolicySHA256      string            `json:"policy_sha256"`
	Name              string            `json:"package"`
	Version           string            `json:"version"`
	Kind              string            `json:"kind"`
	SHA256            string            `json:"sha256"`
	Integrity         string            `json:"npm_integrity,omitempty"`
	ExpectedIntegrity string            `json:"expected_integrity,omitempty"`
	IntegrityMatched  bool              `json:"integrity_matched,omitempty"`
	FileCount         int               `json:"file_count"`
	Files             map[string]string `json:"file_sha256,omitempty"`
	HostAPI           int               `json:"host_api,omitempty"`
	ReactMajor        int               `json:"react_major,omitempty"`
	Scope             string            `json:"evidence_scope"`
}

func target(repo, ref, policy, name, kind string) (project, manifest, Artifact, error) {
	p, e := load(repo, ref, policy)
	m := p.byName[name]
	a := Artifact{Commit: p.Commit, PolicySHA256: p.PolicySHA256, Name: name, Version: m.Version, Kind: kind, Scope: "local structural checks only; no build provenance, host execution, installation or registry verification"}
	if e == nil && (m.Name == "" || p.rules[p.dirs[name]].Role != "npm") {
		e = fmt.Errorf("not an explicit npm candidate: %s", name)
	}
	return p, m, a, e
}

const maxPacked = 64 << 20
const maxExpanded = 128 << 20

func unzip(raw []byte, limit int) ([]byte, error) {
	r := bytes.NewReader(raw)
	z, e := gzip.NewReader(r)
	if e != nil {
		return nil, e
	}
	defer z.Close()
	z.Multistream(false)
	b, e := io.ReadAll(io.LimitReader(z, int64(limit)+1))
	if e != nil {
		return nil, e
	}
	if len(b) > limit || r.Len() != 0 {
		return nil, fmt.Errorf("oversized, trailing or concatenated gzip data")
	}
	return b, nil
}

// Tarball validates the archive itself, never a workspace link or unpacked dist.
func Tarball(repo, ref, policyFile, name, filename string) (Artifact, error) {
	p, m, a, e := target(repo, ref, policyFile, name, "npm_tarball")
	if e != nil {
		return a, e
	}
	raw, e := regular(filename, maxPacked)
	if e != nil {
		return a, e
	}
	a.SHA256 = fmt.Sprintf("%x", sha256.Sum256(raw))
	h512 := sha512.Sum512(raw)
	a.Integrity = "sha512-" + base64.StdEncoding.EncodeToString(h512[:])
	data, e := unzip(raw, maxExpanded)
	if e != nil {
		return a, e
	}
	r := bytes.NewReader(data)
	tr := tar.NewReader(r)
	files := map[string]int64{}
	seen := map[string]bool{}
	var packed manifest
	for {
		h, e := tr.Next()
		if e == io.EOF {
			break
		}
		if e != nil {
			return a, e
		}
		n := strings.TrimSuffix(h.Name, "/")
		if n != "package" && !strings.HasPrefix(n, "package/") || !safe(n) || seen[n] || len(seen) >= 8192 {
			return a, fmt.Errorf("invalid/duplicate archive member or too many files")
		}
		seen[n] = true
		if h.Typeflag == tar.TypeDir {
			continue
		}
		if n == "package" || h.Typeflag != tar.TypeReg && h.Typeflag != tar.TypeRegA {
			return a, fmt.Errorf("non-regular archive member %q", n)
		}
		n = strings.TrimPrefix(n, "package/")
		files[n] = h.Size
		if n == "package.json" {
			if h.Size > 2<<20 {
				return a, fmt.Errorf("oversized package manifest")
			}
			b, e := io.ReadAll(tr)
			if e != nil {
				return a, e
			}
			if e = decode(b, &packed, false); e != nil {
				return a, e
			}
		}
	}
	if len(bytes.Trim(data[len(data)-r.Len():], "\x00")) != 0 {
		return a, fmt.Errorf("unexpected trailing tar content")
	}
	a.FileCount = len(files)
	if packed.Name != m.Name || packed.Version != m.Version || packed.Private || packed.Type != m.Type || packed.Main != m.Main || packed.Module != m.Module || packed.Types != m.Types || packed.Typings != m.Typings || packed.Style != m.Style || !reflect.DeepEqual(packed.Files, m.Files) {
		return a, fmt.Errorf("packed manifest identity or public surface differs from source")
	}
	var exp any
	if len(packed.Exports) > 0 {
		if e = json.Unmarshal(packed.Exports, &exp); e != nil {
			return a, e
		}
	}
	// Conditional exports are tried in insertion order by Node; comparing maps
	// would silently approve swapping "default" and a more specific condition.
	var sourceOrder, packedOrder bytes.Buffer
	if len(m.Exports) != 0 {
		if e = json.Compact(&sourceOrder, m.Exports); e != nil {
			return a, e
		}
	}
	if len(packed.Exports) != 0 {
		if e = json.Compact(&packedOrder, packed.Exports); e != nil {
			return a, e
		}
	}
	if !bytes.Equal(sourceOrder.Bytes(), packedOrder.Bytes()) {
		return a, fmt.Errorf("packed exports differ from source")
	}
	for i, g := range m.groups() {
		actual := packed.groups()[i]
		if len(actual) != len(g) {
			return a, fmt.Errorf("packed %s dependencies differ", kinds[i])
		}
		for dep, s := range g {
			v, ok := actual[dep]
			if !ok || !publicSpec(v) {
				return a, fmt.Errorf("%s: unsupported non-registry %s dependency", dep, kinds[i])
			}
			if s != v {
				peer := p.byName[dep]
				if peer.Name == "" || packedSpec(s, peer.Version) != v {
					return a, fmt.Errorf("unexpected packed %s dependency rewrite: %s", kinds[i], dep)
				}
			}
		}
	}
	// Validate conditional and subpath exports against archive files, not just a
	// manifest filename. Null explicitly blocks a subpath; wildcard semantics are
	// intentionally unsupported until a consumer needs them.
	found := 0
	check := func(target string, export bool) error {
		if export && !strings.HasPrefix(target, "./") {
			return fmt.Errorf("non-relative export %q", target)
		}
		n := strings.TrimPrefix(target, "./")
		if !safe(n) || strings.ContainsAny(n, "*?") || files[n] <= 0 {
			return fmt.Errorf("missing or unsupported packed target %q", target)
		}
		found++
		return nil
	}
	var visit func(any) error
	visit = func(x any) error {
		switch t := x.(type) {
		case nil:
			return nil
		case string:
			return check(t, true)
		case map[string]any:
			for _, v := range t {
				if e := visit(v); e != nil {
					return e
				}
			}
		case []any:
			for _, v := range t {
				if e := visit(v); e != nil {
					return e
				}
			}
		default:
			return fmt.Errorf("invalid export target")
		}
		return nil
	}
	if e = visit(exp); e != nil {
		return a, e
	}
	for _, v := range []string{m.Main, m.Module, m.Types, m.Typings, m.Style} {
		if v != "" {
			if e = check(v, false); e != nil {
				return a, e
			}
		}
	}
	if found == 0 {
		return a, fmt.Errorf("expected an explicitly verified package entry point")
	}
	declared := map[string]bool{}
	for _, f := range m.Files {
		prefix := strings.TrimSuffix(strings.TrimPrefix(f, "./"), "/")
		if !safe(prefix) || strings.ContainsAny(prefix, "*?[]!") {
			return a, fmt.Errorf("unsupported files selector %q", f)
		}
		ok := false
		for n := range files {
			if n == prefix || strings.HasPrefix(n, prefix+"/") {
				ok = true
				declared[n] = true
			}
		}
		if !ok {
			return a, fmt.Errorf("declared package file or directory missing: %s", f)
		}
	}
	if len(m.Files) > 0 {
		// npm always includes package metadata and top-level documentation even
		// when excluded by "files". A stray undeclared sibling is not ignored.
		for n := range files {
			if declared[n] || n == "package.json" {
				continue
			}
			lower := strings.ToLower(n)
			base := strings.SplitN(lower, ".", 2)[0]
			if !strings.Contains(n, "/") && (base == "readme" || base == "license" || base == "licence" || base == "copying") {
				continue
			}
			return a, fmt.Errorf("unexpected file outside packed files allowlist: %s", n)
		}
	}
	return a, nil
}

// Workspace rewrites must preserve the requested range. Simply checking that a
// replacement includes today's version would accept a widening to "*".
func packedSpec(spec, version string) string {
	if strings.HasPrefix(spec, "file:") || strings.HasPrefix(spec, "link:") {
		return version
	}
	rest, ok := strings.CutPrefix(spec, "workspace:")
	if !ok {
		return spec
	}
	switch rest {
	case "*":
		return version
	case "^", "~":
		return rest + version
	default:
		return rest
	}
}

// Whitelist a conservative registry-only subset; URLs, aliases, git, local
// paths and unfamiliar syntax stop the check instead of leaking local specs.
var comparator = regexp.MustCompile(`^(\^|~|>=|<=|>|<|=)?(0|[1-9][0-9]*)(\.(0|[1-9][0-9]*)){0,2}(-[0-9A-Za-z.-]+)?(\+[0-9A-Za-z.-]+)?$`)

func publicSpec(v string) bool {
	if v == "*" {
		return true
	}
	if strings.TrimSpace(v) != v || v == "" {
		return false
	}
	for _, alt := range strings.Split(v, "||") {
		parts := strings.Fields(alt)
		if len(parts) == 0 {
			return false
		}
		for _, part := range parts {
			if !comparator.MatchString(part) {
				return false
			}
		}
	}
	return true
}

var staticImport = regexp.MustCompile("\\b(?:from\\s*|import\\s*\\(\\s*|import\\s*)[\x22\x27\x60]([^\x22\x27\x60\\s]+)[\x22\x27\x60]")
var apiCheck = regexp.MustCompile(`\.contract\.apiVersion\s*!==\s*([0-9]+)\b`)
var reactCheck = regexp.MustCompile(`\.contract\.reactMajor\s*!==\s*([0-9]+)\b`)

func Dynamic(repo, ref, policyFile, name, directory string) (Artifact, error) {
	p, _, a, e := target(repo, ref, policyFile, name, "dynamic_assets")
	if e != nil {
		return a, e
	}
	rule := p.rules[p.dirs[name]].Dynamic
	if rule == nil {
		return a, fmt.Errorf("dynamic artifact role is not declared")
	}
	st, e := os.Lstat(directory)
	if e != nil {
		return a, e
	}
	if !st.IsDir() {
		return a, fmt.Errorf("expected real artifact directory")
	}
	root, e := os.OpenRoot(directory)
	if e != nil {
		return a, e
	}
	defer root.Close()
	a.Files = map[string]string{}
	references := map[string][]string{}
	apis := map[string]int{}
	reacts := map[string]int{}
	shared := map[string]bool{}
	identified := map[string]bool{}
	var packed, expanded int64
	idPattern := regexp.MustCompile("\\bmoduleId\\s*:\\s*[\x22\x27\x60]" + regexp.QuoteMeta(rule.ID) + "[\x22\x27\x60]")
	e = fs.WalkDir(root.FS(), ".", func(n string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		if !safe(n) || !d.Type().IsRegular() || !strings.HasSuffix(n, ".gz") || len(a.Files) >= 4096 {
			return fmt.Errorf("unexpected dynamic artifact %q", n)
		}
		f, err := root.Open(n)
		if err != nil {
			return err
		}
		defer f.Close()
		raw, err := io.ReadAll(io.LimitReader(f, 8<<20+1))
		if err != nil {
			return err
		}
		packed += int64(len(raw))
		if len(raw) > 8<<20 || packed > maxPacked {
			return fmt.Errorf("dynamic assets exceed compressed budget")
		}
		b, err := unzip(raw, 16<<20)
		if err != nil {
			return fmt.Errorf("%s: %w", n, err)
		}
		expanded += int64(len(b))
		if len(b) == 0 || expanded > maxExpanded {
			return fmt.Errorf("empty or oversized dynamic assets")
		}
		a.Files[n] = fmt.Sprintf("%x", sha256.Sum256(raw))
		if !strings.HasSuffix(n, ".js.gz") {
			return nil
		}
		if bytes.Contains(b, []byte("SECRET_INTERNALS_DO_NOT_USE_OR_YOU_WILL_BE_FIRED")) || bytes.Contains(b, []byte("__CLIENT_INTERNALS_DO_NOT_USE_OR_WARN_USERS_THEY_CANNOT_UPGRADE")) {
			return fmt.Errorf("%s: bundled private React internals", n)
		}
		for _, m := range staticImport.FindAllSubmatch(b, -1) {
			v := string(m[1])
			if !strings.HasPrefix(v, "./") && !strings.HasPrefix(v, "../") {
				return fmt.Errorf("%s: unexpected bare or external import", n)
			}
			dest := path.Join(path.Dir(n), v) + ".gz"
			if !safe(dest) || strings.ContainsAny(v, "\\:?#$") {
				return fmt.Errorf("%s: unsupported dynamic reference", n)
			}
			references[n] = append(references[n], dest)
		}
		shared[n] = bytes.Contains(b, []byte("__FASTUI_SHARED__"))
		identified[n] = idPattern.Match(b)
		for _, c := range []struct {
			re     *regexp.Regexp
			byFile map[string]int
			want   int
		}{{apiCheck, apis, rule.HostAPI}, {reactCheck, reacts, rule.ReactMajor}} {
			for _, m := range c.re.FindAllSubmatch(b, -1) {
				v, err := strconv.Atoi(string(m[1]))
				if err != nil || v != c.want {
					return fmt.Errorf("%s: shared host guard mismatch", n)
				}
				c.byFile[n] = v
			}
		}
		return nil
	})
	if e != nil {
		return a, e
	}
	for from, refs := range references {
		for _, to := range refs {
			if _, ok := a.Files[to]; !ok {
				return a, fmt.Errorf("%s: missing imported asset %s", from, to)
			}
		}
	}
	for _, entry := range rule.Entries {
		if a.Files[entry] == "" {
			return a, fmt.Errorf("missing plugin entry %s", entry)
		}
		visit := []string{entry}
		seen := map[string]bool{}
		hasShared, hasAPI, hasReact, hasID := false, false, false, false
		for len(visit) > 0 {
			n := visit[0]
			visit = visit[1:]
			if seen[n] {
				continue
			}
			seen[n] = true
			hasShared = hasShared || shared[n]
			hasAPI = hasAPI || apis[n] > 0
			hasReact = hasReact || reacts[n] > 0
			hasID = hasID || identified[n]
			visit = append(visit, references[n]...)
		}
		if !hasShared || !hasAPI || !hasReact || !hasID {
			return a, fmt.Errorf("%s: missing reachable module identity or shared host guards", entry)
		}
	}
	names := make([]string, 0, len(a.Files))
	for n := range a.Files {
		names = append(names, n)
	}
	sort.Strings(names)
	h := sha256.New()
	for _, n := range names {
		fmt.Fprintf(h, "%s\x00%s\n", n, a.Files[n])
	}
	a.SHA256 = fmt.Sprintf("%x", h.Sum(nil))
	a.FileCount = len(names)
	a.HostAPI = rule.HostAPI
	a.ReactMajor = rule.ReactMajor
	return a, nil
}
