package quality

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"regexp"
	"strings"
	"unicode"

	"golang.org/x/mod/module"
)

type policyData struct {
	Profiles                 map[string]profile  `json:"profiles"`
	RequiredTests            map[string][]string `json:"required_tests"`
	InternalImportExceptions []importException   `json:"internal_import_exceptions,omitempty"`
}

// importException names an exact cross-module import. A reason describes the
// intentional package ownership boundary and is part of the reviewed policy.
type importException struct {
	From    string `json:"from"`
	Package string `json:"package"`
	Reason  string `json:"reason"`
}

type importExceptionKey struct{ From, Package string }

func (e importException) key() importExceptionKey { return importExceptionKey{e.From, e.Package} }

type profile struct {
	Module               string   `json:"module"`
	Packages             []string `json:"packages"`
	Goos                 string   `json:"goos"`
	Goarch               string   `json:"goarch"`
	Cgo                  *bool    `json:"cgo"`
	Tags                 []string `json:"tags,omitempty"`
	Tests                bool     `json:"tests,omitempty"`
	AllowPackages        []string `json:"allow_packages,omitempty"`
	AllowPackagePrefixes []string `json:"allow_package_prefixes,omitempty"`
	DenyPackagePrefixes  []string `json:"deny_package_prefixes,omitempty"`
	AllowModules         []string `json:"allow_modules,omitempty"`
	AllowModulePrefixes  []string `json:"allow_module_prefixes,omitempty"`
	RequirePackages      []string `json:"require_packages,omitempty"`
}

func parse(raw []byte) (policyData, error) {
	var q policyData
	d := json.NewDecoder(bytes.NewReader(raw))
	if err := walk(d, false); err != nil {
		return q, err
	}
	if _, e := d.Token(); e != io.EOF {
		return q, errors.New("trailing policy data")
	}
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(raw, &doc); err != nil {
		return q, err
	}
	b, ok := doc["quality"]
	if !ok {
		return q, nil
	}
	d = json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if err := d.Decode(&q); err != nil {
		return q, fmt.Errorf("quality: %w", err)
	}
	for k, p := range q.Profiles {
		if !id.MatchString(k) {
			return q, fmt.Errorf("invalid profile %q", k)
		}
		if err := p.validate(); err != nil {
			return q, fmt.Errorf("profile %s: %w", k, err)
		}
	}
	for k, names := range q.RequiredTests {
		if !id.MatchString(k) || len(names) == 0 {
			return q, fmt.Errorf("invalid required test profile %q", k)
		}
		if err := each(names, func(n string) bool {
			pkg, name, ok := strings.Cut(n, ":")
			return ok && module.CheckImportPath(pkg) == nil && name != "" && !strings.ContainsAny(name, ":\x00\r\n\t ")
		}); err != nil {
			return q, err
		}
	}
	seen := map[importExceptionKey]bool{}
	for _, e := range q.InternalImportExceptions {
		_, internal := internalParent(e.Package)
		if !fs.ValidPath(e.From) || strings.ContainsAny(e.From, ":\\*?[]") || strings.Contains(e.From, "...") ||
			module.CheckImportPath(e.Package) != nil || strings.Contains(e.Package, "...") || !internal ||
			strings.TrimSpace(e.Reason) == "" || strings.ContainsFunc(e.Reason, unicode.IsControl) || seen[e.key()] {
			return q, fmt.Errorf("invalid or duplicate internal import exception: %s -> %s", e.From, e.Package)
		}
		seen[e.key()] = true
	}
	return q, nil
}

// Walk raw JSON first: encoding/json otherwise accepts repeated keys and
// case-insensitive field aliases. Quality keys and named profiles are lowercase.
func walk(d *json.Decoder, quality bool) error {
	t, err := d.Token()
	if err != nil {
		return err
	}
	if t == nil && quality {
		return errors.New("null quality policy field")
	}
	if t != json.Delim('{') && t != json.Delim('[') {
		return nil
	}
	seen := map[string]bool{}
	for d.More() {
		child := quality
		if t == json.Delim('{') {
			tok, e := d.Token()
			if e != nil {
				return e
			}
			k := tok.(string)
			if seen[k] {
				return fmt.Errorf("duplicate policy key %q", k)
			}
			seen[k] = true
			// Quality profile identifiers are deliberately canonical, just like field names.
			if (quality || strings.EqualFold(k, "quality")) && k != strings.ToLower(k) {
				return fmt.Errorf("noncanonical quality key %q", k)
			}
			child = quality || k == "quality"
		}
		if err := walk(d, child); err != nil {
			return err
		}
	}
	_, err = d.Token()
	return err
}

var id = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]*$`)
var targetID = regexp.MustCompile(`^[a-z0-9]+$`)
var tag = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.]*$`)

func each(list []string, ok func(string) bool) error {
	seen := map[string]bool{}
	for _, s := range list {
		if seen[s] || !ok(s) {
			return fmt.Errorf("invalid or duplicate quality policy value %q", s)
		}
		seen[s] = true
	}
	return nil
}
func (p profile) validate() error {
	if !fs.ValidPath(p.Module) || strings.ContainsAny(p.Module, ":\\") || !targetID.MatchString(p.Goos) || !targetID.MatchString(p.Goarch) || p.Cgo == nil || len(p.Packages) == 0 {
		return errors.New("explicit module, packages, goos, goarch and cgo required")
	}
	if err := each(p.Packages, func(s string) bool {
		if s == "." || s == "./..." {
			return true
		}
		name, ok := strings.CutPrefix(s, "./")
		name = strings.TrimSuffix(name, "/...")
		return ok && module.CheckImportPath(name) == nil && !strings.Contains(name, "...")
	}); err != nil {
		return err
	}
	if err := each(p.Tags, tag.MatchString); err != nil {
		return err
	}
	for _, list := range [][]string{p.AllowPackages, p.AllowPackagePrefixes, p.DenyPackagePrefixes, p.AllowModules, p.AllowModulePrefixes, p.RequirePackages} {
		if err := each(list, func(s string) bool { return module.CheckImportPath(s) == nil }); err != nil {
			return err
		}
	}
	return nil
}
