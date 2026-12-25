package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestInvalidDevelopmentGraphBlocksUnrelatedTarget(t *testing.T) {
	p := makeProject(t)
	const header = "module example.org/lib/adapter\ngo 1.25.0\n"
	const placeholder = "require example.org/lib v0.0.0\n"
	for _, tc := range []struct{ name, manifest, reason string }{
		{"identity", "module example.org/other/adapter\ngo 1.25.0\n", "module path"},
		{"duplicate", "module example.org/lib\ngo 1.25.0\n", "duplicate"},
		{"missing", header + "require example.org/lib/unknown v1.0.0\n", "unknown"},
		{"test edge", header + "require example.org/lib/integration v1.0.0\n", "test"},
		{"cycle", header + "require example.org/lib/adapter v1.0.0\n", "cycle"},
		{"floor", strings.Replace(header, "1.25", "1.24", 1) + "require example.org/lib v0.2.0\n", "floor"},
		{"toolchain", header + "toolchain go1.26.1\n", "toolchain"},
		{"exclude", header + "exclude example.org/a v1.0.0\n", "exclude"},
		{"missing replacement", header + placeholder, "placeholder"},
		{"wrong directory", header + placeholder + "replace example.org/lib => ../other\n", "replace"},
		{"absolute", header + placeholder + "replace example.org/lib => /secret/path\n", "replace"},
		{"external", header + "replace example.org/other => ..\n", "replace"},
		{"versioned", header + placeholder + "replace example.org/lib v0.0.0 => ..\n", "replace"},
		{"repeated", header + "replace example.org/lib => ..\nreplace example.org/lib => ..\n", "replace"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p.write("adapter/go.mod", tc.manifest)
			p.snapshot()
			p.invoke(tc.reason, "check", "--strict", "--version", "v0.2.0", "--target", ".")
		})
	}
}

func TestStrictUpstreamAndExternalPins(t *testing.T) {
	p := makeProject(t)
	p.write("adapter/go.mod", "module example.org/lib/adapter\ngo 1.25.0\nrequire example.org/lib v1.0.0\n")
	for _, pin := range []string{"v0.0.0", "v0.0.0+incompatible", "v1.2", "v1.2.3+local", "v0.1.0-testrelease.g123", "v0.1.0-dryrun", "v0.1.0-api-check", "v0.0.0-20201201120000-123456789abc", "v2.0.0+incompatible"} {
		rootMod := "module example.org/lib\ngo 1.25.0\nrequire example.org/lib2 " + pin + "\n"
		p.write("go.mod", rootMod)
		p.write("adapter/go.sum", modSumLines("example.org/lib", "v1.0.0", rootMod))
		p.snapshot()
		reason := "invalid pin"
		if strings.HasSuffix(pin, "abc") || pin == "v2.0.0+incompatible" {
			reason = ""
		}
		p.invoke(reason, "check", "--strict", "--version", "v1.0.0", "--target", "adapter")
	}
}

// Synthetic staged SDK policy covering root, transitive and external
// dependency rules. Real project policies stay on the local machine.
const boundaryPolicy = `{
  "module": "example.org/stack",
  "roles": {".": "sdk", "api/wire": "sdk", "coord/cache": "sdk", "sdk/client": "sdk",
    "pdp/server": "sdk", "store/sql": "sdk", "store/sql/internal/itest": "test"},
  "fixtures": {".": "tools/testdata/root_test.go", "api/wire": "tools/testdata/wire_test.go",
    "coord/cache": "tools/testdata/cache_test.go", "sdk/client": "tools/testdata/client_test.go",
    "pdp/server": "tools/testdata/server_test.go", "store/sql": "tools/testdata/sql_test.go"},
  "root_requires": ["example.org/kit"],
  "exact_dependencies": {"api/wire": [], "sdk/client": ["api/wire"]},
  "forbid_dependencies": {"pdp/server": ["sdk/client"]},
  "forbid_requires": {"store/sql": ["example.org/driver/mysql", "example.org/driver/postgres"]}
}`

func TestPolicyBoundaries(t *testing.T) {
	data := []byte(boundaryPolicy)
	var policy struct {
		Module          string
		Roles, Fixtures map[string]string
	}
	if err := json.Unmarshal(data, &policy); err != nil {
		t.Fatal(err)
	}
	p := makeProject(t)
	p.dir = t.TempDir()
	p.git("init", "-q")
	if err := os.WriteFile(p.policy, data, 0644); err != nil {
		t.Fatal(err)
	}
	for _, f := range policy.Fixtures {
		p.write(f, "package sample\n")
	}
	const wire = "api/wire"
	const client = "sdk/client"
	const server = "pdp/server"
	const kit = "require example.org/kit v0.2.0\n"
	dep := func(dir string) string {
		return "require " + filepath.ToSlash(filepath.Join(policy.Module, dir)) + " v0.2.0\n"
	}
	good := map[string]string{".": kit, client: dep(wire), server: dep(wire) + dep("."), "coord/cache": dep(client)}
	modContent := func(dir, extra string) string {
		return "module " + filepath.ToSlash(filepath.Join(policy.Module, dir)) + "\ngo 1.25.0\n" + extra
	}
	write := func(dir, extra string) {
		p.write(filepath.Join(dir, "go.mod"), modContent(dir, extra))
	}
	for d := range policy.Roles {
		write(d, good[d])
	}
	sumOf := func(dir string) string {
		return modSumLines(filepath.ToSlash(filepath.Join(policy.Module, dir)), "v0.2.0", modContent(dir, good[dir]))
	}
	p.write(filepath.Join(client, "go.sum"), sumOf(wire))
	p.write(filepath.Join(server, "go.sum"), sumOf(wire)+sumOf("."))
	p.write(filepath.Join("coord/cache", "go.sum"), sumOf(client))
	p.snapshot()
	p.invoke("", "check", "--strict", "--version", "v0.2.0")
	for _, tc := range []struct{ dir, requires, reason string }{
		{".", "", "root_requires"},
		{".", kit + "require example.org/db v1.0.0\n", "root_requires"},
		{".", "require example.org/kit v0.0.0\n", "root_requires"},
		{"coord/cache", "require example.org/kit v0.1.0\n", "differs from root"},
		{wire, dep("."), "exact_dependencies"},
		{client, dep(wire) + dep("."), "exact_dependencies"},
		{client, "", "exact_dependencies"},
		{server, dep("coord/cache"), "forbid_dependencies"},
		{"store/sql", "require example.org/driver/mysql v1.0.0 // indirect\n", "forbid_requires"},
	} {
		write(tc.dir, tc.requires)
		p.snapshot()
		p.invoke(tc.reason, "check", "--target", ".")
		write(tc.dir, good[tc.dir])
	}
}
