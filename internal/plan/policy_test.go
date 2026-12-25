package plan

import (
	"strings"
	"testing"

	"github.com/fastabc/fastrelease/internal/inventory"
)

func TestPolicyRejectsAmbiguousOrIncompleteRules(t *testing.T) {
	for _, extra := range []string{
		`"module":"example.com/sdk"`, `"Module":"example.com/sdk"`,
		`"unknown":true`, `"root_requires":null`, `"root_requires":["bad path"]`,
		`"exact_dependencies":{"client":["wire","wire"]}`,
		`"forbid_dependencies":{"typo":["wire"]}`, `"exact_dependencies":{"wire":["unknown"]}`,
		`"forbid_requires":{"client":["example.org/module"],"client":[]}`,
		`"fixtures":{".":"a"}`, `"fixtures":{".":"../a","client":"b","wire":"c"}`,
		`"fixtures":{".":"a","client":"b","wire":"c","db":"d"}`,
	} {
		raw := strings.TrimSuffix(roles, "}") + "," + extra + "}"
		if _, err := parsePolicy([]byte(raw)); err == nil {
			t.Errorf("accepted %s", raw)
		}
	}
	raw := strings.Replace(roles, `"db":"test"`, `"db":"sdk","d\u0062":"test"`, 1)
	if _, err := parsePolicy([]byte(raw)); err == nil {
		t.Fatal("escaped duplicate role")
	}
}

func TestMajorVersionTags(t *testing.T) {
	const p = `{"module":"example.com/sdk/v2","roles":{".":"sdk","wire":"sdk"}}`
	s := inventory.Snapshot{Modules: []inventory.Module{
		{Dir: ".", Path: base + "/v2"},
		{Dir: "wire", Path: base + "/wire/v2"},
	}}
	result, err := Build(s, []byte(p), "v2.1.0-rc.1")
	if err != nil {
		t.Fatal(err)
	}
	if result.Layers[0][1].Tag != "wire/v2.1.0-rc.1" {
		t.Fatal(result)
	}
	if _, err := Build(s, []byte(p), "v1.2.3"); err == nil {
		t.Fatal("accepted wrong major")
	}
	s.Modules[1].Dir = "wire/v2"
	if _, err := Build(s, []byte(strings.Replace(p, "wire", "wire/v2", 1)), "v2.0.0"); err == nil {
		t.Fatal("accepted physical major subdirectory")
	}
}
