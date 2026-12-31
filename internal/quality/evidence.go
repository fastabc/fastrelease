package quality

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
)

type testID struct{ pkg, name string }

// assertTests counts only ordered run+pass events in the correct package;
// a suite with skipped/unverified children or a failed build is not evidence.
func assertTests(r io.Reader, names []string) error {
	required := map[testID]bool{}
	packages := map[string]bool{}
	states := map[testID]string{}
	for _, spec := range names {
		pkg, n, _ := strings.Cut(spec, ":")
		required[testID{pkg, n}] = true
		packages[pkg] = false
	}
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 4096), 16<<20)
	for line := 1; sc.Scan(); line++ {
		b := bytes.TrimSpace(sc.Bytes())
		if len(b) == 0 {
			continue
		}
		var e struct{ Action, Package, Test, Output string }
		// Do not allow repeated / case-aliased discriminants to turn a failing
		// event into a passing one. Additional native Go event fields are fine.
		d := json.NewDecoder(bytes.NewReader(b))
		if err := walk(d, false); err != nil {
			return fmt.Errorf("invalid go test JSON at line %d: %w", line, err)
		}
		var raw map[string]json.RawMessage
		if err := json.Unmarshal(b, &raw); err != nil {
			return fmt.Errorf("invalid go test event at line %d", line)
		}
		for k := range raw {
			switch strings.ToLower(k) {
			case "action", "package", "test", "output":
				if k != "Action" && k != "Package" && k != "Test" && k != "Output" {
					return fmt.Errorf("invalid aliased go test event at line %d", line)
				}
			}
		}
		if err := json.Unmarshal(b, &e); err != nil || e.Action == "" {
			return fmt.Errorf("invalid go test JSON at line %d", line)
		}
		if e.Action == "fail" || e.Action == "build-fail" {
			return fmt.Errorf("go test reports %s at line %d: %s %s", e.Action, line, e.Package, e.Test)
		}
		done, ok := packages[e.Package]
		if !ok {
			continue
		}
		if done {
			return fmt.Errorf("event after package pass: %s", e.Package)
		}
		if e.Test == "" {
			if e.Action == "output" && strings.HasPrefix(e.Output, "ok ") && strings.HasSuffix(strings.TrimSpace(e.Output), "(cached)") {
				return fmt.Errorf("required package replayed cached tests; run go test -count=1: %s", e.Package)
			}
			switch e.Action {
			case "skip":
				return fmt.Errorf("required package skipped: %s", e.Package)
			case "pass":
				for id := range required {
					if id.pkg == e.Package && states[id] != "pass" {
						return fmt.Errorf("required test did not run and pass: %s:%s", id.pkg, id.name)
					}
				}
				for id, state := range states {
					if id.pkg == e.Package && state != "pass" {
						return fmt.Errorf("unfinished required subtest %s:%s", id.pkg, id.name)
					}
				}
				packages[e.Package] = true
			}
			continue
		}
		id := testID{e.Package, e.Test}
		selected := required[id]
		for ancestor := e.Test; !selected && strings.Contains(ancestor, "/"); {
			ancestor = ancestor[:strings.LastIndexByte(ancestor, '/')]
			selected = required[testID{e.Package, ancestor}]
		}
		if !selected {
			continue
		}
		if _, exists := states[id]; !exists {
			states[id] = ""
		}
		switch e.Action {
		case "run":
			if states[id] != "" {
				return fmt.Errorf("duplicate run for %s:%s", id.pkg, id.name)
			}
			states[id] = "run"
		case "pass":
			if states[id] != "run" {
				return fmt.Errorf("pass without a unique run: %s:%s", id.pkg, id.name)
			}
			states[id] = "pass"
		case "skip":
			return fmt.Errorf("required test or subtest skipped: %s:%s", id.pkg, id.name)
		}
	}
	if e := sc.Err(); e != nil {
		return e
	}
	if len(required) == 0 {
		return errors.New("no required tests")
	}
	for pkg, ok := range packages {
		if !ok {
			return fmt.Errorf("required package did not pass: %s", pkg)
		}
	}
	return nil
}
