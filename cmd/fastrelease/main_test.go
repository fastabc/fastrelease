package main

import (
	"bytes"
	"io"
	"strings"
	"testing"
)

func TestReadOnlyCLI(t *testing.T) {
	var out bytes.Buffer
	if err := run([]string{"--help"}, &out, io.Discard); err != nil || !strings.Contains(out.String(), "read-only") {
		t.Fatalf("help: %s, %v", out.String(), err)
	}
	for _, args := range [][]string{{"publish"}, {"plan"}, {"plan", "--apply"}, {"modules", "--apply"}, {"modules", "unexpected"}} {
		out.Reset()
		if err := run(args, &out, io.Discard); err == nil || out.Len() != 0 {
			t.Errorf("accepted %v", args)
		}
	}
}
