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

func TestEvidenceFlags(t *testing.T) {
	for _, args := range [][]string{
		{"prefetch", "--policy", "unused", "--version", "v0.2.0", "--network"},
		{"prefetch", "--policy", "unused", "--evidence-out", "unused", "--network"},
		{"candidate", "--policy", "unused", "--version", "v0.2.0", "--evidence", "unused"},
		{"candidate", "--policy", "unused", "--version", "v0.2.0", "--evidence-sha256", "unused"},
		{"verify", "--policy", "unused", "--version", "v0.2.0", "--published", "--evidence", "unused"},
	} {
		var out bytes.Buffer
		if err := run(args, &out, io.Discard); err == nil || out.Len() != 0 {
			t.Errorf("accepted invalid evidence arguments %v", args)
		}
	}
}

func TestPrepareChecksumsFlags(t *testing.T) {
	for _, args := range [][]string{
		{"prepare-checksums"},
		{"prepare-checksums", "--policy", "unused", "--version", "auto"},
		{"prepare-checksums", "--policy", "unused", "--version", "v0.2.0", "--apply"},
		{"prepare-checksums", "--policy", "unused", "--version", "v0.2.0", "--network"},
	} {
		var out bytes.Buffer
		if err := run(args, &out, io.Discard); err == nil || out.Len() != 0 {
			t.Errorf("accepted invalid preparation arguments %v", args)
		}
	}
}
