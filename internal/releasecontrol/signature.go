package releasecontrol

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// SSH verification uses the operator-selected principal and trust file, not
// executable names, signing configuration or a keyring from the candidate repo.
// Other signature formats are reported as unsupported, never as trusted.
func boundedObject(repo, kind, id string) ([]byte, error) {

	size, e := git(repo, "cat-file", "-s", id)
	n, e2 := strconv.Atoi(strings.TrimSpace(string(size)))
	if e != nil || e2 != nil || n < 0 || n > 4<<20 {
		return nil, errors.New("unavailable or oversized Git object")
	}
	return git(repo, "cat-file", kind, id)
}
func signature(repo, kind, id, allowed, principal string) string {
	raw, e := boundedObject(repo, kind, id)
	if e != nil {
		return "unknown"
	}
	payload, sig, seen := splitSignature(kind, raw)
	if !seen {
		return "unsigned"
	}
	if !bytes.HasPrefix(sig, []byte("-----BEGIN SSH SIGNATURE-----\n")) || !bytes.HasSuffix(bytes.TrimSuffix(sig, []byte{'\n'}), []byte("-----END SSH SIGNATURE-----")) {
		return "unsupported_or_malformed"
	}
	if allowed == "" {
		return "ssh_unverified"
	}
	trustData, e := smallFile(allowed, 4<<20)
	if e != nil {
		return "trust_unavailable"
	}
	dir, e := os.MkdirTemp("", "fastrelease-verify-")
	if e != nil {
		return "unknown"
	}
	defer os.RemoveAll(dir)
	trust := filepath.Join(dir, "principals")
	if os.WriteFile(trust, trustData, 0600) != nil {
		return "unknown"
	}
	path := filepath.Join(dir, "signature")
	if os.WriteFile(path, sig, 0600) != nil {
		return "unknown"
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "ssh-keygen", "-Y", "verify", "-f", trust, "-I", principal, "-n", "git", "-s", path)
	cmd.Stdin = bytes.NewReader(payload)
	cmd.Dir = dir
	err := cmd.Run()
	if err != nil {
		if _, ok := err.(*exec.ExitError); ok {
			return "untrusted_or_invalid"
		}
		return "verifier_unavailable"
	}
	return "verified_ssh"
}
func splitSignature(kind string, raw []byte) ([]byte, []byte, bool) {
	if kind == "tag" {
		at := bytes.LastIndex(raw, []byte("\n-----BEGIN "))
		if at < 0 {
			return nil, nil, false
		}
		at++
		if !bytes.HasPrefix(raw[at:], []byte("-----BEGIN SSH SIGNATURE-----")) && !bytes.HasPrefix(raw[at:], []byte("-----BEGIN PGP SIGNATURE-----")) && !bytes.HasPrefix(raw[at:], []byte("-----BEGIN SIGNED MESSAGE-----")) {
			return nil, nil, false
		}
		return raw[:at], raw[at:], true
	}
	header, msg, ok := bytes.Cut(raw, []byte("\n\n"))
	if !ok {
		return nil, nil, false
	}
	var kept [][]byte
	var sig []byte
	lines := bytes.Split(header, []byte{'\n'})
	for i := 0; i < len(lines); i++ {
		line := lines[i]
		if !bytes.HasPrefix(line, []byte("gpgsig ")) {
			kept = append(kept, line)
			continue
		}
		if sig != nil {
			return nil, nil, true
		}
		sig = append(sig, line[len("gpgsig "):]...)
		sig = append(sig, '\n')
		for i+1 < len(lines) && bytes.HasPrefix(lines[i+1], []byte{' '}) {
			i++
			sig = append(sig, lines[i][1:]...)
			sig = append(sig, '\n')
		}
	}
	if sig == nil {
		return nil, nil, false
	}
	payload := bytes.Join(kept, []byte{'\n'})
	payload = append(payload, '\n', '\n')
	payload = append(payload, msg...)
	return payload, sig, true
}
