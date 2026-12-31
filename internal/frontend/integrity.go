package frontend

import (
	"encoding/hex"
	"errors"
	"strings"
)

// CheckIntegrity compares an independently supplied lock/CI digest to the
// measured archive (or deterministic dynamic file-set digest). A successful
// comparison is byte identity, not registry publication or host execution.
func (a *Artifact) CheckIntegrity(expected string) error {
	// Do not leave stale positive evidence after a subsequent failed check.
	a.ExpectedIntegrity, a.IntegrityMatched = "", false
	if strings.HasPrefix(expected, "sha512-") {
		if a.Kind != "npm_tarball" || a.Integrity == "" || expected != a.Integrity {
			return errors.New("npm SHA-512 integrity mismatch or not a tarball")
		}
	} else {
		b, e := hex.DecodeString(expected)
		if e != nil || len(b) != 32 || hex.EncodeToString(b) != expected {
			return errors.New("expected lowercase SHA-256 digest or npm sha512 SRI")
		}
		if expected != a.SHA256 {
			return errors.New("frontend artifact SHA-256 mismatch")
		}
	}
	a.ExpectedIntegrity, a.IntegrityMatched = expected, true
	return nil
}
