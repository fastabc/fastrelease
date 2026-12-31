package apicheck

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/fastabc/fastrelease/internal/plan"
	goversion "go/version"
	"golang.org/x/mod/semver"
	"slices"
	"strings"
)

// AcceptReview admits exactly one independently reviewed full API report.
// It preserves the factual compatibility flags and never swallows tooling,
// source loading, checksum, or partial comparison failures.
func AcceptReview(report Report, runErr error, reviewed []byte, digest string) (Report, error) {
	if runErr != ErrCompatibility {
		if runErr != nil {
			return report, runErr
		}
		return report, errors.New("review supplied for a report without a compatibility rejection")
	}
	h := sha256.Sum256(reviewed)
	if len(reviewed) == 0 || len(reviewed) > 4<<20 || hex.EncodeToString(h[:]) != digest {
		return report, errors.New("review requires independently pinned exact SHA-256 and bounded data")
	}
	if report.Scope != "frozen-public-go-api-native" || report.Tool != toolModule+"/cmd/apidiff@"+ToolVersion ||
		report.CGO || !validOID(report.PolicyBlob) || !goversion.IsValid(report.Go) ||
		!validDigest(report.PolicySHA256) || !validDigest(report.BasePolicySHA256) ||
		!validDigest(report.CandidateClosureSHA256) || !validDigest(report.BaselineClosureSHA256) ||
		report.ReviewedSHA256 != "" || len(report.Results) == 0 {
		return report, errors.New("review requires complete frozen API comparisons and committed policy identity")
	}
	seen := map[string]bool{}
	changed := false
	for _, r := range report.Results {
		if r.Dir == "" || seen[r.Dir] || r.Module == "" || !validOID(r.Candidate) || !semver.IsValid(r.CandidateVersion) {
			return report, errors.New("review has invalid or duplicate module comparison identity")
		}
		seen[r.Dir] = true
		switch r.Status {
		case StatusNew:
			if r.Baseline != "" || r.BaseVersion != "" || !r.Compatible || r.Changes != "" {
				return report, errors.New("new module cannot carry unverified baseline changes")
			}
		case StatusChecked, StatusUnchanged:
			if !validOID(r.Baseline) || !semver.IsValid(r.BaseVersion) {
				return report, errors.New("incomplete baseline comparison")
			}
			if !r.Compatible {
				if r.Status != StatusChecked || strings.TrimSpace(r.Changes) == "" {
					return report, errors.New("incompatible API without exact reported change")
				}
				changed = true
			}
		default:
			return report, fmt.Errorf("review cannot omit a module comparison: %s", r.Dir)
		}
	}
	if !changed {
		return report, errors.New("review contains no compatibility rejection")
	}
	actual, err := json.Marshal(report)
	if err != nil {
		return report, err
	}
	var compact bytes.Buffer
	if err = json.Compact(&compact, reviewed); err != nil || !bytes.Equal(compact.Bytes(), actual) {
		return report, errors.New("reviewed API report differs from complete actual comparison")
	}
	report.ReviewedSHA256 = digest
	return report, nil
}

func validOID(v string) bool {
	if len(v) != 40 && len(v) != 64 {
		return false
	}
	b, e := hex.DecodeString(v)
	return e == nil && hex.EncodeToString(b) == v
}

func validDigest(v string) bool { return len(v) == 64 && validOID(v) }

// Include every checked module, including upstreams not in the user's target
// list. Canonical order makes the fingerprint independent of graph traversal.
func closureFingerprint(r plan.Report) (string, error) {
	targets := slices.Clone(r.Targets)
	slices.Sort(targets)
	closure := slices.Clone(r.Checked)
	slices.SortFunc(closure, func(a, b plan.Evidence) int { return strings.Compare(a.Dir, b.Dir) })
	b, err := json.Marshal(struct {
		Commit, Version, PolicySHA256 string
		Targets                       []string
		Closure                       []plan.Evidence
	}{r.Commit, r.Version, r.PolicySHA256, targets, closure})
	if err != nil {
		return "", err
	}
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:]), nil
}
