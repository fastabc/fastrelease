package consumer

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/fastabc/fastrelease/internal/inventory"
	"github.com/fastabc/fastrelease/internal/plan"
)

// QualifyRequest deliberately has no arbitrary command runner or writeback;
// only the existing frozen source/independent consumer gates are composed.
type QualifyRequest struct {
	Request
	PolicyBlob string
	SourceMode bool
}

type QualifyReport struct {
	TagAbsence   string         `json:"tag_absence,omitempty"`
	Scope        string         `json:"scope"`
	Prefetch     PrefetchReport `json:"prefetch"`
	Verification Report         `json:"verification"`
}

// Qualify freezes the requested source once, prepares private temporary
// external evidence, and consumes that exact evidence in the existing verifier.
func Qualify(ctx context.Context, repo string, raw []byte, q QualifyRequest) (out QualifyReport, err error) {
	r := q.Request
	if !r.Network || !r.TrustFixtures {
		return out, errors.New("qualify requires explicit network and trust-fixtures opt-ins")
	}
	if r.PrivateOrigin != nil || r.TidyOnly || len(r.Evidence) != 0 || r.EvidenceSHA256 != "" {
		return out, errors.New("qualify generates its own evidence and supports only public consumer qualification")
	}
	if q.SourceMode && (r.Published || r.Staged) {
		return out, errors.New("source-mode cannot qualify published or staged releases")
	}
	if !q.SourceMode && !r.Published && (r.Version == "auto" || strings.Contains(r.Version, "-candidate.")) {
		return out, errors.New("automatic and reserved prospective candidate versions require explicit source-mode")
	}

	if r.Published {
		if r.Ref != "" {
			return out, errors.New("published qualification resolves exact local tags, not a candidate ref")
		}
	} else {
		if r.Ref == "" {
			r.Ref = "HEAD"
		}
		r.Ref, err = inventory.Resolve(repo, r.Ref)
		if err != nil {
			return out, err
		}
		r.Version, err = plan.ResolveVersion(repo, r.Ref, raw, r.Version)
		if err != nil {
			return out, err
		}
	}
	r.Formal = !q.SourceMode && !r.Published
	r.PolicyBlob = q.PolicyBlob
	tmp, err := os.MkdirTemp("", "fastrelease-qualify-*")
	if err != nil {
		return out, err
	}
	defer Cleanup(tmp)
	// Formal non-staged candidates must not synthesize any already-published
	// tag. Prove exact source tag absence before and after qualification for
	// public GitHub modules. Other origins retain a strictly local scope.
	tagCheck := func() error { return nil }
	if r.Formal && !r.Staged {
		root, err := plan.ModulePath(raw)
		if err != nil {
			return out, err
		}
		if _, ok := publicGitHubOrigin(root); ok {
			s, err := newSandbox(ctx, tmp, r.GoBinary)
			if err != nil {
				return out, err
			}
			if r.MatchGo {
				if len(r.Targets) > 0 {
					return out, errors.New("match-go cannot be combined with target")
				}
				r.Targets, err = s.matchGoSDKs(ctx, repo, r.Ref, raw)
				if err != nil {
					return out, err
				}
				r.MatchGo = false
			}
			if len(r.Targets) == 0 {
				matrix, err := plan.GitHubMatrix(repo, raw, plan.MatrixRequest{Ref: r.Ref, Version: r.Version, Role: "sdk"})
				if err != nil {
					return out, err
				}
				for _, row := range matrix.Include {
					r.Targets = append(r.Targets, row.Module)
				}
			}
			checked, err := plan.Check(repo, raw, plan.Request{Ref: r.Ref, Version: r.Version, Strict: true, Targets: r.Targets})
			if err != nil {
				return out, err
			}
			for i := range checked.Checked {
				checked.Checked[i].SourceKind = plan.SourceCandidate
			}
			tagCheck = func() error {
				if err := assertUntaggedCandidates(repo, checked); err != nil {
					return err
				}
				return s.assertPublicUntagged(ctx, root, checked)
			}
			if err = tagCheck(); err != nil {
				return out, err
			}
			out.TagAbsence = "public-git-source-checked"
		} else {
			if strings.HasPrefix(root, "github.com/") {
				return out, errors.New("unsupported canonical GitHub release origin")
			}
			out.TagAbsence = "local-tags-only"
		}
	}
	evidence := filepath.Join(tmp, "external.json")
	out.Prefetch, err = Prefetch(ctx, repo, raw, PrefetchRequest{
		Ref: r.Ref, Version: r.Version, GoBinary: r.GoBinary, Targets: r.Targets,
		MatchGo: r.MatchGo, Network: true, EvidenceOut: evidence,
		PolicyBlob: r.PolicyBlob, Published: r.Published, Staged: r.Staged, Formal: r.Formal,
	})
	if err != nil {
		return out, err
	}
	r.Evidence, err = os.ReadFile(evidence)
	if err != nil {
		return out, err
	}
	if len(r.Evidence) > maxExternalEvidence || evidenceDigest(r.Evidence) != out.Prefetch.EvidenceSHA256 {
		return out, errors.New("generated external evidence changed before consumption")
	}
	r.EvidenceSHA256 = out.Prefetch.EvidenceSHA256
	// Pass the exact prefetched group, not a second live floor selection.
	r.Targets = slices.Clone(out.Prefetch.Targets)
	r.MatchGo = false
	r.Network = r.Published || r.Staged
	out.Verification, err = Run(ctx, repo, raw, r)
	if err != nil {
		return out, err
	}
	if len(out.Verification.Targets) != len(r.Targets) ||
		out.Verification.PolicySHA256 != out.Prefetch.PolicySHA256 ||
		out.Verification.PolicyBlob != out.Prefetch.PolicyBlob ||
		out.Verification.EvidenceSHA256 != out.Prefetch.EvidenceSHA256 {
		return out, fmt.Errorf("qualification report differs from frozen prefetch identity")
	}
	if err = tagCheck(); err != nil {
		return out, err
	}
	if out.TagAbsence == "local-tags-only" {
		out.Verification.Scope = strings.Replace(out.Verification.Scope, "frozen-release-candidate", "frozen-local-release-candidate-no-remote-proof", 1)
	}
	if q.SourceMode {
		out.Verification.Scope = strings.Replace(out.Verification.Scope, "local-file-proxy-candidate", "local-file-proxy-source-rehearsal", 1)
	}
	out.Scope = out.Verification.Scope
	return out, nil
}

// CheckTidy uses the frozen candidate closure and exact existing ledgers.
// It never claims an independent consumer fixture executed.
func CheckTidy(ctx context.Context, repo string, raw []byte, r Request) (Report, error) {
	r.TidyOnly = true
	r.Formal = true
	return Run(ctx, repo, raw, r)
}
