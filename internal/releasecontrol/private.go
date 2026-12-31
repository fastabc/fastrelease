package releasecontrol

import (
	"errors"
	"fmt"
)

// TrustedTag binds the signed annotated tag object (including its internal
// tag name) and its signed commit to an operator-provided SSH trust anchor.
// Callers must separately check the returned tag object at the intended origin.
func TrustedTag(repo, tag, commit, signers, principal string) (string, error) {
	if signers == "" || principal == "" || !oidRE.MatchString(commit) {
		return "", errors.New("private verification requires a signer, principal and full source commit")
	}
	o := local(repo, tag)
	if o.state != "annotated" || o.commit != commit {
		return "", fmt.Errorf("%s: expected exact signed annotated local tag and source", tag)
	}
	if signature(repo, "tag", o.object, signers, principal) != "verified_ssh" || signature(repo, "commit", commit, signers, principal) != "verified_ssh" {
		return "", fmt.Errorf("%s: untrusted tag or source commit", tag)
	}
	return o.object, nil
}
