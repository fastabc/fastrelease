package consumer

import (
	"strings"
	"testing"

	"github.com/fastabc/fastrelease/internal/plan"
)

func TestPublicStageRefAdmission(t *testing.T) {
	want := map[string]string{"refs/tags/v0.1.0": plan.SourcePublished, "refs/tags/child/v0.1.0": plan.SourceCandidate}
	oid := strings.Repeat("a", 40)
	ok := oid + "\trefs/tags/v0.1.0\n"
	if err := checkStageRefs([]byte(ok), want); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"", ok + oid + "\trefs/tags/child/v0.1.0\n", ok + ok, ok + oid + "\trefs/tags/unrelated\n", "invalid\trefs/tags/v0.1.0\n"} {
		if err := checkStageRefs([]byte(bad), want); err == nil {
			t.Fatalf("accepted invalid staged observation: %q", bad)
		}
	}
}
