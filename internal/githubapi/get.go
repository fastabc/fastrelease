// Package githubapi provides bounded, authenticated read-only GitHub requests.
package githubapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
)

const MaxResponse = 4 << 20

type boundedOutput struct{ buf bytes.Buffer }

func (w *boundedOutput) Write(b []byte) (int, error) {
	if len(b) > MaxResponse-w.buf.Len() {
		return 0, errors.New("GitHub response exceeds bounds")
	}
	return w.buf.Write(b)
}

// Get is opt-in. Callers construct endpoints from validated repository and
// resource identities. Do not expose gh diagnostics, tokens or private URLs.
func Get(ctx context.Context, endpoint string, dst any) error {
	cmd := exec.CommandContext(ctx, "gh", "api", "--hostname", "github.com", "--method", "GET", endpoint)
	cmd.Env = append(os.Environ(), "GH_PROMPT_DISABLED=1")
	var out boundedOutput
	cmd.Stdout = &out
	if err := cmd.Run(); err != nil {
		return errors.New("authenticated GitHub readback unavailable")
	}
	return json.Unmarshal(out.buf.Bytes(), dst)
}
