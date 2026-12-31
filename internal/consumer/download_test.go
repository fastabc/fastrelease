package consumer

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestDownloadRoutes(t *testing.T) {
	tests := []struct {
		name     string
		routes   []string
		failures []error
		want     []string
		failed   bool
	}{
		{"direct succeeds", []string{directRoute, publicProxyRoute}, nil, []string{directRoute}, false},
		{"EOF falls back", []string{directRoute, publicProxyRoute}, []error{io.ErrUnexpectedEOF}, []string{directRoute, publicProxyRoute}, false},
		{"direct unavailable", []string{directRoute, publicProxyRoute}, []error{errors.New("unrecognized import path: 404 Not Found")}, []string{directRoute, publicProxyRoute}, false},
		{"proxy unavailable permits direct retry", []string{directRoute, publicProxyRoute}, []error{errors.New("unexpected EOF"), errors.New("404 Not Found")}, []string{directRoute, publicProxyRoute, directRoute}, false},
		{"both transient then direct works", []string{directRoute, publicProxyRoute}, []error{errors.New("unexpected EOF"), errors.New("502 Bad Gateway")}, []string{directRoute, publicProxyRoute, directRoute}, false},
		{"fixed source retries without fallback", []string{publicProxyRoute}, []error{errors.New("unexpected EOF")}, []string{publicProxyRoute, publicProxyRoute}, false},
		{"fixed source not found", []string{publicProxyRoute}, []error{errors.New("404 Not Found")}, []string{publicProxyRoute}, true},
		{"checksum conflict is terminal", []string{directRoute, publicProxyRoute}, []error{errors.New("SECURITY ERROR: checksum mismatch, unexpected EOF")}, []string{directRoute}, true},
		{"bad download identity is terminal", []string{directRoute, publicProxyRoute}, []error{errors.New("invalid downloaded module identity or missing checksums")}, []string{directRoute}, true},
		{"signatures fail closed", []string{directRoute, publicProxyRoute}, []error{errors.New("invalid signature: unexpected EOF")}, []string{directRoute}, true},
		{"TLS trust failure is terminal", []string{directRoute, publicProxyRoute}, []error{errors.New("x509: certificate signed by unknown authority")}, []string{directRoute}, true},
		{"bounded exhaustion", []string{directRoute, publicProxyRoute}, []error{errors.New("unexpected EOF"), errors.New("unexpected EOF"), errors.New("unexpected EOF"), errors.New("unexpected EOF")}, []string{directRoute, publicProxyRoute, directRoute, publicProxyRoute}, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var calls []string
			got, err := downloadWithRoutes(context.Background(), tt.routes, func(route string) (artifact, error) {
				calls = append(calls, route)
				if i := len(calls) - 1; i < len(tt.failures) {
					return artifact{}, tt.failures[i]
				}
				return artifact{Path: "example.org/sdk"}, nil
			})
			if (err != nil) != tt.failed || !reflect.DeepEqual(calls, tt.want) || (!tt.failed && got.Path != "example.org/sdk") {
				t.Fatalf("calls %v, artifact %+v, error %v; want calls %v failed %v", calls, got, err, tt.want, tt.failed)
			}
			if tt.name == "bounded exhaustion" && (!strings.Contains(err.Error(), "direct attempt 2") || !strings.Contains(err.Error(), "https://proxy.golang.org attempt 2")) {
				t.Fatalf("missing per-route diagnosis: %v", err)
			}
		})
	}
}

func TestDownloadRoutesCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := downloadWithRoutes(ctx, []string{directRoute, publicProxyRoute}, func(string) (artifact, error) {
		t.Fatal("canceled operation attempted a download")
		return artifact{}, nil
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("expected cancellation, got %v", err)
	}
	ctx, cancel = context.WithCancel(context.Background())
	calls := 0
	_, err = downloadWithRoutes(ctx, []string{directRoute, publicProxyRoute}, func(string) (artifact, error) {
		calls++
		cancel()
		return artifact{}, errors.New("unexpected EOF")
	})
	if calls != 1 || !errors.Is(err, context.Canceled) {
		t.Fatalf("calls=%d err=%v", calls, err)
	}
}

// Optional public-network smoke test; CI remains deterministic and offline.
func TestPublicDownloadRouteReplay(t *testing.T) {
	if os.Getenv("FASTRELEASE_DOWNLOAD_REPLAY_NETWORK") != "1" {
		t.Skip("explicit public-network replay required")
	}
	ctx := context.Background()
	dir := t.TempDir()
	t.Cleanup(func() { Cleanup(dir) })
	bin := filepath.Join(runtime.GOROOT(), "bin", "go")
	if runtime.GOOS == "windows" {
		bin += ".exe"
	}
	s, err := newSandbox(ctx, dir, bin)
	if err != nil {
		t.Fatal(err)
	}
	work := filepath.Join(dir, "proof")
	if err = write(filepath.Join(work, "go.mod"), []byte("module example.test/proof\n\ngo 1.25.0\n")); err != nil {
		t.Fatal(err)
	}
	const mod, version = "github.com/google/uuid", "v1.6.0"
	a, err := s.publicEvidenceDownload(ctx, work, filepath.Join(dir, "preferred"), "example.test/sdk", mod, version)
	if err != nil {
		t.Fatal(err)
	}
	b, err := s.downloadArtifact(ctx, work, filepath.Join(dir, "public"), mod, version, publicProxyRoute)
	if err != nil {
		t.Fatal(err)
	}
	if a.Sum != b.Sum || a.GoModSum != b.GoModSum {
		t.Fatal("independent public checksum mismatch")
	}
	warmed, err := s.downloadArtifact(ctx, work, filepath.Join(dir, "warmed"), mod, version, fileURL(filepath.Join(dir, "preferred", "cache", "download")))
	if err != nil || warmed.Sum != a.Sum || warmed.GoModSum != a.GoModSum {
		t.Fatalf("verified-cache warm: %v, %v", warmed, err)
	}
	t.Logf("public SumDB-authenticated module: %s %s; hashes match", a.Path, a.Version)
}

func TestEvidenceRouteHintsScopedAndBounded(t *testing.T) {
	h := evidenceRouteHints{}
	type attempt struct {
		route string
		short bool
	}
	const root = "github.com/example/kit"
	exercise := func(h evidenceRouteHints, mod string, failures []error, want []attempt, failed bool) {
		t.Helper()
		var calls []attempt
		_, e := h.download(context.Background(), mod, func(ctx context.Context, route string) (artifact, error) {
			deadline, short := ctx.Deadline()
			if short && time.Until(deadline) > opportunityDirectBudget {
				t.Fatal("opportunistic timeout not bounded")
			}
			calls = append(calls, attempt{route, short})
			i := len(calls) - 1
			if i < len(failures) {
				return artifact{}, failures[i]
			}
			return artifact{Path: mod}, nil
		})
		if (e != nil) != failed || !reflect.DeepEqual(calls, want) {
			t.Fatalf("%s: calls=%v want=%v error=%v", mod, calls, want, e)
		}
	}
	d, p, df := attempt{directRoute, true}, attempt{publicProxyRoute, false}, attempt{directRoute, false}
	exercise(h, root+"/a", []error{context.DeadlineExceeded}, []attempt{d, p}, false)
	if !h[root] {
		t.Fatal("authenticated proxy success did not establish hint")
	}
	exercise(h, root+"/b", nil, []attempt{p}, false)
	// Distinct repository with a similar name, prefix lookalikes and vanity
	// paths must not inherit the hint; fresh invocation starts direct-first.
	exercise(h, root+"2/sub", nil, []attempt{d}, false)
	exercise(h, "example.org/kit/sub", []error{io.ErrUnexpectedEOF}, []attempt{d, p}, false)
	exercise(h, "example.org/kit/other", nil, []attempt{d}, false)
	exercise(evidenceRouteHints{}, root+"/c", nil, []attempt{d}, false)
	exercise(h, root+"/d", []error{io.ErrUnexpectedEOF}, []attempt{p, df}, false)
	if h[root] {
		t.Fatal("successful fallback direct did not clear stale preference")
	}
	exercise(h, root+"/e", nil, []attempt{d}, false)
	// Short-budget direct failure + unavailable proxy restores full direct
	// attempt (not a second truncated attempt).
	exercise(h, root+"/f", []error{context.DeadlineExceeded, errors.New("404 Not Found")}, []attempt{d, p, df}, false)
	if h[root] {
		t.Fatal("proxy failure incorrectly established hint")
	}
	// Direct/proxy trust errors stop immediately, even if text also says EOF.
	integrity := errors.New("SECURITY ERROR: checksum mismatch: unexpected EOF")
	exercise(h, root+"/g", []error{integrity}, []attempt{d}, true)
	if h[root] {
		t.Fatal("integrity failure created hint")
	}
	exercise(h, root+"/h", []error{context.DeadlineExceeded, integrity}, []attempt{d, p}, true)
	if h[root] {
		t.Fatal("proxy integrity failure created hint")
	}
	// A pre-existing hint is an availability optimization, not authority to
	// fall back after a proxy integrity error.
	h[root] = true
	exercise(h, root+"/i", []error{integrity}, []attempt{p}, true)
}
func TestEvidenceHintsDoNotSurviveCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	h := evidenceRouteHints{}
	calls := 0
	_, e := h.download(ctx, "github.com/example/kit/sub", func(_ context.Context, route string) (artifact, error) {
		calls++
		if route == directRoute {
			return artifact{}, io.ErrUnexpectedEOF
		}
		cancel()
		return artifact{}, nil
	})
	if !errors.Is(e, context.Canceled) || calls != 2 || len(h) != 0 {
		t.Fatalf("canceled evidence created hint: calls=%d h=%v err=%v", calls, h, e)
	}
}

func TestIntegrityErrorTakesPrecedenceOverDeadline(t *testing.T) {
	for _, output := range [][2]string{
		{"SECURITY ERROR: checksum mismatch", ""},
		{"", "invalid signature"},
		{"download timed out", strings.Repeat(" ", 3000) + "checksum mismatch"},
	} {
		err := goCommandError("mod", context.DeadlineExceeded, errors.New("killed"), output[0], output[1])
		if err == nil || transientDownload(err) || unavailableRoute(err) || errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("integrity failure was made retryable: %v", err)
		}
	}
	err := goCommandError("mod", context.DeadlineExceeded, errors.New("killed"), "", "")
	if !transientDownload(err) {
		t.Fatalf("pure timeout should permit network fallback: %v", err)
	}
}
