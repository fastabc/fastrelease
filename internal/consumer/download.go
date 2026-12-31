package consumer

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"
	"time"
)

const (
	directRoute             = "direct"
	publicProxyRoute        = "https://proxy.golang.org"
	downloadRounds          = 2
	opportunityDirectBudget = 18 * time.Second
)

func integrityFailure(msg string) bool {
	for _, marker := range []string{
		"security error", "checksum mismatch", "invalid checksum",
		"invalid signature", "signature verification", "server misbehavior",
		"verification failed", "invalid downloaded module", "x509:",
		"certificate verification", "certificate signed",
	} {
		if strings.Contains(msg, marker) {
			return true
		}
	}
	return false
}

// Only availability failures are eligible for retry or route fallback. A
// checksum, signature, identity or other integrity error is terminal.
func transientDownload(err error) bool {
	if err == nil || errors.Is(err, context.Canceled) {
		return false
	}
	msg := strings.ToLower(err.Error())
	if integrityFailure(msg) {
		return false
	}
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return true
	}
	for _, marker := range []string{
		"unexpected eof", ": eof", "connection reset", "connection refused",
		"broken pipe", "network is unreachable", "temporary failure", "no such host",
		"i/o timeout", "timeout awaiting", "tls handshake timeout",
		"timed out", "context deadline exceeded", "http/2 stream",
		"http2: client connection lost", "server closed idle connection",
		"stream error:", "status 429", "429 too many requests",
		"500 internal server error", "502 bad gateway", "503 service unavailable",
		"504 gateway timeout",
	} {
		if strings.Contains(msg, marker) {
			return true
		}
	}
	return false
}

// An external dependency may be accessible only via one public route, e.g.
// an unavailable vanity import or a VCS not supported by the direct policy.
// These errors are not retryable on that same route. They do not relax SumDB.
func unavailableRoute(err error) bool {
	if err == nil || transientDownload(err) {
		return false
	}
	msg := strings.ToLower(err.Error())
	if integrityFailure(msg) {
		return false
	}
	for _, marker := range []string{
		"unrecognized import path", "unknown revision", "repository not found",
		"no secure protocol found", "govcs disallows", "could not read username",
		"404 not found", "410 gone",
	} {
		if strings.Contains(msg, marker) {
			return true
		}
	}
	return false
}

func retryDelay(ctx context.Context) error {
	timer := time.NewTimer(250 * time.Millisecond)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

// downloadWithRoutes tries each authorized route at most twice. External
// checksum evidence uses direct first, followed by the public proxy on
// availability failure. Published-source provenance calls this separately
// for each required route and still compares both independent artifacts.
func downloadWithRoutes(ctx context.Context, routes []string, fetch func(string) (artifact, error)) (artifact, error) {
	if len(routes) == 0 {
		return artifact{}, errors.New("no authorized download route")
	}
	var failures []error
	active := append([]string(nil), routes...)
	for round := 0; round < downloadRounds && len(active) > 0; round++ {
		if round > 0 {
			if err := retryDelay(ctx); err != nil {
				return artifact{}, err
			}
		}
		next := make([]string, 0, len(active))
		for _, route := range active {
			if err := ctx.Err(); err != nil {
				return artifact{}, err
			}
			a, err := fetch(route)
			if ctx.Err() != nil {
				return artifact{}, ctx.Err()
			}
			if err == nil {
				return a, nil
			}
			failures = append(failures, fmt.Errorf("%s attempt %d: %w", route, round+1, err))
			if transientDownload(err) {
				next = append(next, route)
				continue
			}
			if len(routes) > 1 && unavailableRoute(err) {
				continue
			}
			return artifact{}, failures[len(failures)-1]
		}
		active = next
	}
	return artifact{}, fmt.Errorf("module download failed after bounded attempts: %w", errors.Join(failures...))
}

// evidenceRouteHints tracks availability observations within ONE evidence
// prefetch, never across jobs or through global Git/Go configuration.
type evidenceRouteHints map[string]bool

var githubSourceSlug = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9-]*/[a-zA-Z0-9][a-zA-Z0-9_.-]*$`)

func githubSourceKey(mod string) string {
	parts := strings.SplitN(mod, "/", 4)
	if len(parts) < 3 || parts[0] != "github.com" || strings.HasSuffix(parts[2], ".git") {
		return ""
	}
	slug := parts[1] + "/" + parts[2]
	if !githubSourceSlug.MatchString(slug) {
		return ""
	}
	return "github.com/" + slug
}

// Opportunity-first direct downloads get a short budget only until an
// independent public proxy attempt. If the proxy fails, a direct fallback
// retains the normal full timeout; integrity failures never select a route.
// These hints do not affect mandatory public+direct SDK provenance.
func (h evidenceRouteHints) download(ctx context.Context, mod string, fetch func(context.Context, string) (artifact, error)) (artifact, error) {
	key := githubSourceKey(mod)
	routes := []string{directRoute, publicProxyRoute}
	if key != "" && h[key] {
		routes[0], routes[1] = routes[1], routes[0]
	}
	var proxyTried, directUnavailable bool
	return downloadWithRoutes(ctx, routes, func(route string) (artifact, error) {
		attempt := ctx
		if route == directRoute && !proxyTried {
			bounded, cancel := context.WithTimeout(ctx, opportunityDirectBudget)
			defer cancel()
			attempt = bounded
		}
		if route == publicProxyRoute {
			proxyTried = true
		}
		a, err := fetch(attempt, route)
		if ctx.Err() != nil {
			return artifact{}, ctx.Err()
		}
		if err != nil {
			if route == directRoute && (transientDownload(err) || unavailableRoute(err)) {
				directUnavailable = true
			}
			return artifact{}, err
		}
		if key != "" && h != nil {
			// Success is an independently SumDB-authenticated archive,
			// not evidence of stronger origin provenance.
			if route == publicProxyRoute && directUnavailable {
				h[key] = true
			}
			if route == directRoute && proxyTried {
				delete(h, key)
			}
		}
		return a, nil
	})
}

func (s sandbox) downloadArtifactOnce(ctx context.Context, work, cache, mod, ver, route string) (artifact, error) {
	b, err := s.run(ctx, work, cache, route, "none", true, "mod", "download", "-json", mod+"@"+ver)
	if err != nil {
		return artifact{}, err
	}
	var a artifact
	if err = json.Unmarshal(b, &a); err != nil {
		return artifact{}, fmt.Errorf("invalid downloaded module JSON: %w", err)
	}
	if err = checkDownload(a, mod, ver); err != nil {
		return artifact{}, err
	}
	return a, nil
}

func (s sandbox) downloadArtifact(ctx context.Context, work, cache, mod, ver string, routes ...string) (artifact, error) {
	return downloadWithRoutes(ctx, routes, func(route string) (artifact, error) {
		return s.downloadArtifactOnce(ctx, work, cache, mod, ver, route)
	})
}
