package artifact

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
)

// tarMetadataReader validates the raw headers before archive/tar resolves
// extended headers. Otherwise alternate raw names, duplicate PAX keys, or
// attributes ignored by Go but applied by other extractors can pass unnoticed.
// USTAR and local PAX headers are enough for the bounded portable asset set;
// GNU long-link, sparse and global metadata are intentionally unsupported.
type tarMetadataReader struct {
	r        io.Reader
	buf      []byte
	body     int64
	payload  int64
	ended    bool
	pending  bool
	longPath string
}

const tarBlock = 512
const maxPAX = 64 << 10

var zeroTarBlock [tarBlock]byte

func tarField(b []byte) (string, error) {
	if at := bytes.IndexByte(b, 0); at >= 0 {
		for _, x := range b[at:] {
			if x != 0 {
				return "", errors.New("ambiguous tar string field")
			}
		}
		b = b[:at]
	}
	return string(b), nil
}

func tarRawPath(h []byte) (string, error) {
	name, err := tarField(h[:100])
	if err != nil {
		return "", err
	}
	magic, version := string(h[257:263]), string(h[263:265])
	switch {
	case magic == "ustar\x00":
		// Reject malformed USTAR and STAR: archive/tar can otherwise
		// interpret prefix bytes differently from an ordinary extractor.
		if version != "00" || string(h[508:512]) == "tar\x00" {
			return "", errors.New("unsupported tar header format")
		}
		prefix, err := tarField(h[345:500])
		if err != nil {
			return "", err
		}
		if prefix != "" {
			name = prefix + "/" + name
		}
	case magic == "ustar " && version == " \x00":
		// GNU stores atime/ctime here rather than a USTAR prefix.
	case bytes.Equal(h[257:265], zeroTarBlock[:8]):
		// Standard V7 has no format magic or prefix.
	default:
		return "", errors.New("unsupported tar header format")
	}
	return name, nil
}

func paxTime(s string) bool {
	if strings.HasPrefix(s, "-") {
		s = s[1:]
	}
	whole, fraction, hasFraction := strings.Cut(s, ".")
	digits := func(x string) bool {
		if x == "" {
			return false
		}
		for _, r := range x {
			if r < '0' || r > '9' {
				return false
			}
		}
		return true
	}
	return len(s) <= 64 && digits(whole) && (!hasFraction || digits(fraction))
}

func paxRecords(raw []byte) (string, error) {
	seen := map[string]bool{}
	longPath := ""
	for len(raw) > 0 {
		at := bytes.IndexByte(raw, ' ')
		if at < 1 || at > 8 || raw[0] == '0' {
			return "", errors.New("invalid PAX record length")
		}
		for _, c := range raw[:at] {
			if c < '0' || c > '9' {
				return "", errors.New("invalid PAX record length")
			}
		}
		n, err := strconv.Atoi(string(raw[:at]))
		if err != nil || n <= at+2 || n > len(raw) || raw[n-1] != '\n' {
			return "", errors.New("invalid PAX record framing")
		}
		key, val, ok := strings.Cut(string(raw[at+1:n-1]), "=")
		if !ok || seen[key] || strings.ContainsAny(val, "\x00\r\n") {
			return "", errors.New("duplicate or malformed PAX record")
		}
		seen[key] = true
		switch key {
		case "mtime", "atime", "ctime":
			if !paxTime(val) {
				return "", errors.New("invalid PAX timestamp")
			}
		case "path":
			// A PAX long path may only extend the safe truncated raw name;
			// the relationship is checked against the following raw header.
			if !safePath(strings.TrimSuffix(val, "/")) {
				return "", errors.New("unsafe PAX member path")
			}
			longPath = val
		default:
			// ACLs/xattrs, sparse maps, size/link/path aliases, ownership
			// overrides and vendor-specific metadata are not release assets.
			return "", fmt.Errorf("unsupported PAX metadata %q", key)
		}
		raw = raw[n:]
	}
	if len(seen) == 0 {
		return "", errors.New("empty PAX metadata")
	}
	return longPath, nil
}

func (g *tarMetadataReader) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if len(g.buf) > 0 {
		n := copy(p, g.buf)
		g.buf = g.buf[n:]
		return n, nil
	}
	if g.ended {
		return g.r.Read(p)
	}
	if g.body > 0 {
		n, e := g.r.Read(p[:min(int64(len(p)), g.body)])
		if int64(n) > g.payload {
			if err := checkZeroPadding(p[g.payload:n]); err != nil {
				// io.ReadFull may suppress an error returned with sufficient bytes.
				return 0, err
			}
		}
		g.payload = max(0, g.payload-int64(n))
		g.body -= int64(n)
		return n, e
	}
	h := make([]byte, tarBlock)
	if _, e := io.ReadFull(g.r, h); e != nil {
		return 0, e
	}
	if bytes.Equal(h, zeroTarBlock[:]) {
		if g.pending {
			return 0, errors.New("orphan PAX metadata")
		}
		g.ended = true
		g.buf = h
		return g.Read(p)
	}
	name, e := tarRawPath(h)
	if e != nil {
		return 0, e
	}
	// Artifacts are below the octal USTAR size limit; binary size encodings
	// and PAX size overrides are neither necessary nor supported.
	sizeField := strings.Trim(string(h[124:136]), " \x00")
	var size int64
	if sizeField != "" {
		for _, c := range sizeField {
			if c < '0' || c > '7' {
				return 0, errors.New("unsupported tar size encoding")
			}
		}
		size, e = strconv.ParseInt(sizeField, 8, 64)
		if e != nil || size > maxExpanded {
			return 0, errors.New("invalid or oversized tar member")
		}
	}
	padded := (size + tarBlock - 1) / tarBlock * tarBlock
	kind := h[156]
	switch kind {
	case 'x':
		// Python's standard PAX pseudo-header is the sole nonportable marker
		// accepted; header names otherwise must be normal safe paths.
		if string(h[257:265]) != "ustar\x0000" || g.pending || size <= 0 || size > maxPAX || (name != "././@PaxHeader" && !safePath(strings.TrimSuffix(name, "/"))) {
			return 0, errors.New("unsupported or repeated PAX header")
		}
		data := make([]byte, padded)
		if _, e := io.ReadFull(g.r, data); e != nil {
			return 0, e
		}
		longPath, e := paxRecords(data[:size])
		if e != nil {
			return 0, e
		}
		if err := checkZeroPadding(data[size:]); err != nil {
			return 0, err
		}
		g.pending, g.longPath = true, longPath
		g.buf = append(h, data...)
	case tarRegular, tarRegularOld, tarDirectory:
		if !safePath(strings.TrimSuffix(name, "/")) {
			return 0, errors.New("unsafe raw tar member name")
		}
		if g.pending && string(h[257:265]) != "ustar\x0000" {
			return 0, errors.New("PAX header must precede a USTAR member")
		}
		if g.longPath != "" && g.longPath != name && !(kind == tarDirectory && strings.TrimSuffix(g.longPath, "/") == strings.TrimSuffix(name, "/")) {
			// PAX writers truncate the raw 100-byte name field for names
			// that cannot fit USTAR. A mismatched/alternate raw name is
			// otherwise invalid, even if the effective PAX name is safe.
			if len(name) != 100 || !strings.HasPrefix(g.longPath, name) {
				return 0, errors.New("PAX path disagrees with raw tar name")
			}
		}
		g.pending, g.longPath = false, ""
		g.buf = h
		g.body, g.payload = padded, size
	default:
		return 0, fmt.Errorf("unsupported raw tar record type %d", kind)
	}
	return g.Read(p)
}

const (
	tarRegular    = '0'
	tarRegularOld = 0
	tarDirectory  = '5'
)

func checkZeroPadding(b []byte) error {
	for _, x := range b {
		if x != 0 {
			return errors.New("nonzero tar member padding")
		}
	}
	return nil
}
