package artifact

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/flate"
	"compress/gzip"
	"encoding/binary"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"testing"
)

func verifyBytes(t *testing.T, target Target, raw []byte) error {
	t.Helper()
	f, err := os.CreateTemp(t.TempDir(), "archive")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err = f.Write(raw); err != nil {
		t.Fatal(err)
	}
	if _, err = f.Seek(0, io.SeekStart); err != nil {
		t.Fatal(err)
	}
	return verifyArchive(f, target, "v1.0.0", "")
}

func paxFixture(t *testing.T, name string, pax map[string]string) []byte {
	t.Helper()
	var b bytes.Buffer
	g := gzip.NewWriter(&b)
	w := tar.NewWriter(g)
	if err := w.WriteHeader(&tar.Header{Name: name, Mode: 0755, Typeflag: tar.TypeReg, Size: 1, Format: tar.FormatPAX, PAXRecords: pax}); err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write([]byte("x")); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if err := g.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func unpackTar(t *testing.T, b []byte) []byte {
	t.Helper()
	r, err := gzip.NewReader(bytes.NewReader(b))
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	raw, err := io.ReadAll(r)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func repackTar(t *testing.T, raw []byte) []byte {
	t.Helper()
	var b bytes.Buffer
	w := gzip.NewWriter(&b)
	if _, err := w.Write(raw); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func repairTarChecksum(h []byte) {
	copy(h[148:156], []byte("        "))
	n := 0
	for _, b := range h[:512] {
		n += int(b)
	}
	copy(h[148:156], []byte(fmt.Sprintf("%06o\x00 ", n)))
}

func TestPAXMetadataAndRawName(t *testing.T) {
	// The portable member may legitimately need PAX path and fractional time.
	name := strings.Repeat("a", 115)
	target := Target{OS: "linux", Format: "tar.gz", Binary: name, Files: []string{name}}
	good := paxFixture(t, name, nil)
	if err := verifyBytes(t, target, good); err != nil {
		t.Fatalf("valid long PAX name: %v", err)
	}
	if err := verifyBytes(t, target, paxFixture(t, name, map[string]string{"mtime": "1700000000.25", "atime": "1700000001.5", "ctime": "1700000002"})); err != nil {
		t.Fatalf("valid PAX times: %v", err)
	}
	for _, key := range []string{"SCHILY.xattr.user.test", "SCHILY.acl.access", "GNU.sparse.map", "LIBARCHIVE.xattr.user.test", "vendor.unknown", "linkpath", "size", "uid"} {
		t.Run(key, func(t *testing.T) {
			// Add a byte-exact raw PAX record. tar.Writer itself refuses or
			// drops some malicious reserved keys, which is not proof that
			// the verifier rejects a crafted archive.
			raw := unpackTar(t, good)
			n, err := strconv.ParseInt(strings.Trim(string(raw[124:136]), " \x00"), 8, 64)
			if err != nil {
				t.Fatal(err)
			}
			record := key + "=non-policy metadata\n"
			size := len(record) + 2
			for size != len(strconv.Itoa(size))+1+len(record) {
				size = len(strconv.Itoa(size)) + 1 + len(record)
			}
			record = fmt.Sprintf("%d %s", size, record)
			if int(n)+len(record) > 512 {
				t.Fatal("unexpected PAX record size")
			}
			copy(raw[512+n:], record)
			copy(raw[124:136], []byte(fmt.Sprintf("%011o\x00", int(n)+len(record))))
			repairTarChecksum(raw[:512])
			if err := verifyBytes(t, target, repackTar(t, raw)); err == nil {
				t.Fatal("unsafe PAX metadata accepted")
			}
		})
	}

	// Replace the truncated raw regular header path with a second path.
	// The PAX path remains valid and the tar checksum is recomputed.
	for _, rawName := range []string{"../outside", "safe-alias"} {
		t.Run("raw-"+rawName, func(t *testing.T) {
			raw := unpackTar(t, good)
			if raw[156] != 'x' {
				t.Fatal("expected PAX extension")
			}
			size, err := strconv.ParseInt(strings.Trim(string(raw[124:136]), " \x00"), 8, 64)
			if err != nil {
				t.Fatal(err)
			}
			off := 512 + int((size+511)/512*512)
			h := raw[off : off+512]
			clear(h[:100])
			copy(h[:100], rawName)
			repairTarChecksum(h)
			if err := verifyBytes(t, target, repackTar(t, raw)); err == nil {
				t.Fatal("ambiguous raw/PAX paths accepted")
			}
		})
	}

	// Ambiguous USTAR magic/version could cause the raw prefix to be
	// interpreted by archive/tar but ignored by a different extractor.
	badFormat := unpackTar(t, good)
	n, err := strconv.ParseInt(strings.Trim(string(badFormat[124:136]), " \x00"), 8, 64)
	if err != nil {
		t.Fatal(err)
	}
	off := 512 + int((n+511)/512*512)
	h := badFormat[off : off+512]
	copy(h[263:265], "01")
	copy(h[345:500], "../outside")
	repairTarChecksum(h)
	if err = verifyBytes(t, target, repackTar(t, badFormat)); err == nil {
		t.Fatal("ambiguous USTAR format accepted")
	}

	// Nonzero bytes hidden in ordinary member padding must not be ignored.
	badPadding := unpackTar(t, good)
	badPadding[off+512+1] = 'X'
	if err = verifyBytes(t, target, repackTar(t, badPadding)); err == nil {
		t.Fatal("nonzero tar padding accepted")
	}

	// Go's PAX reader normally keeps the last value for a repeated key. Both
	// records fit in the original padded header; duplicate interpretation is
	// forbidden regardless of their values.
	raw := unpackTar(t, good)
	size, err := strconv.ParseInt(strings.Trim(string(raw[124:136]), " \x00"), 8, 64)
	if err != nil {
		t.Fatal(err)
	}
	if size*2 > 512 {
		t.Fatal("unexpected PAX record size")
	}
	copy(raw[512+size:512+size*2], raw[512:512+size])
	copy(raw[124:136], []byte(fmt.Sprintf("%011o\x00", size*2)))
	repairTarChecksum(raw[:512])
	if err := verifyBytes(t, target, repackTar(t, raw)); err == nil {
		t.Fatal("duplicate PAX path accepted")
	}
}

// directoryPayloadFixture mutates a real ZIP whose first member is a stored,
// empty, directory. Central and local lengths/CRC agree in every mutation,
// so the test exercises directory content rather than simple header mismatch.
func directoryPayloadFixture(t *testing.T, payload []byte, method uint16, crc uint32) []byte {
	t.Helper()
	var b bytes.Buffer
	z := zip.NewWriter(&b)
	if _, err := z.Create("dir/"); err != nil {
		t.Fatal(err)
	}
	w, err := z.Create("dir/bin.exe")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = w.Write([]byte("binary")); err != nil {
		t.Fatal(err)
	}
	if err = z.Close(); err != nil {
		t.Fatal(err)
	}
	raw := b.Bytes()
	u := binary.LittleEndian
	off := 30 + int(u.Uint16(raw[26:])) + int(u.Uint16(raw[28:]))
	raw = append(append(append([]byte{}, raw[:off]...), payload...), raw[off:]...)
	u.PutUint16(raw[8:], method)
	u.PutUint32(raw[14:], crc)
	u.PutUint32(raw[18:], uint32(len(payload)))
	eocd := len(raw) - 22
	central := int(u.Uint32(raw[eocd+16:])) + len(payload)
	u.PutUint32(raw[eocd+16:], uint32(central))
	u.PutUint16(raw[central+10:], method)
	u.PutUint32(raw[central+16:], crc)
	u.PutUint32(raw[central+20:], uint32(len(payload)))
	next := central + 46 + int(u.Uint16(raw[central+28:])) + int(u.Uint16(raw[central+30:])) + int(u.Uint16(raw[central+32:]))
	u.PutUint32(raw[next+42:], u.Uint32(raw[next+42:])+uint32(len(payload)))
	return raw
}

func deflateBytes(t *testing.T, data []byte) []byte {
	t.Helper()
	var b bytes.Buffer
	w, err := flate.NewWriter(&b, flate.DefaultCompression)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = w.Write(data); err != nil {
		t.Fatal(err)
	}
	if err = w.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func TestZIPDirectoryContent(t *testing.T) {
	target := Target{OS: "windows", Format: "zip", Binary: "dir/bin.exe", Files: []string{"dir/bin.exe"}, RequiredDirectories: []string{"dir"}}
	empty := deflateBytes(t, nil)
	for _, tc := range []struct {
		name    string
		payload []byte
		method  uint16
		crc     uint32
		pass    bool
	}{
		{"empty-store", nil, zip.Store, 0, true},
		{"empty-deflate", empty, zip.Deflate, 0, true},
		{"wrong-crc", nil, zip.Store, 0x12345678, false},
		{"store-payload", []byte("X"), zip.Store, 0, false},
		{"deflate-payload", deflateBytes(t, []byte("X")), zip.Deflate, 0, false},
		{"deflate-trailing", append(append([]byte{}, empty...), 0), zip.Deflate, 0, false},
		{"deflate-truncated", empty[:len(empty)-1], zip.Deflate, 0, false},
		{"unknown-method", nil, 99, 0, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := verifyBytes(t, target, directoryPayloadFixture(t, tc.payload, tc.method, tc.crc))
			if (err == nil) != tc.pass {
				t.Fatalf("pass=%t got=%v", tc.pass, err)
			}
		})
	}
}
