package artifact

import (
	"archive/tar"
	"archive/zip"
	"bufio"
	"compress/flate"
	"compress/gzip"
	"debug/buildinfo"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"sort"
	"strings"
)

type memberSet struct {
	target                      Target
	files, dirs, required, seen map[string]bool
	version, commit             string
}

func newMembers(t Target, version, commit string) *memberSet {
	m := &memberSet{target: t, files: map[string]bool{}, dirs: map[string]bool{}, required: map[string]bool{}, seen: map[string]bool{}, version: version, commit: commit}
	for _, n := range t.Files {
		m.files[n] = true
		for d := path.Dir(n); d != "."; d = path.Dir(d) {
			m.dirs[d] = true
		}
	}
	for _, d := range t.RequiredDirectories {
		m.required[d] = true
	}
	return m
}
func (m *memberSet) mark(n string, dir bool) error {
	if !safePath(n) || m.seen[n] || (dir && !m.dirs[n]) || (!dir && !m.files[n]) {
		return fmt.Errorf("unsafe, duplicate or unexpected archive member %q", n)
	}
	if len(m.seen) >= maxEntries {
		return errors.New("too many archive members")
	}
	m.seen[n] = true
	return nil
}
func (m *memberSet) done() error {
	for n := range m.files {
		if !m.seen[n] {
			return fmt.Errorf("missing archive file %q", n)
		}
	}
	for n := range m.required {
		if !m.seen[n] {
			return fmt.Errorf("missing required archive directory %q", n)
		}
	}
	return nil
}
func (m *memberSet) consume(n string, mode os.FileMode, size int64, r io.Reader) error {
	if err := m.mark(n, false); err != nil {
		return err
	}
	limit := maxSmall
	if n == m.target.Binary {
		limit = maxBinary
	}
	if size <= 0 || size > limit {
		return fmt.Errorf("%q: empty or oversized member", n)
	}
	if n == m.target.Binary && m.target.OS != "windows" && m.target.Format == "tar.gz" && mode.Perm()&0111 == 0 {
		return errors.New("binary is not executable")
	}
	var dst io.Writer = io.Discard
	var tmp *os.File
	if n == m.target.Binary && m.target.BuildInfo != nil {
		var e error
		tmp, e = os.CreateTemp("", "fastrelease-buildinfo-*")
		if e != nil {
			return e
		}
		defer func() { tmp.Close(); os.Remove(tmp.Name()) }()
		dst = tmp
	}
	// Reading one byte beyond the declared size also triggers ZIP CRC checks.
	copied, e := io.Copy(dst, io.LimitReader(r, size+1))
	if e != nil || copied != size {
		return fmt.Errorf("%q: incomplete member or checksum failure", n)
	}
	if tmp != nil {
		return verifyBuildInfo(tmp, m.target, m.version, m.commit)
	}
	return nil
}
func verifyArchive(f *os.File, t Target, version, commit string) error {
	m := newMembers(t, version, commit)
	var e error
	switch t.Format {
	case "tar.gz":
		e = verifyTar(f, m)
	case "zip":
		e = verifyZIP(f, m)
	default:
		return errors.New("unsupported archive format")
	}
	if e != nil {
		return e
	}
	return m.done()
}

// Limit the whole expanded stream, including tar metadata intentionally hidden
// by archive/tar and the padding after EOF. Validate gzip CRC/trailer and reject
// a second gzip member or trailing compressed data.
func verifyTar(f *os.File, m *memberSet) error {
	br := bufio.NewReader(f)
	gz, e := gzip.NewReader(br)
	if e != nil {
		return e
	}
	defer gz.Close()
	gz.Multistream(false)
	bounded := &io.LimitedReader{R: gz, N: maxExpanded + 1}
	tr := tar.NewReader(&tarMetadataReader{r: bounded})
	for {
		before := bounded.N
		hdr, e := tr.Next()
		if e == io.EOF {
			// After a complete member, Next consumes at most 511 bytes of
			// padding before two 512-byte zero end records. An EOF without
			// both end records is not a complete tar archive.
			if before-bounded.N < 1024 {
				return errors.New("missing tar end records")
			}
			break
		}
		if e != nil {
			return e
		}
		for key := range hdr.PAXRecords {
			switch key {
			case "path", "mtime", "atime", "ctime":
			default:
				return fmt.Errorf("unsupported PAX metadata %q", key)
			}
		}
		if hdr.Format == tar.FormatUnknown {
			return errors.New("ambiguous tar member format")
		}
		if hdr.Linkname != "" || hdr.FileInfo().Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 {
			return errors.New("unsupported tar link or special mode")
		}
		switch hdr.Typeflag {
		case tar.TypeDir:
			n := strings.TrimSuffix(hdr.Name, "/")
			if hdr.Size != 0 {
				return errors.New("nonempty directory member")
			}
			if e := m.mark(n, true); e != nil {
				return e
			}
		case tar.TypeReg, tar.TypeRegA:
			if e := m.consume(hdr.Name, hdr.FileInfo().Mode(), hdr.Size, tr); e != nil {
				return e
			}
		default:
			return fmt.Errorf("unsupported tar entry type %d", hdr.Typeflag)
		}
	}
	if _, e := io.Copy(zeroPadding{}, bounded); e != nil {
		return e
	}
	if bounded.N <= 0 {
		return errors.New("oversized expanded tar archive")
	}
	if _, e := br.Peek(1); e != io.EOF {
		return errors.New("trailing compressed data")
	}
	return nil
}

type zeroPadding struct{}

func (zeroPadding) Write(b []byte) (int, error) {
	for _, v := range b {
		if v != 0 {
			return 0, errors.New("nonzero data after tar end")
		}
	}
	return len(b), nil
}

// Reject nonstandard/multi-disk/ZIP64 central directories before constructing
// zip.Reader, which would otherwise allocate for attacker-controlled counts.
// Our compressed/uncompressed and entry limits make ZIP64 unnecessary.
func zipDirectoryBounds(f *os.File, size int64) error {
	n := min(size, int64(65535+22))
	if n < 22 {
		return errors.New("truncated ZIP")
	}
	tail := make([]byte, n)
	if _, e := f.ReadAt(tail, size-n); e != nil {
		return e
	}
	for i := len(tail) - 22; i >= 0; i-- {
		b := tail[i:]
		if binary.LittleEndian.Uint32(b) != 0x06054b50 {
			continue
		}
		if int(binary.LittleEndian.Uint16(b[20:]))+22 != len(b) {
			continue
		}
		entries := binary.LittleEndian.Uint16(b[10:])
		dirsize := int64(binary.LittleEndian.Uint32(b[12:]))
		offset := int64(binary.LittleEndian.Uint32(b[16:]))
		if binary.LittleEndian.Uint16(b[4:]) != 0 || binary.LittleEndian.Uint16(b[6:]) != 0 || binary.LittleEndian.Uint16(b[8:]) != entries || entries == 0 || entries > maxEntries || dirsize > 4<<20 || offset+dirsize != size-n+int64(i) {
			return errors.New("invalid or excessive ZIP directory")
		}
		return zipLocalRecords(f, offset, dirsize, int(entries))
	}
	return errors.New("missing bounded ZIP directory")
}

// Inspect local records as well as the central names: another unzip tool may
// use local header paths instead of central names. Reject unexplained bytes,
// overlaps, orphan local entries and ambiguous alternate path encodings.
func zipLocalRecords(f *os.File, offset, dirsize int64, count int) error {
	central := make([]byte, dirsize)
	if _, err := f.ReadAt(central, offset); err != nil {
		return err
	}
	type record struct{ start, end int64 }
	records := make([]record, 0, count)
	for i := 0; i < count; i++ {
		if len(central) < 46 || binary.LittleEndian.Uint32(central) != 0x02014b50 {
			return errors.New("invalid central ZIP record")
		}
		flags := binary.LittleEndian.Uint16(central[8:])
		method := binary.LittleEndian.Uint16(central[10:])
		crc := binary.LittleEndian.Uint32(central[16:])
		compressed := binary.LittleEndian.Uint32(central[20:])
		unpacked := binary.LittleEndian.Uint32(central[24:])
		nameLen := int(binary.LittleEndian.Uint16(central[28:]))
		extraLen := int(binary.LittleEndian.Uint16(central[30:]))
		commentLen := int(binary.LittleEndian.Uint16(central[32:]))
		start := int64(binary.LittleEndian.Uint32(central[42:]))
		end := 46 + nameLen + extraLen + commentLen
		if flags & ^uint16(0x080e) != 0 || binary.LittleEndian.Uint16(central[34:]) != 0 || end > len(central) || nameLen == 0 || nameLen > 512 || start+30 > offset {
			return errors.New("invalid ZIP central member")
		}
		name := central[46 : 46+nameLen]
		if err := safeZIPExtra(central[46+nameLen : 46+nameLen+extraLen]); err != nil {
			return err
		}
		var local [30]byte
		if _, err := f.ReadAt(local[:], start); err != nil {
			return err
		}
		if binary.LittleEndian.Uint32(local[:]) != 0x04034b50 || binary.LittleEndian.Uint16(local[6:]) != flags || binary.LittleEndian.Uint16(local[8:]) != method ||
			int(binary.LittleEndian.Uint16(local[26:])) != nameLen {
			return errors.New("ZIP local/central header mismatch")
		}
		localExtra := int(binary.LittleEndian.Uint16(local[28:]))
		dataStart := start + 30 + int64(nameLen+localExtra)
		dataEnd := dataStart + int64(compressed)
		if dataEnd > offset {
			return errors.New("ZIP member exceeds central directory offset")
		}
		localName := make([]byte, nameLen+localExtra)
		if _, err := f.ReadAt(localName, start+30); err != nil {
			return err
		}
		if string(localName[:nameLen]) != string(name) {
			return errors.New("ZIP local/central member name mismatch")
		}
		if err := safeZIPExtra(localName[nameLen:]); err != nil {
			return err
		}
		if flags&8 != 0 {
			for _, p := range []struct{ got, want uint32 }{{binary.LittleEndian.Uint32(local[14:]), crc}, {binary.LittleEndian.Uint32(local[18:]), compressed}, {binary.LittleEndian.Uint32(local[22:]), unpacked}} {
				if p.got != 0 && p.got != p.want {
					return errors.New("ZIP local descriptor values contradict central directory")
				}
			}
			// For bounded archives the optional data descriptor consists of
			// CRC-32, compressed size and expanded size (with or without magic).
			var descriptor [16]byte
			n := int(min(offset-dataEnd, int64(len(descriptor))))
			if n < 12 {
				return errors.New("missing ZIP data descriptor")
			}
			if _, err := f.ReadAt(descriptor[:n], dataEnd); err != nil {
				return err
			}
			b := descriptor[:n]
			if binary.LittleEndian.Uint32(b) == 0x08074b50 {
				if n < 16 {
					return errors.New("truncated ZIP data descriptor")
				}
				b = b[4:]
				dataEnd += 4
			}
			if binary.LittleEndian.Uint32(b) != crc || binary.LittleEndian.Uint32(b[4:]) != compressed || binary.LittleEndian.Uint32(b[8:]) != unpacked {
				return errors.New("ZIP data descriptor mismatch")
			}
			dataEnd += 12
		} else if binary.LittleEndian.Uint32(local[14:]) != crc || binary.LittleEndian.Uint32(local[18:]) != compressed || binary.LittleEndian.Uint32(local[22:]) != unpacked {
			return errors.New("ZIP local/central CRC or size mismatch")
		}
		records = append(records, record{start, dataEnd})
		central = central[end:]
	}
	if len(central) != 0 {
		return errors.New("unexpected records in ZIP central directory")
	}
	sort.Slice(records, func(i, j int) bool { return records[i].start < records[j].start })
	end := int64(0)
	for _, entry := range records {
		if entry.start != end {
			return errors.New("unexplained or overlapping ZIP local records")
		}
		end = entry.end
	}
	if end != offset {
		return errors.New("unexpected data before central ZIP directory")
	}
	return nil
}
func safeZIPExtra(raw []byte) error {
	for len(raw) > 0 {
		if len(raw) < 4 {
			return errors.New("truncated ZIP extra field")
		}
		n := int(binary.LittleEndian.Uint16(raw[2:]))
		if len(raw) < 4+n {
			return errors.New("invalid ZIP extra field")
		}
		switch binary.LittleEndian.Uint16(raw) {
		case 0x0001, 0x000d, 0x756e, 0x7075:
			return errors.New("ZIP64 or alternate path/link metadata unsupported")
		}
		raw = raw[4+n:]
	}
	return nil
}
func verifyZIP(f *os.File, m *memberSet) error {
	st, e := f.Stat()
	if e != nil {
		return e
	}
	if e := zipDirectoryBounds(f, st.Size()); e != nil {
		return e
	}
	zr, e := zip.NewReader(f, st.Size())
	if e != nil {
		return e
	}
	if len(zr.File) > maxEntries {
		return errors.New("too many ZIP members")
	}
	var expanded uint64
	for _, z := range zr.File {
		if z.Flags&1 != 0 || z.UncompressedSize64 > uint64(maxExpanded) || z.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 {
			return errors.New("unsafe ZIP member")
		}
		expanded += z.UncompressedSize64
		if expanded > uint64(maxExpanded) {
			return errors.New("oversized expanded ZIP archive")
		}
		if z.FileInfo().IsDir() {
			if z.Mode()&os.ModeType != os.ModeDir || z.UncompressedSize64 != 0 || !strings.HasSuffix(z.Name, "/") {
				return errors.New("invalid ZIP directory")
			}
			if err := verifyZIPDirectory(f, z); err != nil {
				return err
			}
			if e := m.mark(strings.TrimSuffix(z.Name, "/"), true); e != nil {
				return e
			}
			continue
		}
		if !z.Mode().IsRegular() {
			return errors.New("ZIP member is not a regular file")
		}
		r, e := z.Open()
		if e != nil {
			return e
		}
		e = m.consume(z.Name, z.Mode(), int64(z.UncompressedSize64), r)
		closeErr := r.Close()
		if e != nil {
			return e
		}
		if closeErr != nil {
			return closeErr
		}
	}
	return nil
}

// archive/zip intentionally returns EOF immediately for directory readers;
// verify the compressed record itself instead of trusting that shortcut.
func verifyZIPDirectory(f *os.File, z *zip.File) error {
	if z.CRC32 != 0 || z.UncompressedSize64 != 0 {
		return errors.New("ZIP directory has nonempty CRC or size")
	}
	switch z.Method {
	case zip.Store:
		if z.CompressedSize64 != 0 {
			return errors.New("stored ZIP directory has payload")
		}
		return nil
	case zip.Deflate:
		// Empty directory streams are small. Bound malformed streams before
		// decoding and require that the deflate member consumes every byte.
		const maxDirectoryCompressed = 64 << 10
		if z.CompressedSize64 == 0 || z.CompressedSize64 > maxDirectoryCompressed {
			return errors.New("invalid compressed ZIP directory size")
		}
		start, err := z.DataOffset()
		if err != nil {
			return err
		}
		br := bufio.NewReader(io.NewSectionReader(f, start, int64(z.CompressedSize64)))
		zr := flate.NewReader(br)
		var one [1]byte
		n, err := io.ReadFull(zr, one[:])
		ce := zr.Close()
		if n != 0 || err != io.EOF || ce != nil {
			return errors.New("ZIP directory does not decompress to empty")
		}
		if _, err := br.Peek(1); err != io.EOF {
			return errors.New("trailing data in compressed ZIP directory")
		}
		return nil
	default:
		return errors.New("unsupported ZIP directory compression")
	}
}

func within(name, prefix string) bool { return name == prefix || strings.HasPrefix(name, prefix+"/") }
func verifyBuildInfo(f *os.File, t Target, version, commit string) error {
	spec := t.BuildInfo
	info, e := buildinfo.Read(f)
	if e != nil {
		return fmt.Errorf("read Go binary build information: %w", e)
	}
	expandVersion := func(s string) (string, error) {
		return expand(s, "{version}", version, "{version_no_v}", strings.TrimPrefix(version, "v"), "{commit}", commit)
	}
	ver, e := expandVersion(spec.Version)
	if e != nil {
		return e
	}
	if info.Main.Path != spec.Module || info.Main.Version != ver || (spec.Path != "" && info.Path != spec.Path) || info.Main.Replace != nil {
		return errors.New("Go binary main module identity mismatch or replacement")
	}
	if spec.RequireSum && !moduleSumRE.MatchString(info.Main.Sum) {
		return errors.New("Go binary main module checksum missing")
	}
	deps := map[string]string{info.Main.Path: info.Main.Version}
	for _, d := range info.Deps {
		if d == nil || d.Path == "" || deps[d.Path] != "" || d.Replace != nil {
			return errors.New("ambiguous or replaced Go dependency")
		}
		deps[d.Path] = d.Version
	}
	for name, pin := range spec.Dependencies {
		want, e := expandVersion(pin)
		if e != nil {
			return e
		}
		got, ok := deps[name]
		if !ok || got != want {
			return fmt.Errorf("Go binary dependency %s has wrong version or is missing", name)
		}
	}
	for name, pin := range deps {
		for _, denied := range spec.ForbidModules {
			if denied == "" || within(name, denied) {
				return fmt.Errorf("forbidden Go binary dependency %s", name)
			}
		}
		if spec.SameVersionPrefix != "" && within(name, spec.SameVersionPrefix) && pin != ver {
			return fmt.Errorf("Go binary linked module %s has mismatched version", name)
		}
	}
	settings := map[string]string{}
	for _, s := range info.Settings {
		if _, dup := settings[s.Key]; dup {
			return errors.New("ambiguous Go build settings")
		}
		settings[s.Key] = s.Value
	}
	if settings["GOOS"] != t.OS || settings["GOARCH"] != t.Arch {
		return errors.New("Go binary platform mismatch")
	}
	if spec.CGO != nil && settings["CGO_ENABLED"] != *spec.CGO {
		return errors.New("Go binary CGO setting mismatch")
	}
	if spec.Tags != nil && settings["-tags"] != *spec.Tags {
		return errors.New("Go binary build tags mismatch")
	}
	if spec.RequireVCSRevision && (settings["vcs.revision"] != commit || settings["vcs.modified"] != "false") {
		return errors.New("Go binary VCS revision mismatch or dirty build")
	}
	return nil
}
