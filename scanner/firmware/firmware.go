// Package firmware looks inside a firmware image.
//
// A router, NAS or IoT image is a container: a filesystem, an archive or a
// compressed stream with the real content somewhere inside it. Scanning the
// image as one blob finds the container's bytes and nothing else. This package
// finds the containers — squashfs, cramfs, jffs2, ext, FAT, gzip, zip, tar,
// xz, zstd, LZMA, uImage, ISO — and extracts the members of the formats the
// engine can already read, so the ordinary detectors can run over what is
// inside rather than over the image as a whole.
//
// What it does not do is guess. A container it cannot open is reported with
// its offset and the reason it was not opened, never as an empty result: a
// firmware image whose filesystem was not unpacked is an image nothing was
// measured in.
package firmware

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"

	"github.com/klauspost/compress/zstd"

	"github.com/s-b-repo/cau/internal/lzma"
)

// Limits bound what one look inside may cost. A firmware image is
// operator-supplied content, and the extraction must not be a way to make the
// engine allocate without limit.
type Limits struct {
	// MaxContainers caps how many containers are reported.
	MaxContainers int
	// MaxMembers caps how many members are extracted.
	MaxMembers int
	// MaxMemberBytes caps one extracted member.
	MaxMemberBytes int64
	// MaxTotalBytes caps everything extracted together.
	MaxTotalBytes int64
}

// DefaultLimits are the bounds the command uses.
func DefaultLimits() Limits {
	return Limits{
		MaxContainers:  64,
		MaxMembers:     512,
		MaxMemberBytes: 16 << 20,
		MaxTotalBytes:  256 << 20,
	}
}

// Container is one filesystem or archive found inside an image.
type Container struct {
	// Format is the container's name ("squashfs", "gzip", "zip", ...).
	Format string `json:"format"`
	// Offset is where the container starts in the image.
	Offset int64 `json:"offset"`
	// Size is the container's length when it is known, 0 when it is not.
	Size int64 `json:"size,omitempty"`
	// Opened says whether the container's members were extracted.
	Opened bool `json:"opened"`
	// Members is how many members were extracted from it.
	Members int `json:"members,omitempty"`
	// Note says what was not opened and why.
	Note string `json:"note,omitempty"`
}

// Member is one extracted file.
type Member struct {
	// Container is the container the member came from.
	Container string `json:"container"`
	// Path is the member's path inside the container.
	Path string `json:"path"`
	// Size is the member's length.
	Size int64 `json:"size"`
	// Data is the member's content.
	Data []byte `json:"-"`
}

// Image is the result of looking inside one image.
type Image struct {
	Path string `json:"path"`
	Size int64  `json:"size"`
	// Containers are the containers found, in the order they appear.
	Containers []Container `json:"containers"`
	// Members are the extracted files.
	Members []Member `json:"members"`
	// Truncated says a cap stopped the work: more containers or members
	// exist than are reported.
	Truncated bool `json:"truncated,omitempty"`
	// Notes carry what could not be done.
	Notes []string `json:"notes,omitempty"`
}

// magic is one container signature.
type magic struct {
	format string
	// pattern is the signature.
	pattern []byte
	// at is where the signature sits inside the container (0 for the start,
	// 257 for a tar header, 1080 for an ext superblock, 0x8001 for an ISO).
	at int64
	// note says why the container is not opened.
	note string
}

// magics are the container signatures this package knows.
//
// The offsets are the signatures' places inside their container: a tar's
// "ustar" sits 257 bytes into the archive, an ext superblock's magic sits at
// 1080, an ISO's at 0x8001. A signature found at position i therefore marks a
// container that starts at i - at.
var magics = []magic{
	{format: "squashfs", pattern: []byte("hsqs")},
	{format: "squashfs", pattern: []byte("sqsh")},
	{format: "cramfs", pattern: []byte{0x45, 0x3d, 0xcd, 0x28}},
	{format: "jffs2", pattern: []byte{0x85, 0x19}},
	{format: "gzip", pattern: []byte{0x1f, 0x8b}},
	{format: "zip", pattern: []byte("PK\x03\x04")},
	{format: "xz", pattern: []byte{0xfd, '7', 'z', 'X', 'Z', 0x00}},
	{format: "zstd", pattern: []byte{0x28, 0xb5, 0x2f, 0xfd}},
	{format: "lzma", pattern: []byte{0x5d, 0x00, 0x00}},
	{format: "uImage", pattern: []byte{0x27, 0x05, 0x19, 0x56}},
	{format: "ext2/3/4", pattern: []byte{0x53, 0xef}, at: 1080},
	{format: "iso", pattern: []byte("CD001"), at: 0x8001},
	{format: "tar", pattern: []byte("ustar"), at: 257},
	{format: "cpio", pattern: []byte("070701")},
	{format: "cpio", pattern: []byte("070702")},
	{format: "fat", pattern: []byte("FAT32   "), at: 82},
	{format: "fat", pattern: []byte("FAT16   "), at: 54},
	{format: "fat", pattern: []byte("FAT12   "), at: 54},
}

// Analyze looks inside an image and extracts what it can.
//
// The image is read, never executed, and the members are handed back as
// bytes: what happens to them is the caller's business.
func Analyze(data []byte, path string, limits Limits) *Image {
	if limits.MaxContainers <= 0 {
		limits = DefaultLimits()
	}
	img := &Image{Path: path, Size: int64(len(data))}
	seen := map[string]bool{}
	total := int64(0)

	for _, m := range magics {
		for off := 0; off < len(data); {
			i := bytes.Index(data[off:], m.pattern)
			if i < 0 {
				break
			}
			pos := int64(off + i)
			off += i + 1
			start := pos - m.at
			if start < 0 {
				continue
			}
			if m.format == "fat" && !validFATBootSector(data, start) {
				continue
			}
			key := fmt.Sprintf("%s@%d", m.format, start)
			if seen[key] {
				continue
			}
			seen[key] = true
			if len(img.Containers) >= limits.MaxContainers {
				img.Truncated = true
				img.Notes = append(img.Notes, fmt.Sprintf("more than %d containers in the image; the rest are not listed", limits.MaxContainers))
				break
			}
			c := Container{Format: m.format, Offset: start, Note: m.note}
			members, skipped, err := extract(data, m.format, start, limits, &total)
			switch {
			case err != nil && !errors.Is(err, errNotOpenable):
				c.Note = err.Error()
			case err == nil:
				c.Opened = true
				c.Members = len(members)
				for _, mem := range members {
					img.Members = append(img.Members, mem)
				}
				if skipped > 0 {
					// A member that could not be read is a coverage gap, and
					// it is said so rather than counted as an empty member.
					c.Note = fmt.Sprintf("%d member(s) could not be read", skipped)
				}
			}
			if !c.Opened && c.Note == "" {
				c.Note = "this container format is identified but not opened by this build"
			}
			img.Containers = append(img.Containers, c)
		}
	}

	sort.SliceStable(img.Containers, func(i, j int) bool {
		if img.Containers[i].Offset != img.Containers[j].Offset {
			return img.Containers[i].Offset < img.Containers[j].Offset
		}
		return img.Containers[i].Format < img.Containers[j].Format
	})
	return img
}

// errNotOpenable says the container was found and nothing was read out of it.
var errNotOpenable = fmt.Errorf("the container format is identified but not opened by this build")

// extract reads the members out of a container at the given offset.
func extract(data []byte, format string, start int64, limits Limits, total *int64) ([]Member, int, error) {
	switch format {
	case "gzip":
		m, err := extractGzip(data, start, limits, total)
		return unpackNestedContainer(m, limits, total), 0, err
	case "xz":
		m, err := extractXZ(data, start, limits, total)
		return unpackNestedContainer(m, limits, total), 0, err
	case "zstd":
		m, err := extractZstd(data, start, limits, total)
		return unpackNestedContainer(m, limits, total), 0, err
	case "lzma":
		m, err := extractLZMA(data, start, limits, total)
		return unpackNestedContainer(m, limits, total), 0, err
	case "zip":
		m, skipped, err := extractZip(data, start, limits, total)
		return m, skipped, err
	case "tar":
		m, skipped, err := extractTar(data, start, limits, total)
		return m, skipped, err
	case "cpio":
		m, skipped, err := extractCPIO(data, start, limits, total)
		return m, skipped, err
	}
	return nil, 0, errNotOpenable
}

func validFATBootSector(data []byte, start int64) bool {
	if start < 0 || start+512 > int64(len(data)) {
		return false
	}
	return data[start+510] == 0x55 && data[start+511] == 0xAA
}

// unpackNestedContainer inspects a single decompressed stream member (gzip, xz,
// zstd, lzma) for a nested tar or SVR4 newc CPIO archive (e.g. Linux initramfs
// .cpio.gz/.cpio.xz or .tar.gz firmware updates) and expands its regular files.
func unpackNestedContainer(members []Member, limits Limits, total *int64) []Member {
	if len(members) != 1 || len(members[0].Data) < 110 {
		return members
	}
	payload := members[0].Data
	prefix := members[0].Path + "/"
	var inner []Member
	var err error
	switch {
	case len(payload) >= 263 && bytes.Equal(payload[257:262], []byte("ustar")):
		inner, _, err = extractTar(payload, 0, limits, total)
	case bytes.HasPrefix(payload, []byte("070701")) || bytes.HasPrefix(payload, []byte("070702")):
		inner, _, err = extractCPIO(payload, 0, limits, total)
	default:
		return members
	}
	if err != nil || len(inner) == 0 {
		return members
	}
	for i := range inner {
		inner[i].Container = members[0].Container + "+" + inner[i].Container
		inner[i].Path = prefix + strings.TrimPrefix(inner[i].Path, "/")
	}
	return inner
}

// extractLZMA decodes a standalone LZMA1 stream (the classic 13-byte header
// format common in router/embedded firmware images).
func extractLZMA(data []byte, start int64, limits Limits, total *int64) ([]Member, error) {
	if start >= int64(len(data)) {
		return nil, fmt.Errorf("the lzma member starts past the end of the image")
	}
	limit, memberCap, remaining, err := streamLimit(limits, total)
	if err != nil {
		return nil, err
	}
	if limit > 1<<31-1 {
		limit = 1<<31 - 1
	}
	out, err := lzma.DecodeAlone(data[start:], int(limit))
	if errors.Is(err, lzma.ErrTooLarge) {
		*total += limit + 1
		return nil, budgetError("lzma", limits, memberCap, remaining)
	}
	if err != nil {
		return nil, fmt.Errorf("the lzma member does not decode: %w", err)
	}
	*total += int64(len(out))
	return []Member{{Container: "lzma", Path: fmt.Sprintf("lzma@%d", start), Size: int64(len(out)), Data: out}}, nil
}

// extractCPIO reads regular files from an SVR4 newc / CRC CPIO archive
// ("070701" / "070702"), the format Linux initramfs images use.
func extractCPIO(data []byte, start int64, limits Limits, total *int64) ([]Member, int, error) {
	if start < 0 || start+110 > int64(len(data)) {
		return nil, 0, fmt.Errorf("truncated cpio header")
	}
	pos := int(start)
	var out []Member
	skipped := 0
	for pos+110 <= len(data) {
		magic := string(data[pos : pos+6])
		if magic != "070701" && magic != "070702" {
			if len(out) == 0 {
				return nil, 0, fmt.Errorf("invalid cpio magic")
			}
			break
		}
		mode, err1 := strconv.ParseUint(string(data[pos+14:pos+22]), 16, 32)
		fileSize, err2 := strconv.ParseUint(string(data[pos+54:pos+62]), 16, 64)
		nameSize, err3 := strconv.ParseUint(string(data[pos+94:pos+102]), 16, 64)
		if err1 != nil || err2 != nil || err3 != nil || nameSize == 0 || nameSize > 4096 {
			if len(out) == 0 {
				return nil, 0, fmt.Errorf("malformed cpio header fields")
			}
			skipped++
			break
		}
		nameStart := pos + 110
		nameEnd := nameStart + int(nameSize)
		if nameEnd > len(data) {
			break
		}
		name := strings.TrimRight(string(data[nameStart:nameEnd]), "\x00")
		dataStart := (nameEnd + 3) &^ 3
		if name == "TRAILER!!!" {
			break
		}
		if dataStart > len(data) || fileSize > uint64(len(data)-dataStart) {
			skipped++
			break
		}
		dataEnd := dataStart + int(fileSize)
		nextPos := (dataEnd + 3) &^ 3
		// Regular file: S_IFMT (0170000) == S_IFREG (0100000)
		if mode&0o170000 == 0o100000 {
			if len(out) >= limits.MaxMembers {
				break
			}
			remaining := remainingBudget(limits, total)
			if int64(fileSize) > limits.MaxMemberBytes {
				skipped++
			} else if int64(fileSize) > remaining {
				return out, skipped, fmt.Errorf("the extraction budget of %d bytes is spent", limits.MaxTotalBytes)
			} else {
				cp := make([]byte, int(fileSize))
				copy(cp, data[dataStart:dataEnd])
				*total += int64(len(cp))
				out = append(out, Member{Container: "cpio", Path: name, Size: int64(len(cp)), Data: cp})
			}
		}
		if nextPos < 0 || nextPos <= pos {
			break
		}
		pos = nextPos
	}
	if len(out) == 0 {
		return nil, skipped, fmt.Errorf("the cpio archive holds no regular files")
	}
	return out, skipped, nil
}

// remainingBudget is the extraction budget left, floored at zero.
func remainingBudget(limits Limits, total *int64) int64 {
	if r := limits.MaxTotalBytes - *total; r > 0 {
		return r
	}
	return 0
}

// extractGzip inflates one gzip member and reports where it ended. Inflation
// is charged to the shared total budget as it streams: the limit reader is
// sized by the smaller of the member budget and the remaining total budget,
// so an oversized member stops at the wall instead of inflating to the
// member cap and being judged afterwards. Bytes actually inflated are
// charged even when the member is then refused as oversized.
func extractGzip(data []byte, start int64, limits Limits, total *int64) ([]Member, error) {
	if start >= int64(len(data)) {
		return nil, fmt.Errorf("the gzip member starts past the end of the image")
	}
	zr, err := gzip.NewReader(bytes.NewReader(data[start:]))
	if err != nil {
		return nil, fmt.Errorf("the gzip member does not open: %w", err)
	}
	defer zr.Close()
	// One member, not a stream: the bytes after the member in an image are
	// the next thing in the image, not a second gzip member.
	zr.Multistream(false)
	remaining := remainingBudget(limits, total)
	if remaining <= 0 {
		return nil, fmt.Errorf("the extraction budget of %d bytes is spent", limits.MaxTotalBytes)
	}
	limit := limits.MaxMemberBytes
	if remaining < limit {
		limit = remaining
	}
	out, err := io.ReadAll(io.LimitReader(zr, limit+1))
	*total += int64(len(out)) // charge what was actually inflated, success or refusal
	if err != nil {
		return nil, fmt.Errorf("the gzip member does not inflate: %w", err)
	}
	if int64(len(out)) > limits.MaxMemberBytes {
		return nil, fmt.Errorf("the gzip member is larger than the %d byte member budget", limits.MaxMemberBytes)
	}
	if int64(len(out)) > limit {
		return nil, fmt.Errorf("the extraction budget of %d bytes is spent", limits.MaxTotalBytes)
	}
	return []Member{{Container: "gzip", Path: fmt.Sprintf("gzip@%d", start), Size: int64(len(out)), Data: out}}, nil
}

// streamLimit resolves the shared extraction budgets for one streaming
// member: the member cap and the remaining total budget. It returns the
// effective decode limit (the smaller of the two) and both inputs so a
// refusal can name the budget that actually stopped it.
func streamLimit(limits Limits, total *int64) (limit, memberCap, remaining int64, err error) {
	remaining = remainingBudget(limits, total)
	if remaining <= 0 {
		return 0, limits.MaxMemberBytes, 0, fmt.Errorf("the extraction budget of %d bytes is spent", limits.MaxTotalBytes)
	}
	limit = limits.MaxMemberBytes
	if remaining < limit {
		limit = remaining
	}
	return limit, limits.MaxMemberBytes, remaining, nil
}

// budgetError names the budget a stream member ran into: the member cap
// when it is the tighter bound, the shared total otherwise.
func budgetError(format string, limits Limits, memberCap, remaining int64) error {
	if memberCap <= remaining {
		return fmt.Errorf("the %s member is larger than the %d byte member budget", format, memberCap)
	}
	return fmt.Errorf("the extraction budget of %d bytes is spent", limits.MaxTotalBytes)
}

// extractXZ decodes the single xz stream at start. internal/lzma.DecodeOne
// verifies the stream (header CRCs, block checks, index, footer) and
// reports the exact stream length, so the bytes after it in the image are
// never mistaken for a second stream or for corruption.
func extractXZ(data []byte, start int64, limits Limits, total *int64) ([]Member, error) {
	if start >= int64(len(data)) {
		return nil, fmt.Errorf("the xz member starts past the end of the image")
	}
	limit, memberCap, remaining, err := streamLimit(limits, total)
	if err != nil {
		return nil, err
	}
	if limit > 1<<31-1 {
		limit = 1<<31 - 1
	}
	out, _, err := lzma.DecodeOne(data[start:], int(limit))
	if errors.Is(err, lzma.ErrTooLarge) {
		*total += limit + 1 // at least this much was inflated before refusal
		return nil, budgetError("xz", limits, memberCap, remaining)
	}
	if err != nil {
		return nil, fmt.Errorf("the xz member does not decode: %w", err)
	}
	*total += int64(len(out))
	return []Member{{Container: "xz", Path: fmt.Sprintf("xz@%d", start), Size: int64(len(out)), Data: out}}, nil
}

// extractZstd decodes the single zstd frame at start. The frame's exact
// on-disk length is walked from its block headers first (zstdFrameLen), so
// the decoder sees precisely one frame: trailing image bytes are neither
// fed to it as a corrupt next frame nor silently swallowed.
func extractZstd(data []byte, start int64, limits Limits, total *int64) ([]Member, error) {
	if start >= int64(len(data)) {
		return nil, fmt.Errorf("the zstd member starts past the end of the image")
	}
	frameLen, err := zstdFrameLen(data[start:])
	if err != nil {
		return nil, fmt.Errorf("the zstd member does not frame: %w", err)
	}
	limit, memberCap, remaining, err := streamLimit(limits, total)
	if err != nil {
		return nil, err
	}
	dec, err := zstd.NewReader(bytes.NewReader(data[start:start+int64(frameLen)]), zstd.WithDecoderConcurrency(1))
	if err != nil {
		return nil, fmt.Errorf("the zstd member does not open: %w", err)
	}
	defer dec.Close()
	out, err := io.ReadAll(io.LimitReader(dec, limit+1))
	*total += int64(len(out)) // charge what was actually inflated, success or refusal
	if err != nil {
		return nil, fmt.Errorf("the zstd member does not decode: %w", err)
	}
	if int64(len(out)) > memberCap {
		return nil, budgetError("zstd", limits, memberCap, remaining)
	}
	if int64(len(out)) > limit {
		return nil, budgetError("zstd", limits, memberCap, remaining)
	}
	return []Member{{Container: "zstd", Path: fmt.Sprintf("zstd@%d", start), Size: int64(len(out)), Data: out}}, nil
}

// zstdFrameLen walks one zstd frame's header and block headers to find the
// frame's exact on-disk length without decoding it. Skippable frames
// (magic 0x184D2A50–5F) are returned whole. Block walking needs no content
// understanding: each block is a 3-byte little-endian header (last-block
// bit, 2-bit type, 21-bit size) followed by its on-disk bytes — 1 byte for
// RLE blocks, BlockSize bytes otherwise — plus an optional 4-byte content
// checksum after the last block.
func zstdFrameLen(b []byte) (int64, error) {
	if len(b) < 4 {
		return 0, fmt.Errorf("truncated frame magic")
	}
	magic := binary.LittleEndian.Uint32(b)
	if magic >= 0x184D2A50 && magic <= 0x184D2A5F {
		if len(b) < 8 {
			return 0, fmt.Errorf("truncated skippable frame")
		}
		n := int64(binary.LittleEndian.Uint32(b[4:8]))
		if n < 0 || 8+n > int64(len(b)) {
			return 0, fmt.Errorf("skippable frame overruns the image")
		}
		return 8 + n, nil
	}
	if magic != 0xFD2FB528 {
		return 0, fmt.Errorf("not a zstd frame")
	}
	if len(b) < 5 {
		return 0, fmt.Errorf("truncated frame header")
	}
	fhd := b[4]
	pos := 5
	// Frame_Content_Size field: the flag stores a field LENGTH code
	// (0,1,2,3 → 0,2,4,8 bytes), not the size itself.
	pos += []int{0, 2, 4, 8}[fhd>>6]
	if fhd&0x20 == 0 { // not Single_Segment: a Window_Descriptor follows
		pos++
	}
	pos += []int{0, 1, 2, 4}[fhd&0x03] // Dictionary_ID field
	if pos > len(b) {
		return 0, fmt.Errorf("truncated frame header")
	}
	for {
		if pos+3 > len(b) {
			return 0, fmt.Errorf("truncated block header")
		}
		h := uint32(b[pos]) | uint32(b[pos+1])<<8 | uint32(b[pos+2])<<16
		pos += 3
		last := h&1 == 1
		blockType := (h >> 1) & 3
		blockSize := int64(h >> 3)
		switch blockType {
		case 1: // RLE: one byte on disk regardless of regenerated size
			pos++
		case 3:
			return 0, fmt.Errorf("reserved block type")
		default: // Raw or Compressed: BlockSize bytes on disk
			pos += int(blockSize)
		}
		if pos > len(b) {
			return 0, fmt.Errorf("block overruns the image")
		}
		if last {
			break
		}
	}
	if fhd&0x04 != 0 { // Content_Checksum_Flag: 4-byte frame checksum
		pos += 4
		if pos > len(b) {
			return 0, fmt.Errorf("truncated frame checksum")
		}
	}
	return int64(pos), nil
}

// extractZip reads the members of one zip archive.
//
// The archive's own bounds are found from its end-of-central-directory record:
// the directory sits at a known distance from the end, which is what makes an
// archive embedded in an image readable without knowing where it starts.
func extractZip(data []byte, start int64, limits Limits, total *int64) ([]Member, int, error) {
	end, err := zipEnd(data, start)
	if err != nil {
		return nil, 0, err
	}
	slice := data[start:end]
	// Pre-count the central directory before zip.NewReader materialises one
	// entry per record (mirrors scanner/archive.countZipMembers): a
	// directory claiming millions of records must not allocate them all
	// before any cap is consulted. When the pre-count cannot place the
	// directory, zip.NewReader still gets its attempt.
	if n, located := countZipMembersLocal(slice, maxZipPrecount); located && n > maxZipPrecount {
		return nil, 0, fmt.Errorf("the zip central directory declares at least %d entries, over the %d entry pre-count bound; not opened", n, maxZipPrecount)
	}
	zr, err := zip.NewReader(bytes.NewReader(slice), int64(len(slice)))
	if err != nil {
		return nil, 0, fmt.Errorf("the zip archive does not open: %w", err)
	}
	var out []Member
	skipped := 0
	for _, f := range zr.File {
		if f.FileInfo().IsDir() {
			continue
		}
		if len(out) >= limits.MaxMembers {
			break
		}
		rc, err := f.Open()
		if err != nil {
			skipped++
			continue
		}
		// Charge as it streams, sized by the remaining total budget (see
		// extractGzip); bytes inflated for a refused member are charged.
		remaining := remainingBudget(limits, total)
		limit := limits.MaxMemberBytes
		if remaining < limit {
			limit = remaining
		}
		content, err := io.ReadAll(io.LimitReader(rc, limit+1))
		rc.Close()
		*total += int64(len(content))
		if err != nil {
			skipped++
			continue
		}
		if int64(len(content)) > limits.MaxMemberBytes {
			skipped++
			continue
		}
		if int64(len(content)) > limit {
			return out, skipped, fmt.Errorf("the extraction budget of %d bytes is spent", limits.MaxTotalBytes)
		}
		out = append(out, Member{Container: "zip", Path: f.Name, Size: int64(len(content)), Data: content})
	}
	return out, skipped, nil
}

// maxZipPrecount bounds the central-directory records zip.NewReader may
// materialise for one embedded archive.
const maxZipPrecount = 65536

// countZipMembersLocal counts central-directory records in slice without
// allocating per record, stopping one past cap. It mirrors
// scanner/archive.countZipMembers: locate the end-of-central-directory,
// follow Zip64 saturation through the locator, and count records from both
// plausible directory starts (size-derived and declared offset), taking
// the larger count. located is false when no directory can be placed, in
// which case the caller falls back to zip.NewReader.
func countZipMembersLocal(b []byte, capN int) (int, bool) {
	eocd := -1
	for i := len(b) - 22; i >= 0; i-- {
		if le32(b, i) == 0x06054b50 && i+22+int(le16(b, i+20)) <= len(b) {
			eocd = i
			break
		}
	}
	if eocd < 0 {
		return 0, false
	}
	end := eocd
	offset := uint64(le32(b, end+16))
	size := uint64(le32(b, end+12))
	entries := uint64(le16(b, end+10))
	if offset == 0xffffffff || size == 0xffffffff || entries == 0xffff {
		loc := end - 20
		if loc >= 0 && le32(b, loc) == 0x07064b50 && le32(b, loc+4) == 0 && le32(b, loc+16) == 1 {
			pos := le64(b, loc+8)
			if len(b) >= 56 && pos <= uint64(len(b)-56) && le32(b, int(pos)) == 0x06064b50 { // audit:ok guarded by len(b) >= 56
				end = int(pos)
				offset = le64(b, end+48)
				size = le64(b, end+40)
			}
		}
	}
	if size > uint64(end) {
		return 0, false
	}
	start := end - int(size)
	n := countZipRecordsLocal(b, start, capN)
	if offset < uint64(start) && n <= capN {
		if m := countZipRecordsLocal(b, int(offset), capN); m > n {
			n = m
		}
	}
	return n, true
}

func countZipRecordsLocal(b []byte, offset, capN int) int {
	n := 0
	for p := offset; p <= len(b)-46; {
		if le32(b, p) != 0x02014b50 {
			break
		}
		step := 46 + int(le16(b, p+28)) + int(le16(b, p+30)) + int(le16(b, p+32))
		if step > len(b)-p {
			break
		}
		p += step
		n++
		if n > capN {
			break
		}
	}
	return n
}

func le16(b []byte, off int) uint16 {
	if off < 0 || off+2 > len(b) {
		return 0
	}
	return binary.LittleEndian.Uint16(b[off:])
}

func le32(b []byte, off int) uint32 {
	if off < 0 || off+4 > len(b) {
		return 0
	}
	return binary.LittleEndian.Uint32(b[off:])
}

func le64(b []byte, off int) uint64 {
	if off < 0 || off+8 > len(b) {
		return 0
	}
	return binary.LittleEndian.Uint64(b[off:])
}

// zipEnd finds where the zip archive that starts at start ends.
//
// The end-of-central-directory record is the last one in the image that
// carries the "PK\x05\x06" signature and a comment length that reaches the
// end of the image, so a zip embedded in a larger file is found rather than
// guessed at.
func zipEnd(data []byte, start int64) (int64, error) {
	const sig = "PK\x05\x06"
	for i := len(data) - 22; i >= int(start); i-- {
		if !bytes.HasPrefix(data[i:], []byte(sig)) {
			continue
		}
		commentLen := int64(binary.LittleEndian.Uint16(data[i+20 : i+22]))
		if int64(i)+22+commentLen != int64(len(data)) {
			continue
		}
		cdSize := int64(binary.LittleEndian.Uint32(data[i+12 : i+16]))
		cdOff := int64(binary.LittleEndian.Uint32(data[i+16 : i+20]))
		// The directory sits at cdOff from the archive's start and is cdSize
		// long, and the record is 22 bytes plus its comment long.
		archiveStart := int64(i) - cdSize - cdOff
		if archiveStart < start {
			// The offsets are relative to something else (a zip written
			// with absolute offsets): fall back to the signature's own
			// position.
			archiveStart = start
		}
		return int64(i) + 22 + commentLen, nil
	}
	return 0, fmt.Errorf("the zip archive has no end-of-central-directory record")
}

// extractTar reads the members of one tar archive.
func extractTar(data []byte, start int64, limits Limits, total *int64) ([]Member, int, error) {
	slice := data[start:]
	tr := tar.NewReader(bytes.NewReader(slice))
	var out []Member
	skipped := 0
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			if len(out) == 0 {
				return nil, 0, fmt.Errorf("the tar archive does not read: %w", err)
			}
			skipped++
			break
		}
		if hdr.Typeflag != tar.TypeReg {
			continue
		}
		if len(out) >= limits.MaxMembers {
			break
		}
		// Charge as it streams, sized by the remaining total budget (see
		// extractGzip); bytes read for a refused member are charged.
		remaining := remainingBudget(limits, total)
		limit := limits.MaxMemberBytes
		if remaining < limit {
			limit = remaining
		}
		content, err := io.ReadAll(io.LimitReader(tr, limit+1))
		*total += int64(len(content))
		if err != nil {
			skipped++
			continue
		}
		if int64(len(content)) > limits.MaxMemberBytes {
			skipped++
			continue
		}
		if int64(len(content)) > limit {
			return out, skipped, fmt.Errorf("the extraction budget of %d bytes is spent", limits.MaxTotalBytes)
		}
		out = append(out, Member{Container: "tar", Path: hdr.Name, Size: int64(len(content)), Data: content})
	}
	if len(out) == 0 {
		return nil, skipped, fmt.Errorf("the tar archive holds no regular files")
	}
	return out, skipped, nil
}
