package firmware

import (
	"bytes"
	"os"
	"strings"
	"testing"

	"github.com/klauspost/compress/zstd"

	"github.com/s-b-repo/cau/internal/lzma"
)

// An xz stream embedded in an image is found and decoded, with the bytes
// after it (the rest of the image) left alone.
func TestFindsAndOpensAnXZMember(t *testing.T) {
	raw, err := os.ReadFile("../../internal/lzma/testdata/text.crc32.xz")
	if err != nil {
		t.Fatal(err)
	}
	want, err := lzma.Decode(raw, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	image := append([]byte("PADDING BEFORE"), raw...)
	image = append(image, []byte("TRAILING")...)

	img := Analyze(image, "test.bin", DefaultLimits())
	var c *Container
	for i := range img.Containers {
		if img.Containers[i].Format == "xz" {
			c = &img.Containers[i]
			break
		}
	}
	if c == nil {
		t.Fatalf("no xz container found in %+v", img.Containers)
	}
	if !c.Opened {
		t.Fatalf("the xz member was not opened: %s", c.Note)
	}
	if len(img.Members) != 1 || !bytes.Equal(img.Members[0].Data, want) {
		t.Fatalf("members = %+v, want the decoded xz text", img.Members)
	}
}

// A zstd frame embedded in an image is found, framed exactly, and decoded.
func TestFindsAndOpensAZstdMember(t *testing.T) {
	payload := []byte("firmware zstd payload repeated repeated repeated")
	var buf bytes.Buffer
	enc, err := zstd.NewWriter(&buf)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := enc.Write(payload); err != nil {
		t.Fatal(err)
	}
	if err := enc.Close(); err != nil {
		t.Fatal(err)
	}
	// The frame walker must land exactly on the encoder's frame end.
	n, err := zstdFrameLen(buf.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	if int(n) != buf.Len() {
		t.Fatalf("zstdFrameLen = %d, encoder wrote %d bytes", n, buf.Len())
	}

	image := append([]byte("PADDING BEFORE"), buf.Bytes()...)
	image = append(image, []byte("TRAILING")...)

	img := Analyze(image, "test.bin", DefaultLimits())
	var c *Container
	for i := range img.Containers {
		if img.Containers[i].Format == "zstd" {
			c = &img.Containers[i]
			break
		}
	}
	if c == nil {
		t.Fatalf("no zstd container found in %+v", img.Containers)
	}
	if !c.Opened {
		t.Fatalf("the zstd member was not opened: %s", c.Note)
	}
	if len(img.Members) != 1 || !bytes.Equal(img.Members[0].Data, payload) {
		t.Fatalf("members = %+v, want the zstd payload", img.Members)
	}
}

// Oversized xz/zstd members are refused by the budget, visibly, and no
// member is produced from bytes nobody was allowed to inflate fully.
func TestStreamMembersRespectTheMemberBudget(t *testing.T) {
	raw, err := os.ReadFile("../../internal/lzma/testdata/text.crc32.xz")
	if err != nil {
		t.Fatal(err)
	}
	limits := DefaultLimits()
	limits.MaxMemberBytes = 8

	img := Analyze(append([]byte("PAD"), raw...), "test.bin", limits)
	for _, c := range img.Containers {
		if c.Format == "xz" && (c.Opened || !strings.Contains(c.Note, "budget")) {
			t.Errorf("oversized xz container = %+v, want unopened with a budget note", c)
		}
	}
	if len(img.Members) != 0 {
		t.Errorf("oversized xz produced %d members", len(img.Members))
	}

	var buf bytes.Buffer
	enc, _ := zstd.NewWriter(&buf)
	enc.Write(bytes.Repeat([]byte("zstd-budget-padding "), 20))
	enc.Close()
	img = Analyze(append([]byte("PAD"), buf.Bytes()...), "test.bin", limits)
	for _, c := range img.Containers {
		if c.Format == "zstd" && (c.Opened || !strings.Contains(c.Note, "budget")) {
			t.Errorf("oversized zstd container = %+v, want unopened with a budget note", c)
		}
	}
	if len(img.Members) != 0 {
		t.Errorf("oversized zstd produced %d members", len(img.Members))
	}
}

// A corrupt zstd frame is reported unopened, never as a partial member.
func TestCorruptZstdFrameIsReportedNotOpened(t *testing.T) {
	var buf bytes.Buffer
	enc, _ := zstd.NewWriter(&buf)
	enc.Write([]byte("corrupt me corrupt me corrupt me"))
	enc.Close()
	frame := buf.Bytes()
	frame[len(frame)/2] ^= 0xFF

	img := Analyze(append([]byte("PAD"), frame...), "test.bin", DefaultLimits())
	for _, c := range img.Containers {
		if c.Format == "zstd" && c.Opened {
			t.Errorf("corrupt zstd container was opened: %+v", c)
		}
	}
	for _, m := range img.Members {
		if m.Container == "zstd" {
			t.Errorf("corrupt zstd produced a member: %+v", m)
		}
	}
}

// zstdFrameLen handles skippable frames and refuses non-frames.
func TestZstdFrameLenSkippableAndBogus(t *testing.T) {
	// Skippable magic 0x184D2A50 little-endian, 4-byte LE size, payload.
	b := []byte{0x50, 0x2A, 0x4D, 0x18, 3, 0, 0, 0, 'a', 'b', 'c', 'X'}
	n, err := zstdFrameLen(b)
	if err != nil || n != 11 {
		t.Fatalf("skippable frameLen = %d, %v; want 11", n, err)
	}
	if _, err := zstdFrameLen([]byte("not a frame at all")); err == nil {
		t.Fatal("bogus magic accepted as a frame")
	}
	if _, err := zstdFrameLen([]byte{0x28, 0xb5}); err == nil {
		t.Fatal("truncated magic accepted")
	}
}
