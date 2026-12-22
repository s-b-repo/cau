package lzma

import (
	"bytes"
	"encoding/binary"
	"hash/crc32"
	"testing"
)

func TestLZMA2StoredChunk256Aligned(t *testing.T) {
	// 512 bytes: encoded length field is 512-1 = 511 = 0x01FF.
	// With the old Go precedence bug (`int(in[pos])<<8 | int(in[pos+1]) + 1`),
	// 0x0100 | (0xFF + 1) evaluated to 256 instead of 512.
	payload := bytes.Repeat([]byte("A"), 512)
	in := make([]byte, 0, 1+2+len(payload)+1)
	in = append(in, 0x01, 0x01, 0xFF)
	in = append(in, payload...)
	in = append(in, 0x00)

	got, err := DecodeLZMA2(in, minDictSize, 1024)
	if err != nil {
		t.Fatalf("DecodeLZMA2(512-byte stored chunk) failed: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("got %d bytes, want %d bytes", len(got), len(payload))
	}
}

func TestLZMA2ChunkPackedAndUnpackedPrecedence(t *testing.T) {
	// Control 0xE0 resets dict+props; unpacked = 0x01FF+1 = 512, packed = 0x00FF+1 = 256.
	// With the precedence bug, unpacked was miscomputed as 256 and limit=300 failed to catch ErrTooLarge.
	in := []byte{0xE0, 0x01, 0xFF, 0x00, 0xFF, 0x5D} // lc=3, lp=0, pb=2 (valid props)
	_, err := DecodeLZMA2(in, minDictSize, 300)
	if err != ErrTooLarge {
		t.Fatalf("expected ErrTooLarge for unpacked=512 with limit=300, got %v", err)
	}
}

func TestXZBlockMalformedShortHeaderNoPanic(t *testing.T) {
	d := &decoder{limit: 1024, dictSize: minDictSize}
	// 4-byte header (in[0] == 0 -> headerLen = 4 < 8) must return ErrCorrupt, not panic.
	if _, _, _, err := d.xzBlock([]byte{0x00, 0x00, 0x00, 0x00}, 0, 0); err != ErrCorrupt {
		t.Fatalf("4-byte block header: got %v, want ErrCorrupt", err)
	}

	// CRC-valid 8-byte header with bflags=0xC0 (hasComp + hasUncomp) where hdrEnd=4
	// leaves insufficient room for filter id / props; must return ErrCorrupt, not panic.
	for _, bflags := range []byte{0x00, 0x03, 0x40, 0x80, 0xC0} {
		hdr := make([]byte, 8)
		hdr[0] = 0x01 // headerLen = (1+1)*4 = 8
		hdr[1] = bflags
		hdr[2] = 0x80 // non-terminating varint byte
		hdr[3] = 0x80
		binary.LittleEndian.PutUint32(hdr[4:], crc32.ChecksumIEEE(hdr[:4]))
		if _, _, _, err := d.xzBlock(hdr, 0, 0); err != ErrCorrupt && err != ErrUnsupported {
			t.Fatalf("tight 8-byte block header bflags=0x%02x: got %v, want ErrCorrupt", bflags, err)
		}
	}

	// CRC-valid 8-byte header where filter id=0x21 (LZMA2) and propLen=1 equals hdrEnd-p
	// BEFORE advancing p past the propLen varint byte (k=1), which used to panic on hdr[p:p+1].
	hdr := make([]byte, 8)
	hdr[0] = 0x01 // headerLen = 8, hdrEnd = 4
	hdr[1] = 0x00 // 1 filter, no comp/uncomp sizes
	hdr[2] = 0x21 // filter id = LZMA2
	hdr[3] = 0x01 // propLen = 1 == hdrEnd(4)-p(3) BEFORE p+=1
	binary.LittleEndian.PutUint32(hdr[4:], crc32.ChecksumIEEE(hdr[:4]))
	if _, _, _, err := d.xzBlock(hdr, 0, 0); err != ErrCorrupt {
		t.Fatalf("propLen overrun header: got %v, want ErrCorrupt", err)
	}
}
