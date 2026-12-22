package chm

import (
	"encoding/binary"
	"testing"
)

func TestEncintRejectsOverflow(t *testing.T) {
	// 10 continuation bytes encode 70 bits, overflowing uint64.
	overflow := []byte{0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x01}
	if _, _, ok := encint(overflow, 0, len(overflow)); ok {
		t.Fatal("expected 70-bit encint to be rejected")
	}
	if _, _, ok := encint(overflow, -1, len(overflow)); ok {
		t.Fatal("expected negative offset to be rejected")
	}
	valid := []byte{0x81, 0x00}
	v, n, ok := encint(valid, 0, len(valid))
	if !ok || v != 128 || n != 2 {
		t.Fatalf("encint(valid) = (%d, %d, %v), want (128, 2, true)", v, n, ok)
	}
}

func TestEnumerateHandlesHostileChunkBoundsAndFreeSpace(t *testing.T) {
	buf := make([]byte, 0x60+itspHeaderLen+64)
	copy(buf[0:4], "ITSF")
	binary.LittleEndian.PutUint64(buf[0x48:0x50], 0x60)
	binary.LittleEndian.PutUint64(buf[0x50:0x58], itspHeaderLen+64)
	dir := buf[0x60:]
	copy(dir[0:4], "ITSP")
	binary.LittleEndian.PutUint32(dir[0x10:0x14], 64)    // chunkSize
	binary.LittleEndian.PutUint32(dir[0x20:0x24], 0)     // firstPMGL
	binary.LittleEndian.PutUint32(dir[0x24:0x28], 65535) // lastPMGL
	binary.LittleEndian.PutUint32(dir[0x2c:0x30], 65535) // numChunks
	chunk := dir[itspHeaderLen:]
	copy(chunk[0:4], "PMGL")
	binary.LittleEndian.PutUint32(chunk[0x04:0x08], 0xFFFFFFFF) // hostile freeSpace
	names, truncated := enumerate(buf)
	if !truncated {
		t.Fatalf("expected truncated=true for hostile chunk bounds, got names=%v", names)
	}
}
