package forward

import (
	"testing"
	"unicode/utf8"
)

func TestSinkPreservesBufferCapacity(t *testing.T) {
	s := NewSink(nil, SinkOptions{Queue: 8, Batch: 4})
	for i := 0; i < 6; i++ {
		s.Offer(map[string]any{"i": i})
	}
	if batch := s.take(); len(batch) != 4 {
		t.Fatalf("take len = %d, want 4", len(batch))
	}
	if cap(s.buf) < 6 {
		t.Fatalf("cap(s.buf) collapsed to %d after partial take", cap(s.buf))
	}
	// Eviction path should also preserve capacity rather than reslicing from head.
	for i := 0; i < 20; i++ {
		s.Offer(map[string]any{"evict": i})
	}
	if len(s.buf) != 8 || cap(s.buf) < 8 {
		t.Fatalf("after overflow len=%d cap=%d, want len=8 cap>=8", len(s.buf), cap(s.buf))
	}
	if s.Stats().Dropped != 14 {
		t.Fatalf("dropped = %d, want 14", s.Stats().Dropped)
	}
	// Draining to empty keeps backing capacity ready for reuse.
	_ = s.take()
	_ = s.take()
	if len(s.buf) != 0 || cap(s.buf) < 8 {
		t.Fatalf("after drain len=%d cap=%d, want len=0 cap>=8", len(s.buf), cap(s.buf))
	}
}

func TestOCSFBaseNameAndUTF8Truncate(t *testing.T) {
	if got := baseName(`C:\Windows\System32\cmd.exe`); got != "cmd.exe" {
		t.Fatalf("windows baseName = %q, want cmd.exe", got)
	}
	if got := baseName("/usr/bin/env"); got != "env" {
		t.Fatalf("posix baseName = %q, want env", got)
	}
	in := "abcdéfg" // 'é' is 2 bytes at indices 4..5
	got := truncate(in, 5)
	if !utf8.ValidString(got) || got != "abcd..." {
		t.Fatalf("truncate(%q, 5) = %q (valid=%v), want %q", in, got, utf8.ValidString(got), "abcd...")
	}
}
