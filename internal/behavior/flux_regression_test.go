package behavior

import (
	"fmt"
	"testing"
	"time"
)

func TestFluxEvictsExpiredDirsAndRearms(t *testing.T) {
	now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	f := NewFlux()
	f.threshold = 5
	f.window = 10 * time.Second
	f.now = func() time.Time { return now }

	for i := range 5 {
		f.Record(fmt.Sprintf("/data/docs/file%d.enc", i), true)
	}
	if got := f.Findings(); len(got) != 1 {
		t.Fatalf("expected 1 storm finding, got %d", len(got))
	}
	// Advance past the window; Findings should evict the drained dir and clear dirty.
	now = now.Add(15 * time.Second)
	if got := f.Findings(); len(got) != 0 {
		t.Fatalf("expected 0 findings after window drained, got %d", len(got))
	}
	f.mu.Lock()
	dirsLeft := len(f.dirs)
	dirty := f.dirty
	f.mu.Unlock()
	if dirsLeft != 0 || dirty {
		t.Fatalf("expected drained flux state to clean up: dirs=%d dirty=%v", dirsLeft, dirty)
	}
	// A subsequent storm in the same directory fires again.
	for i := range 5 {
		f.Record(fmt.Sprintf("/data/docs/second%d.enc", i), true)
	}
	if got := f.Findings(); len(got) != 1 {
		t.Fatalf("expected re-armed storm finding, got %d", len(got))
	}
}
