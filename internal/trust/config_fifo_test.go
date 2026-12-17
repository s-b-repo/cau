//go:build unix

package trust

import (
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// S2-08: a FIFO at the config path is refused promptly by the
// O_NONBLOCK open, not blocked on for a writer.
func TestLoadConfigFIFORefusedWithoutHang(t *testing.T) {
	fifo := filepath.Join(t.TempDir(), "cau.conf")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Skipf("mkfifo unavailable: %v", err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := LoadConfig(fifo)
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("LoadConfig(FIFO) accepted, want refusal")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("LoadConfig blocked on a FIFO")
	}
}
