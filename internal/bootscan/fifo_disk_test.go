//go:build unix

package bootscan

import (
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// S2-08: a FIFO where a disk image belongs must be refused promptly — the
// O_NONBLOCK open plus descriptor fstat replaces the stat-then-open race.
func TestScanDiskFIFORefusedWithoutHang(t *testing.T) {
	fifo := filepath.Join(t.TempDir(), "disk.img")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Skipf("mkfifo unavailable: %v", err)
	}
	done := make(chan *DiskReport, 1)
	go func() {
		rep, _ := ScanDisk(fifo)
		done <- rep
	}()
	select {
	case rep := <-done:
		if rep == nil || !strings.Contains(rep.Error, "not a disk image") {
			t.Errorf("ScanDisk(FIFO) = %+v, want a prompt refusal", rep)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("ScanDisk blocked on a FIFO")
	}
}
