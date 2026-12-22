package main

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"
)

func TestLinuxUserDropZonesAndDropZoneMatch(t *testing.T) {
	homeRoot := t.TempDir()
	// Valid user Downloads dir.
	aliceDL := filepath.Join(homeRoot, "alice", "Downloads")
	if err := os.MkdirAll(aliceDL, 0o755); err != nil {
		t.Fatal(err)
	}
	// Hidden user dir and lost+found must be skipped.
	for _, skip := range []string{".hidden", "lost+found"} {
		if err := os.MkdirAll(filepath.Join(homeRoot, skip, "Downloads"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	// Symlinked Downloads dir must be skipped.
	bobHome := filepath.Join(homeRoot, "bob")
	if err := os.MkdirAll(bobHome, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(t.TempDir(), filepath.Join(bobHome, "Downloads")); err != nil {
		t.Fatal(err)
	}

	got := linuxUserDropZones(homeRoot, "", true, 32)
	if !slices.Equal(got, []string{aliceDL}) {
		t.Fatalf("linuxUserDropZones = %v, want [%s]", got, aliceDL)
	}
	if !isLinuxDropZonePath("/home/alice/Downloads/payload.elf") {
		t.Error("expected /home/alice/Downloads/payload.elf to be a drop zone")
	}
	if isLinuxDropZonePath("/home/alice/.bashrc") || isLinuxDropZonePath("/home/alice/.ssh/authorized_keys") {
		t.Error("dotfile/ssh persistence paths must NOT be classified as drop zones")
	}
}

func TestSymlinkHardeningKernelPathsAndFanoutCap(t *testing.T) {
	for _, p := range []string{"/proc", "/proc/self/mem", "/sys/kernel/notes", "/dev", "/dev/shm/x"} {
		if !isVirtualKernelPath(p) {
			t.Errorf("isVirtualKernelPath(%q) = false, want true", p)
		}
	}
	if isVirtualKernelPath("/tmp/proc/file") || isVirtualKernelPath("/var/tmp/dev") {
		t.Error("normal paths containing proc/dev segments must not be blocked")
	}
	// Relative symlink resolution matches enqueueSymlinkTarget's pre-EvalSymlinks guard.
	if !isVirtualKernelPath(filepath.Join("/tmp", "../proc/self/mem")) {
		t.Error("relative symlink resolving to /proc/self/mem must be blocked")
	}

	d := &defender{}
	now := time.Now()
	allowed := 0
	for range symlinkFanoutLimit + 20 {
		if allowSymlinkFanout(d, now) {
			allowed++
		}
	}
	if allowed != symlinkFanoutLimit {
		t.Fatalf("allowSymlinkFanout allowed %d, want cap %d", allowed, symlinkFanoutLimit)
	}
	// Reset after window expires.
	if !allowSymlinkFanout(d, now.Add(symlinkFanoutWindow+time.Second)) {
		t.Fatal("expected symlink fan-out window to reset after 1m")
	}
}
