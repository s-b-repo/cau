//go:build linux

package watch

import (
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"
)

func TestDynamicAddAndRemoveRoot(t *testing.T) {
	base := t.TempDir()
	w, err := New([]string{base}, 64)
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()

	events := make(chan Event, 64)
	done := make(chan error, 1)
	go func() {
		done <- w.Run(func(e Event) { events <- e })
	}()

	// Dynamically attach a simulated newly mounted USB root with subdirectories and an existing file.
	usb := t.TempDir()
	preExisting := filepath.Join(usb, "existing.txt")
	if err := os.WriteFile(preExisting, []byte("hi"), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, sub := range []string{"a", "b", "c"} {
		if err := os.MkdirAll(filepath.Join(usb, sub), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	// Cap to 2 new watches to verify maxNewDirs bounding without poisoning w.Truncated().
	var found []string
	added, hitCap := w.AddRoot(usb, 2, func(p string) { found = append(found, p) })
	if added != 2 || !hitCap {
		t.Fatalf("AddRoot(cap=2) = (%d, %v), want (2, true)", added, hitCap)
	}
	if !slices.Contains(found, preExisting) {
		t.Errorf("AddRoot found callback missed pre-existing file %s: %v", preExisting, found)
	}
	if w.Truncated() {
		t.Fatalf("per-root cap must not poison global Truncated() state")
	}

	// Duplicate AddRoot on the same path is idempotent.
	if dupAdded, dupCap := w.AddRoot(usb, 10, nil); dupAdded != 0 || dupCap {
		t.Fatalf("duplicate AddRoot = (%d, %v), want (0, false)", dupAdded, dupCap)
	}

	// File dropped into the dynamically added root must produce a real-time event.
	dropped := filepath.Join(usb, "payload.exe")
	if err := os.WriteFile(dropped, []byte("MZtest"), 0o644); err != nil {
		t.Fatal(err)
	}
	deadline := time.After(2 * time.Second)
	seen := false
	for !seen {
		select {
		case ev := <-events:
			if ev.Path == dropped {
				seen = true
			}
		case <-deadline:
			t.Fatalf("timed out waiting for event on dynamically added root %s", dropped)
		}
	}

	// RemoveRoot cleanly detaches watches, clears lost entries, and leaves Lost() == 0 even after unmount.
	w.RemoveRoot(usb)
	if err := os.RemoveAll(usb); err != nil {
		t.Fatal(err)
	}
	time.Sleep(50 * time.Millisecond)
	if lost := w.Lost(); lost != 0 {
		t.Fatalf("Lost() after RemoveRoot + unmount = %d, want 0", lost)
	}

	_ = w.Close()
	if err := <-done; err != nil {
		t.Fatalf("Run returned error: %v", err)
	}

	// AddRoot and RemoveRoot after Close() are safe no-ops.
	after := t.TempDir()
	if n, trunc := w.AddRoot(after, 4, nil); n != 0 || trunc {
		t.Errorf("AddRoot after Close = (%d, %v), want (0, false)", n, trunc)
	}
	w.RemoveRoot(after)
}

// Regression test: when static roots saturate DefaultMaxDirs, dynamically
// attached roots (USB drives, Wine drop zones, VM folders) still receive
// dedicated real-time watches from dynamicReserve instead of getting 0 watches.
func TestDynamicReserveWhenStaticBudgetSaturated(t *testing.T) {
	base := t.TempDir()
	w, err := New([]string{base}, DefaultMaxDirs)
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()

	// Simulate a saturated static watch table by filling w.dirs up to DefaultMaxDirs.
	w.mu.Lock()
	for i := int32(10000); len(w.dirs) < DefaultMaxDirs; i++ {
		w.dirs[i] = "/synthetic/static/dir"
	}
	w.mu.Unlock()

	usb := t.TempDir()
	added, hitCap := w.AddRoot(usb, 16, nil)
	if added != 1 || hitCap {
		t.Fatalf("AddRoot under saturated static DefaultMaxDirs = (%d, %v), want (1, false)", added, hitCap)
	}
	w.RemoveRoot(usb)
}

// Concurrency & race-detector stress test for AddRoot + RemoveRoot + file writes.
func TestDynamicRootsConcurrentSafe(t *testing.T) {
	base := t.TempDir()
	w, err := New([]string{base}, 256)
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()

	done := make(chan error, 1)
	go func() {
		done <- w.Run(func(Event) {})
	}()

	var wg sync.WaitGroup
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			dir := t.TempDir()
			w.AddRoot(dir, 8, nil)
			_ = os.WriteFile(filepath.Join(dir, "f.txt"), []byte("x"), 0o644)
			time.Sleep(10 * time.Millisecond)
			w.RemoveRoot(dir)
		}()
	}
	wg.Wait()
	_ = w.Close()
	if err := <-done; err != nil {
		t.Fatalf("Run error: %v", err)
	}
}

func TestRemovingDynamicRootPreservesOverlappingCoverage(t *testing.T) {
	static := t.TempDir()
	dynamic := t.TempDir()
	child := filepath.Join(dynamic, "shared")
	if err := os.Mkdir(child, 0o755); err != nil {
		t.Fatal(err)
	}
	w, err := New([]string{static}, 64)
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	w.AddRoot(static, 4, nil)
	w.AddRoot(dynamic, 4, nil)
	w.AddRoot(child, 4, nil)
	w.RemoveRoot(static)
	w.RemoveRoot(dynamic)
	// An earlier walk may reach a directory after the root was detached.
	w.addTree(dynamic, nil, nil)
	if n := w.Dirs(); n != 2 {
		t.Fatalf("retained %d watches, want the static root and the shared directory", n)
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	for _, dir := range w.dirs {
		if dir == dynamic {
			t.Fatal("the detached root was watched again")
		}
	}
}
