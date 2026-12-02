//go:build linux

package watch

import (
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"
)

func start(t *testing.T, root string) (*Watcher, <-chan Event) {
	t.Helper()
	w, err := New([]string{root}, 0)
	if err != nil {
		t.Fatal(err)
	}
	ch := make(chan Event, 256)
	go func() { _ = w.Run(func(e Event) { ch <- e }) }()
	t.Cleanup(func() { _ = w.Close() })
	return w, ch
}

func expect(t *testing.T, ch <-chan Event, path string) {
	t.Helper()
	deadline := time.After(5 * time.Second)
	for {
		select {
		case e := <-ch:
			if e.Path == path {
				return
			}
		case <-deadline:
			t.Fatalf("no event for %s", path)
		}
	}
}

func TestReportsNewFile(t *testing.T) {
	root := t.TempDir()
	_, ch := start(t, root)
	p := filepath.Join(root, "drop")
	if err := os.WriteFile(p, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	expect(t, ch, p)
}

func TestReportsRename(t *testing.T) {
	root, other := t.TempDir(), t.TempDir()
	src := filepath.Join(other, "a")
	_ = os.WriteFile(src, []byte("x"), 0o644)
	_, ch := start(t, root)
	dst := filepath.Join(root, "a")
	if err := os.Rename(src, dst); err != nil {
		t.Fatal(err)
	}
	// The rename-cadence tripwire counts renames, so the kernel's MOVED_TO
	// has to survive to the consumer: a flattened "appeared" would make the
	// tripwire a write-volume counter.
	e := expectEvent(t, ch, dst)
	if e.Kind != KindRenamed {
		t.Errorf("event kind = %v, want KindRenamed", e.Kind)
	}
}

func TestACreationIsNotARename(t *testing.T) {
	root := t.TempDir()
	_, ch := start(t, root)
	p := filepath.Join(root, "made")
	if err := os.WriteFile(p, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	e := expectEvent(t, ch, p)
	if e.Kind == KindRenamed {
		t.Error("a creation was reported as a rename")
	}
}

// expectEvent waits for the event naming path and returns it.
func expectEvent(t *testing.T, ch <-chan Event, path string) Event {
	t.Helper()
	deadline := time.After(5 * time.Second)
	for {
		select {
		case e := <-ch:
			if e.Path == path {
				return e
			}
		case <-deadline:
			t.Fatalf("no event for %s", path)
		}
	}
}

func TestArmingAFileIsAnEvent(t *testing.T) {
	root := t.TempDir()
	p := filepath.Join(root, "dropper")
	_ = os.WriteFile(p, []byte("x"), 0o644)
	_, ch := start(t, root)
	if err := os.Chmod(p, 0o755); err != nil {
		t.Fatal(err)
	}
	expect(t, ch, p)
}

// A directory created under a watch is filled before its own watch exists.
func TestNewDirectoryIsWatchedAndSwept(t *testing.T) {
	root := t.TempDir()
	_, ch := start(t, root)
	dir := filepath.Join(root, "a", "b")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, "implant")
	if err := os.WriteFile(p, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	expect(t, ch, p)
}

func TestSymlinkDirectoryIsNotFollowed(t *testing.T) {
	root, outside := t.TempDir(), t.TempDir()
	if err := os.Symlink(outside, filepath.Join(root, "link")); err != nil {
		t.Fatal(err)
	}
	w, _ := start(t, root)
	if w.Dirs() != 1 {
		t.Fatalf("watched %d dirs, want only the root", w.Dirs())
	}
}

func TestMissingRootIsSkipped(t *testing.T) {
	w, err := New([]string{"/no/such/dir"}, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	if w.Dirs() != 0 {
		t.Fatal("a missing root must add nothing")
	}
	// A root that is simply not there is the documented skip: one default list
	// works across hosts. It is not a coverage gap.
	if w.Truncated() {
		t.Fatal("a missing root must not be reported as incomplete coverage")
	}
}

// An unreadable subtree is a coverage gap, not a clean tree: nothing under it
// will ever produce an event, so the watcher has to say so.
func TestUnreadableDirectoryLeavesCoverageIncomplete(t *testing.T) {
	root := t.TempDir()
	locked := filepath.Join(root, "locked")
	if err := os.Mkdir(locked, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(locked, "implant"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(locked, 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(locked, 0o755) })
	if f, err := os.Open(locked); err == nil {
		f.Close()
		t.Skip("this process reads a 0000 directory anyway, so the gap cannot be provoked")
	}

	w, err := New([]string{root}, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	if w.Dirs() != 1 {
		t.Fatalf("watched %d dirs, want only the root (nothing else is readable)", w.Dirs())
	}
	if !w.Truncated() {
		t.Fatal("an unreadable directory must leave the watcher marked incomplete")
	}
}

// A watch that cannot be placed (ENOSPC is the per-user limit) is the same gap
// as a directory nobody can read. A descriptor that cannot take watches is how
// a test reaches that branch deterministically.
func TestFailedAddWatchLeavesCoverageIncomplete(t *testing.T) {
	root := t.TempDir()
	if err := os.Mkdir(filepath.Join(root, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	w, err := New(nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	_ = w.f.Close() // every InotifyAddWatch below must now fail

	fallbacks := 0
	w.addTree(root, func(string) {}, func() { fallbacks++ })
	if w.Dirs() != 0 {
		t.Fatalf("watched %d dirs, want none (every add failed)", w.Dirs())
	}
	if !w.Truncated() {
		t.Fatal("a watch that could not be placed must leave the watcher marked incomplete")
	}
	if fallbacks != 1 {
		t.Fatalf("watch installation failures requested %d fallback sweeps, want one", fallbacks)
	}
}

func TestLimitIsReportedNotHidden(t *testing.T) {
	root := t.TempDir()
	for _, d := range []string{"a", "b", "c"} {
		_ = os.Mkdir(filepath.Join(root, d), 0o755)
	}
	w, err := New([]string{root}, 2)
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	if !w.Truncated() {
		t.Fatal("hitting the limit must be visible")
	}
}

func TestCloseStopsRun(t *testing.T) {
	w, err := New([]string{t.TempDir()}, 0)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- w.Run(func(Event) {}) }()
	_ = w.Close()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not return after Close")
	}
}

// A hard link makes a new name with no write and no close.
func TestHardLinkIsAnEvent(t *testing.T) {
	root, other := t.TempDir(), t.TempDir()
	src := filepath.Join(other, "a")
	_ = os.WriteFile(src, []byte("x"), 0o644)
	_, ch := start(t, root)
	dst := filepath.Join(root, "a")
	if err := os.Link(src, dst); err != nil {
		t.Skipf("no hard links here: %v", err)
	}
	expect(t, ch, dst)
}

// A writer that keeps the file open never produces a close.
func TestFileHeldOpenIsAnEvent(t *testing.T) {
	root := t.TempDir()
	_, ch := start(t, root)
	p := filepath.Join(root, "held")
	f, err := os.Create(p)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	_, _ = f.WriteString("payload")
	expect(t, ch, p)
}

func TestCreateTimerLimitRequestsSweep(t *testing.T) {
	w, err := New(nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	timer := time.NewTimer(time.Hour)
	defer timer.Stop()
	for i := range maxPendingCreates {
		w.creating[strconv.Itoa(i)] = timer
	}
	var event Event
	w.expectClose("over-limit", func(e Event) { event = e })
	if !event.Overflow || len(w.creating) != maxPendingCreates {
		t.Fatalf("expected a sweep at the create limit, got %+v with %d timers", event, len(w.creating))
	}
}

// Looking at a new name must not undo the rule about symlinks.
func TestNewSymlinkIsNotReported(t *testing.T) {
	root, other := t.TempDir(), t.TempDir()
	target := filepath.Join(other, "t")
	_ = os.WriteFile(target, []byte("x"), 0o644)
	_, ch := start(t, root)
	link := filepath.Join(root, "l")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	select {
	case e := <-ch:
		if e.Path == link {
			t.Fatal("a symlink must not be followed")
		}
	case <-time.After(300 * time.Millisecond):
	}
}

// A deleted file has to be reported or its verdict stays for ever.
func TestDeletionIsAnEvent(t *testing.T) {
	root := t.TempDir()
	p := filepath.Join(root, "gone")
	_ = os.WriteFile(p, []byte("x"), 0o644)
	_, ch := start(t, root)
	if err := os.Remove(p); err != nil {
		t.Fatal(err)
	}
	expect(t, ch, p)
}

// Past the directory limit a new tree goes unwatched, and the consumer has to be
// told at the moment it happens to find what landed in it.
func TestReachingTheLimitAtRuntimeAsksForASweep(t *testing.T) {
	root := t.TempDir()
	w, err := New([]string{root}, 1)
	if err != nil {
		t.Fatal(err)
	}
	ch := make(chan Event, 16)
	go func() { _ = w.Run(func(e Event) { ch <- e }) }()
	t.Cleanup(func() { _ = w.Close() })
	if err := os.Mkdir(filepath.Join(root, "new"), 0o755); err != nil {
		t.Fatal(err)
	}
	deadline := time.After(5 * time.Second)
	for {
		select {
		case e := <-ch:
			if e.Overflow {
				return
			}
		case <-deadline:
			t.Fatal("nobody was told the new directory is not watched")
		}
	}
}
