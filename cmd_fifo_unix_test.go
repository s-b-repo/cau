//go:build unix

package main

import (
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// S2-07: the CLI file helpers open through safefs (O_NONBLOCK + descriptor
// fstat), so a FIFO where a file belongs errors promptly instead of
// blocking in Open for a writer that never comes.
func fifoPath(t *testing.T, name string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := syscall.Mkfifo(p, 0o600); err != nil {
		t.Skipf("mkfifo unavailable: %v", err)
	}
	return p
}

func promptlyErr(t *testing.T, what string, fn func() error) error {
	t.Helper()
	done := make(chan error, 1)
	go func() { done <- fn() }()
	select {
	case err := <-done:
		return err
	case <-time.After(5 * time.Second):
		t.Fatalf("%s blocked on a FIFO", what)
		return nil
	}
}

func TestReadFileCappedRefusesFIFO(t *testing.T) {
	p := fifoPath(t, "input")
	if err := promptlyErr(t, "peel readFileCapped", func() error {
		_, err := readFileCapped(p, 1024)
		return err
	}); err == nil {
		t.Fatal("readFileCapped(FIFO) succeeded, want a prompt refusal")
	}
}

func TestHwidReadBaselineRefusesFIFO(t *testing.T) {
	p := fifoPath(t, "baseline.json")
	if err := promptlyErr(t, "hwidReadBaseline", func() error {
		_, err := hwidReadBaseline(p)
		return err
	}); err == nil {
		t.Fatal("hwidReadBaseline(FIFO) succeeded, want a prompt refusal")
	}
}

func TestLoadLocalFeedRefusesFIFO(t *testing.T) {
	p := fifoPath(t, "feed.txt")
	if err := promptlyErr(t, "loadLocalFeed", func() error {
		_, err := loadLocalFeed(p)
		return err
	}); err == nil {
		t.Fatal("loadLocalFeed(FIFO) succeeded, want a prompt refusal")
	}
}
