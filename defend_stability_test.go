package main

import (
	"runtime"
	"testing"
	"time"
)

// A resident agent runs the same cycle for months, so the pass has to give its
// goroutines back and keep its per-file memory inside its bound: a daemon that
// kept one goroutine or one map entry per cycle would be a slow leak with an
// alert on top, and the host it protects would be the one that noticed first.
//
// The fixture carries one flagged file, so every cycle does the same work a
// busy host does — a verdict kept across passes, a response acted on once, and
// a queue drained.
func TestRepeatedCyclesDoNotLeak(t *testing.T) {
	f := newFixture(t)
	f.d.enqueue(f.implant(t))
	f.d.cycle()

	before := runtime.NumGoroutine()
	const cycles = 25
	for i := 0; i < cycles; i++ {
		f.d.cycle()
	}
	// Tickers and workers are meant to stop on their own; a pass that is still
	// winding down gets a moment to finish rather than being counted as a leak.
	deadline := time.Now().Add(2 * time.Second)
	for runtime.NumGoroutine() > before && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if added := runtime.NumGoroutine() - before; added > 0 {
		t.Errorf("%d goroutine(s) after %d cycles (%d before, %d after)", added, cycles, before, runtime.NumGoroutine())
	}
	f.d.mu.Lock()
	files := len(f.d.files)
	hits := len(f.d.hits)
	seen := len(f.d.seen)
	f.d.mu.Unlock()
	if files > defendMaxFiles {
		t.Errorf("%d file entries after %d cycles, over the %d bound", files, cycles, defendMaxFiles)
	}
	// The flagged file is remembered across passes by design; a second copy of
	// the same evidence per cycle would mean the memory grows with the host's
	// uptime rather than with what it found.
	if hits > 1 {
		t.Errorf("%d hits after %d cycles: the same evidence was raised once and remembered", hits, cycles)
	}
	if seen > defendMaxSeen {
		t.Errorf("%d seen-fingerprints, over the %d bound", seen, defendMaxSeen)
	}
}
