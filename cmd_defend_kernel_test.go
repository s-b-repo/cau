package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The daemon looks for the kernel guard's event log on its own, so a host with
// the guard installed gets the kernel layer without a flag.
//
// The path the guard's shipped systemd unit writes to has to be one of them:
// a path the daemon does not look at is a log nobody reads, and the kernel
// layer is then silently absent from every report.
func TestTheKernelEventLogIsFoundWhereTheGuardWritesIt(t *testing.T) {
	const unitPath = "/run/cau/kernel-events.jsonl"
	found := false
	for _, p := range kernelEventPaths {
		if p == unitPath {
			found = true
		}
	}
	if !found {
		t.Errorf("the daemon does not look for %s, which is where the guard's unit writes it: %v", unitPath, kernelEventPaths)
	}
}

// The environment override wins, so an operator can point the daemon at a log
// anywhere.
func TestTheKernelEventLogCanBeOverridden(t *testing.T) {
	p := filepath.Join(t.TempDir(), "events.jsonl")
	if err := os.WriteFile(p, []byte("{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CAU_KERNEL_EVENTS", p)
	var said string
	got := discoverKernelEvents(func(f string, a ...interface{}) { said = f })
	if got != p {
		t.Fatalf("discovered %q, want %q", got, p)
	}
	if said == "" {
		t.Error("the discovery was not reported")
	}
}

// Nothing to find is not an error: the daemon runs on hosts without the guard.
// The standard paths are emptied for the run, because this host is exactly the
// one the guard runs on — a test that left them in place would read the real
// /run/cau/kernel-events.jsonl and fail on a box that has used the guard.
func TestNoKernelEventLogIsNotAnError(t *testing.T) {
	saved := kernelEventPaths
	kernelEventPaths = nil
	t.Cleanup(func() { kernelEventPaths = saved })
	t.Setenv("CAU_KERNEL_EVENTS", filepath.Join(t.TempDir(), "absent.jsonl"))
	if got := discoverKernelEvents(func(string, ...interface{}) {}); got != "" {
		t.Fatalf("discovered %q, want nothing", got)
	}
}

// The override is a precedence order, not an exclusivity switch: an operator's
// path that does not exist yet (a fresh install, a rotated log) must not cost
// the daemon the kernel layer on a host where the guard writes to a standard
// path. Discovery reports which path it used, so the fallback is never silent.
func TestAnAbsentOverrideFallsBackToTheStandardPaths(t *testing.T) {
	dir := t.TempDir()
	std := filepath.Join(dir, "events.jsonl")
	if err := os.WriteFile(std, []byte("{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	saved := kernelEventPaths
	kernelEventPaths = []string{std}
	t.Cleanup(func() { kernelEventPaths = saved })
	t.Setenv("CAU_KERNEL_EVENTS", filepath.Join(dir, "absent.jsonl"))
	var said string
	if got := discoverKernelEvents(func(f string, a ...interface{}) { said = fmt.Sprintf(f, a...) }); got != std {
		t.Fatalf("discovered %q, want the standard path %q", got, std)
	}
	if !strings.Contains(said, std) {
		t.Errorf("the fallback discovered nothing to report: %q", said)
	}
}
