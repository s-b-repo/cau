package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Regression tests locking in the CPU, memory, and VM-disk safety invariants
// introduced across Part 1 (workstation CPU/RAM fixes) and Part 2 (external
// storage, Wine, and VM monitoring).

func TestDefendWorkerAndMemoryBoundsRegression(t *testing.T) {
	f := newFixture(t)
	if f.d.workers < 2 || f.d.workers > defendMaxWorkers {
		t.Fatalf("d.workers = %d, want in [2, %d]", f.d.workers, defendMaxWorkers)
	}
	if defendMemoryLimit > 256<<20 {
		t.Fatalf("defendMemoryLimit = %d MiB, want <= 256 MiB", defendMemoryLimit>>20)
	}
}

func TestDefendEngineSerialAndNoFuzzyDefaultsRegression(t *testing.T) {
	eng, closeFn, _, _ := defendEngine("", smokeDB, "", func(string, ...interface{}) {})
	defer closeFn()
	if !eng.SerialDetectors {
		t.Error("defendEngine must set SerialDetectors=true to prevent per-file goroutine storms")
	}
	if (eng.FuzzyDB == nil || eng.FuzzyDB.Count() == 0) && !eng.StaticNoFuzzy {
		t.Error("defendEngine with empty FuzzyDB must set StaticNoFuzzy=true")
	}
}

func TestDefendLoadKernelEventsStatCacheRegression(t *testing.T) {
	f := newFixture(t)
	logPath := filepath.Join(f.dir, "kernel-events.jsonl")
	line1 := `{"ts":"2026-12-08T00:00:00Z","tgid":123,"start_ticks":1000,"comm":"sh","exe":"/tmp/a","reason":"netshell","denied":true}` + "\n"
	if err := os.WriteFile(logPath, []byte(line1), 0o644); err != nil {
		t.Fatal(err)
	}
	f.d.kernelEvents = logPath

	ev1, err := f.d.loadKernelEvents()
	if err != nil || len(ev1) != 1 {
		t.Fatalf("first loadKernelEvents = (%d, %v), want (1, nil)", len(ev1), err)
	}
	if !f.d.kernelLoaded {
		t.Fatal("kernelLoaded should be true after first load")
	}

	// Second call with unchanged stamp returns cached slice without re-parsing.
	ev2, err := f.d.loadKernelEvents()
	if err != nil || len(ev2) != 1 || &ev1[0] != &ev2[0] {
		t.Fatalf("second loadKernelEvents did not reuse cached slice")
	}

	// Appending a new event changes size -> cache invalidates and reloads.
	line2 := `{"ts":"2026-12-08T00:00:01Z","tgid":124,"start_ticks":1001,"comm":"sh","exe":"/tmp/b","reason":"netshell","denied":true}` + "\n"
	if err := os.WriteFile(logPath, []byte(line1+line2), 0o644); err != nil {
		t.Fatal(err)
	}
	ev3, err := f.d.loadKernelEvents()
	if err != nil || len(ev3) != 2 {
		t.Fatalf("reloaded loadKernelEvents = (%d, %v), want (2, nil)", len(ev3), err)
	}

	// Removing the log clears the cache cleanly without error.
	if err := os.Remove(logPath); err != nil {
		t.Fatal(err)
	}
	ev4, err := f.d.loadKernelEvents()
	if err != nil || len(ev4) != 0 || f.d.kernelLoaded {
		t.Fatalf("removed log loadKernelEvents = (%d, %v, loaded=%v)", len(ev4), err, f.d.kernelLoaded)
	}
}

func TestDefendSweepSkipsUnchangedFilesAndDoneNowIsImmediate(t *testing.T) {
	f := newFixture(t)
	watchDir := t.TempDir()
	cleanFile := filepath.Join(watchDir, "clean.txt")
	if err := os.WriteFile(cleanFile, []byte("ordinary text\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	// Let ctime age past defendRacyWindow (20ms) so the recorded verdict is non-racy.
	time.Sleep(defendRacyWindow + 15*time.Millisecond)
	f.d.roots = []string{watchDir}

	// First sweep queues and scans cleanFile.
	f.d.sweepDue.Store(true)
	f.d.drainFiles(nil)
	f.d.mu.Lock()
	_, recorded := f.d.files[cleanFile]
	f.d.mu.Unlock()
	if !recorded {
		t.Fatal("first sweep did not record cleanFile")
	}

	// Second sweep must skip queuing unchanged cleanFile altogether.
	f.d.sweepRoots()
	f.d.queue.mu.Lock()
	backlogLen := len(f.d.queue.backlog)
	f.d.queue.mu.Unlock()
	if backlogLen != 0 {
		t.Fatalf("second sweep queued %d unchanged file(s), want 0", backlogLen)
	}

	// Verify fileQueue.doneNow releases immediately (does not start a 100ms recheck timer).
	q := newFileQueue(16, 2*time.Second)
	q.push("/tmp/nonexistent")
	p, ok := q.pop(true)
	if !ok || p != "/tmp/nonexistent" {
		t.Fatalf("pop = (%q, %v)", p, ok)
	}
	q.doneNow(p)
	// Pushing the same path again must immediately enqueue rather than waiting 2s.
	q.push("/tmp/nonexistent")
	p2, ok2 := q.pop(true)
	if !ok2 || p2 != "/tmp/nonexistent" {
		t.Fatalf("doneNow failed to release path immediately: pop=(%q, %v)", p2, ok2)
	}
}

func TestDefendVMDiskImageSkipVsSmallDisguisedPayloadRegression(t *testing.T) {
	f := newFixture(t)
	dir := t.TempDir()
	bigDisk := filepath.Join(dir, "guest.qcow2")
	createSparseFile(t, bigDisk, 20<<20)
	if df, err := os.OpenFile(bigDisk, os.O_WRONLY, 0); err != nil {
		t.Fatal(err)
	} else {
		_, _ = df.WriteAt([]byte{'Q', 'F', 'I', 0xfb, 0, 0, 0, 3}, 0)
		_ = df.Close()
	}
	bigDisguised := filepath.Join(dir, "dropper.sav")
	createSparseFile(t, bigDisguised, 20<<20)
	if df, err := os.OpenFile(bigDisguised, os.O_WRONLY, 0); err != nil {
		t.Fatal(err)
	} else {
		_, _ = df.WriteAt([]byte(fixtureShell), 0)
		_ = df.Close()
	}
	tinyFake := filepath.Join(dir, "disguised.vmdk")
	if err := os.WriteFile(tinyFake, []byte(fixtureShell), 0o644); err != nil {
		t.Fatal(err)
	}

	// Large .qcow2 with valid QCOW2 magic must be skipped cleanly in BOTH enqueue and scanFile.
	f.d.enqueue(bigDisk)
	if f.d.scanFile(bigDisk, bigDisk) {
		t.Fatal("scanFile should skip 20 MiB .qcow2 virtual disk image")
	}
	f.d.mu.Lock()
	_, bigHit := f.d.hits[bigDisk]
	f.d.mu.Unlock()
	if bigHit {
		t.Fatal("20 MiB .qcow2 must not emit file.too-large or any hit")
	}

	// Large >16 MiB disguised payload with a VM extension but non-VM magic MUST be scanned!
	if !f.d.scanFile(bigDisguised, bigDisguised) {
		t.Fatal("20 MiB disguised .sav without VM disk magic must NOT be skipped")
	}

	// Small 4 KiB disguised .vmdk MUST be scanned and flagged!
	if !f.d.scanFile(tinyFake, tinyFake) {
		t.Fatal("small disguised .vmdk must be scanned")
	}
	f.d.mu.Lock()
	_, fakeHit := f.d.hits[tinyFake]
	f.d.mu.Unlock()
	if !fakeHit {
		t.Fatal("small disguised .vmdk webshell should be flagged")
	}
}

func TestSystemdUnitResourceCapsAndExternalPathsRegression(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("packaging", "systemd", "cau-defend.service"))
	if err != nil {
		t.Fatalf("read cau-defend.service: %v", err)
	}
	text := string(raw)
	for _, want := range []string{
		"Nice=15",
		"IOSchedulingClass=idle",
		"CPUQuota=40%",
		"MemoryHigh=256M",
		"MemoryMax=512M",
		"-/media -/run/media -/mnt",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("cau-defend.service missing %q", want)
		}
	}
}
