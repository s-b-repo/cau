package main

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/s-b-repo/cau/internal/behavior"
	"github.com/s-b-repo/cau/internal/correlate"
)

// The rename-storm tripwire is the one behaviour check that needs what happened
// since the last cycle, so the wiring that matters is watcher event -> flux ->
// behaviour signal. A creation stream must produce no signal: counting writes
// would make it the write-volume counter the plan says it must not be.
func TestARenameStormReachesTheBehaviourLayer(t *testing.T) {
	f := newFixture(t)
	dir := filepath.Join(f.d.hostRoot, "home", "alice", "Documents")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	// The burst a ransomware rename pass produces: one whole directory, one
	// pass, every name new.
	for i := 0; i < behavior.DefaultStormThreshold; i++ {
		f.d.flux.Record(filepath.Join(dir, "doc"+strconv.Itoa(i)+".locked"), true)
	}
	var storm *correlate.Signal
	signals := f.d.behaviorSignals()
	for i := range signals {
		if signals[i].Class == behavior.ClassRenameStorm {
			storm = &signals[i]
		}
	}
	if storm == nil {
		t.Fatal("a threshold rename burst produced no behaviour signal")
	}
	if storm.Layer != correlate.LayerBehavior || storm.Score != behavior.StormScore {
		t.Errorf("signal = %+v", storm)
	}
	if !strings.Contains(storm.Detail, "rename-storm") {
		t.Errorf("detail does not name the shape: %q", storm.Detail)
	}
	// The finding corroborates; it never stops anything on its own. What lets
	// a layer act alone is a live PID or a definitive verdict, and a
	// shape-of-the-disk observation has neither: it reads to an analyst who
	// then looks, which is what the plan's inversion row asks of it.
	if storm.PID != 0 || storm.Live || storm.Definitive {
		t.Errorf("the tripwire can act on its own: %+v", storm)
	}
	if storm.Score > behavior.StormScore {
		t.Errorf("score %d over the documented corroboration weight %d", storm.Score, behavior.StormScore)
	}
}

// A creation stream of the same volume is an extraction or a sync client, and
// it is not this signal.
func TestACreationBurstIsNotASignal(t *testing.T) {
	f := newFixture(t)
	dir := filepath.Join(f.d.hostRoot, "home", "alice", "Downloads")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < behavior.DefaultStormThreshold*3; i++ {
		f.d.flux.Record(filepath.Join(dir, "part"+strconv.Itoa(i)), false)
	}
	for _, s := range f.d.behaviorSignals() {
		if s.Class == behavior.ClassRenameStorm {
			t.Fatalf("creation volume produced a rename-storm signal: %+v", s)
		}
	}
}
