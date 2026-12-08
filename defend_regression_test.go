package main

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/s-b-repo/cau/internal/procscan"
)

func TestScheduledLayersIncludesBehavior(t *testing.T) {
	d := (&defender{}).ready()
	layers := d.scheduledLayers(30 * time.Second)
	found := false
	for _, l := range layers {
		if l.name == "behavior" {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("daemon scheduledLayers omitted behavior layer: %+v", layers)
	}
}

func TestIsVaultPathHandlesEmptyStore(t *testing.T) {
	d := (&defender{store: ""}).ready()
	if d.isVaultPath("/tmp/payload") {
		t.Fatal("empty store matched /tmp/payload as vault path")
	}
	d.store = "/var/lib/cau/quarantine"
	if !d.isVaultPath("/var/lib/cau/quarantine/entry") {
		t.Fatal("configured store path was not recognized as vault path")
	}
}

func TestContentDriftDoesNotPanicOnShortDigest(t *testing.T) {
	prev := contentDigest
	contentDigest = "short"
	defer func() { contentDigest = prev }()

	f := filepath.Join(t.TempDir(), "hashes.txt")
	if err := os.WriteFile(f, []byte("abc\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	msg := contentDrift([]string{f})
	if msg == "" {
		t.Fatal("expected contentDrift message on mismatched digest")
	}
}

func TestProcessSignalsLinksWinePayloadFiles(t *testing.T) {
	payload := filepath.Join(t.TempDir(), "beacon.exe")
	if err := os.WriteFile(payload, []byte("not-a-real-pe"), 0o644); err != nil {
		t.Fatal(err)
	}
	d := (&defender{
		procRoot: t.TempDir(),
		warn:     func(string, ...any) {},
	}).ready()

	signals := d.processSignals(&procscan.Result{
		Flagged: []procscan.Process{{
			PID:          4242,
			Comm:         "beacon.exe",
			Exe:          "/usr/bin/wine64-preloader",
			PayloadFiles: []string{payload},
			Score:        8,
			Findings: []procscan.Finding{{
				Class:     "procscan.wine.dropzone-exec",
				Score:     8,
				Technique: "T1204.002",
				Detail:    "Wine executing dropzone PE",
			}},
		}},
	})
	if len(signals) != 1 {
		t.Fatalf("got %d signals, want 1", len(signals))
	}
	if !slices.Contains(signals[0].Files, payload) {
		t.Errorf("process signal Files = %v, want %q linked for cross-layer correlation", signals[0].Files, payload)
	}
}
