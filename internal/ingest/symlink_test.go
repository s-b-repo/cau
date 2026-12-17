package ingest

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// S1-14: a symlink inside an ingested directory is rescued only when its
// resolved target stays inside that directory. A link to a file outside it
// is skipped with a warning naming the containment failure, never read.
func TestIngestSymlinkRescueContainment(t *testing.T) {
	dir := t.TempDir()
	line := `{"class":"a","detail":"from a","peer":"203.0.113.1"}` + "\n"
	outside := t.TempDir()
	if err := os.WriteFile(filepath.Join(outside, "secret.jsonl"), []byte(line), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "real.jsonl"), []byte(line), 0o644); err != nil {
		t.Fatal(err)
	}
	// Inside: link -> real.jsonl in the same directory. Rescued.
	if err := os.Symlink(filepath.Join(dir, "real.jsonl"), filepath.Join(dir, "linked.jsonl")); err != nil {
		t.Fatal(err)
	}
	// Outside: link -> a file in a different directory. Skipped visibly.
	if err := os.Symlink(filepath.Join(outside, "secret.jsonl"), filepath.Join(dir, "escape.jsonl")); err != nil {
		t.Fatal(err)
	}
	// Outside via "..": link -> ../<outside base>/secret.jsonl relative path.
	rel, err := filepath.Rel(dir, filepath.Join(outside, "secret.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(rel, filepath.Join(dir, "relative-escape.jsonl")); err != nil {
		t.Fatal(err)
	}

	got, warns := NewReader(Options{}).Collect([]string{dir})
	// real.jsonl and the inside link are read (two deliveries of the same
	// line under two names); the two outside links contribute nothing.
	if len(got) != 2 {
		t.Fatalf("read %d signals, want 2 (real + inside link): %+v", len(got), got)
	}
	outsideWarn := 0
	for _, w := range warns {
		if strings.Contains(w, "symlink target outside") {
			outsideWarn++
		}
	}
	if outsideWarn != 2 {
		t.Fatalf("warnings = %v, want 2 symlink-containment skips", warns)
	}
}
