package intel

import (
	"os"
	"path/filepath"
	"testing"
)

// S2-11: Save is an atomic no-follow write — a symlink planted at the cache
// path is refused and its target is never written through.
func TestSaveRefusesSymlinkDest(t *testing.T) {
	dir := t.TempDir()
	victim := filepath.Join(dir, "victim.txt")
	if err := os.WriteFile(victim, []byte("original\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "abuse-feed.txt")
	if err := os.Symlink(victim, link); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	f := New()
	f.Add("203.0.113.9|bad")
	if err := f.Save(link); err == nil {
		t.Fatal("Save over a symlink succeeded, want refusal")
	}
	got, err := os.ReadFile(victim)
	if err != nil || string(got) != "original\n" {
		t.Errorf("symlink target = %q, %v; want untouched", got, err)
	}

	// A regular path still saves, at mode 0644, and loads back.
	dest := filepath.Join(dir, "feed.txt")
	if err := f.Save(dest); err != nil {
		t.Fatalf("Save to a regular path: %v", err)
	}
	fi, err := os.Stat(dest)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o644 {
		t.Errorf("saved feed mode = %04o, want 0644", fi.Mode().Perm())
	}
	loaded, ok, err := Load(dest)
	if err != nil || !ok || loaded.Count() != 1 {
		t.Errorf("Load(Save) = %v %v count %d, want the one indicator", ok, err, loaded.Count())
	}
}
