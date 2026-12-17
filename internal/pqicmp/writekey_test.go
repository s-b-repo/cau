package pqicmp

import (
	"os"
	"path/filepath"
	"testing"
)

// S2-11: WriteKeyFile is atomic and ends at exactly the requested mode, so
// a pre-existing world-readable key file is tightened to 0600, not kept.
func TestWriteKeyFileTightensExistingFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "agent.key")
	if err := os.WriteFile(path, []byte("old"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := WriteKeyFile(path, []byte("new-key"), 0o600); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Errorf("mode = %04o, want 0600 (pre-existing 0644 must be tightened)", fi.Mode().Perm())
	}
	data, err := os.ReadFile(path)
	if err != nil || string(data) != "new-key" {
		t.Errorf("content = %q, %v", data, err)
	}

	// A symlink at the path is refused and its target untouched.
	victim := filepath.Join(t.TempDir(), "victim")
	if err := os.WriteFile(victim, []byte("keep"), 0o644); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(t.TempDir(), "link.key")
	if err := os.Symlink(victim, link); err != nil {
		t.Skip("symlink unavailable")
	}
	if err := WriteKeyFile(link, []byte("evil"), 0o600); err == nil {
		t.Fatal("WriteKeyFile over a symlink succeeded, want refusal")
	}
	if got, _ := os.ReadFile(victim); string(got) != "keep" {
		t.Errorf("victim = %q, want untouched", got)
	}
}
