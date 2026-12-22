package quarantine

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestReadIndexRefusesSymlink(t *testing.T) {
	dir := t.TempDir()
	vaultDir := filepath.Join(dir, "vault")
	st, err := Open(vaultDir)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	target := filepath.Join(dir, "real-index.json")
	data, err := os.ReadFile(st.indexPath())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(target, data, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(st.indexPath()); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, st.indexPath()); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	if _, err := st.List(); err == nil {
		t.Fatal("expected symlinked index.json to be refused")
	}
}

func TestRestoreSymlinkAndSubdirSafety(t *testing.T) {
	dir := t.TempDir()
	st, err := Open(filepath.Join(dir, "vault"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	src := filepath.Join(dir, "sample.bin")
	if err := os.WriteFile(src, []byte("payload-bytes"), 0o640); err != nil {
		t.Fatal(err)
	}
	entry, err := st.Quarantine(src, "Test.Sample", true)
	if err != nil {
		t.Fatalf("Quarantine: %v", err)
	}

	// Refuse symlink destination even with overwrite=true.
	victim := filepath.Join(dir, "victim.txt")
	if err := os.WriteFile(victim, []byte("untouched"), 0o600); err != nil {
		t.Fatal(err)
	}
	linkDest := filepath.Join(dir, "link-dest")
	if err := os.Symlink(victim, linkDest); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	if _, err := st.Restore(entry.ID, linkDest, true); err == nil {
		t.Fatal("expected symlink restore destination to be refused")
	}
	if got, _ := os.ReadFile(victim); string(got) != "untouched" {
		t.Fatalf("victim modified: %q", string(got))
	}

	// Refuse symlinked parent directory.
	realSub := filepath.Join(dir, "real-sub")
	if err := os.Mkdir(realSub, 0o755); err != nil {
		t.Fatal(err)
	}
	linkParent := filepath.Join(dir, "link-parent")
	if err := os.Symlink(realSub, linkParent); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Restore(entry.ID, filepath.Join(linkParent, "out.bin"), false); err == nil {
		t.Fatal("expected symlinked parent directory to be refused")
	}

	// Restore cleanly into nested new directory; refuse duplicate when !overwrite; allow overwrite.
	dest := filepath.Join(dir, "nested", "sub", "restored.bin")
	if _, err := st.Restore(entry.ID, dest, false); err != nil {
		t.Fatalf("Restore into nested subdir: %v", err)
	}
	if got, _ := os.ReadFile(dest); string(got) != "payload-bytes" {
		t.Fatalf("restored bytes = %q, want payload-bytes", string(got))
	}
	if _, err := st.Restore(entry.ID, dest, false); !errors.Is(err, ErrExists) {
		t.Fatalf("expected ErrExists on duplicate restore, got %v", err)
	}
	if _, err := st.Restore(entry.ID, dest, true); err != nil {
		t.Fatalf("Restore overwrite: %v", err)
	}
}
