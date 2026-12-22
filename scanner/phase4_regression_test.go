package scanner

import (
	"os"
	"path/filepath"
	"testing"
)

func TestAddSignatureRefusesSymlinkAndInsertsNewline(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "target.txt")
	if err := os.WriteFile(target, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "sigs.db")
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	if err := AddSignature(link, "MD5", "d41d8cd98f00b204e9800998ecf8427e", "Bad"); err == nil {
		t.Fatal("expected symlink refusal")
	}
	got, _ := os.ReadFile(target)
	if string(got) != "keep" {
		t.Fatalf("symlink target modified: %q", string(got))
	}

	realDB := filepath.Join(dir, "real.db")
	seed := "MD5|aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa|Seed"
	if err := os.WriteFile(realDB, []byte(seed), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := AddSignature(realDB, "MD5", "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", "Next"); err != nil {
		t.Fatalf("AddSignature: %v", err)
	}
	body, err := os.ReadFile(realDB)
	if err != nil {
		t.Fatal(err)
	}
	want := seed + "\nMD5|bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb|Next\n"
	if string(body) != want {
		t.Fatalf("got %q, want %q", string(body), want)
	}
}
