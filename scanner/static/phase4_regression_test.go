package static

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSSDeepBlockSizeOverflowAndLookup(t *testing.T) {
	huge := strings.Repeat("9", 25) + ":abc:def"
	if got := ssdeepBlockSize(huge); got != 0 {
		t.Fatalf("ssdeepBlockSize(overflow) = %d, want 0", got)
	}
	db := NewFuzzyDB()
	_ = db.Add(FuzzyEntry{Type: FuzzySSDeep, Hash: "3:abc:def", ThreatName: "Test.Sample", Line: 1})
	// Must not panic or wrap bs*2 negative.
	_ = db.Lookup(FuzzyHashes{SSDeep: huge}, "")
}

func TestFuzzyDBDuplicateRejectedWithZeroValue(t *testing.T) {
	var db FuzzyDB
	imp := "0123456789abcdef0123456789abcdef"
	if err := db.Add(FuzzyEntry{Type: FuzzyImphash, Hash: imp, ThreatName: "First", Line: 1}); err != nil {
		t.Fatalf("first Add: %v", err)
	}
	err := db.Add(FuzzyEntry{Type: FuzzyImphash, Hash: imp, ThreatName: "Second", Line: 2})
	if err == nil || !strings.Contains(err.Error(), "First") || !strings.Contains(err.Error(), "line 1") {
		t.Fatalf("expected duplicate error referencing First/line 1, got %v", err)
	}
}

func TestAddFuzzySignatureRefusesSymlinkAndInsertsNewline(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "target.db")
	if err := os.WriteFile(target, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "fuzzy.db")
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	if err := AddFuzzySignature(link, FuzzyImphash, "0123456789abcdef0123456789abcdef", "Bad"); err == nil {
		t.Fatal("expected symlink refusal")
	}
	got, _ := os.ReadFile(target)
	if string(got) != "keep" {
		t.Fatalf("symlink target modified: %q", string(got))
	}

	realDB := filepath.Join(dir, "real.db")
	seed := "IMPHASH|aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa|Seed"
	if err := os.WriteFile(realDB, []byte(seed), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := AddFuzzySignature(realDB, FuzzyImphash, "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", "Next"); err != nil {
		t.Fatalf("AddFuzzySignature: %v", err)
	}
	body, err := os.ReadFile(realDB)
	if err != nil {
		t.Fatal(err)
	}
	want := seed + "\nIMPHASH|bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb|Next\n"
	if string(body) != want {
		t.Fatalf("got %q, want %q", string(body), want)
	}
}

func TestTelfhashExcludedEmpty(t *testing.T) {
	if !telfhashExcluded("") {
		t.Fatal("expected empty symbol name to be excluded")
	}
}
