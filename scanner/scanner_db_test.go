package scanner

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLoadSignaturesDirectoryAndClamAV(t *testing.T) {
	dir := t.TempDir()
	hSHA256 := strings.Repeat("12", 32)
	hMD5 := strings.Repeat("34", 16)
	hSHA1 := strings.Repeat("56", 20)

	// CAU native format file.
	if err := os.WriteFile(filepath.Join(dir, "01-cau.txt"), []byte(
		"# native hashes\nSHA256|"+hSHA256+"|FamilyA\n",
	), 0o644); err != nil {
		t.Fatal(err)
	}
	// ClamAV .hdb / .hsb file.
	if err := os.WriteFile(filepath.Join(dir, "02-clam.hdb"), []byte(
		hMD5+":12345:Win.Trojan.ClamTest\n"+
			hSHA1+":*:Linux.Backdoor.ClamWild:73\n",
	), 0o644); err != nil {
		t.Fatal(err)
	}
	// Non-signature file must be ignored.
	if err := os.WriteFile(filepath.Join(dir, "README.md"), []byte("not a signature file\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	// Duplicate across files should produce a warning and keep first entry.
	if err := os.WriteFile(filepath.Join(dir, "03-dup.hsb"), []byte(
		hSHA256+":999:ConflictingName\n",
	), 0o644); err != nil {
		t.Fatal(err)
	}

	db, err := LoadSignatures(dir)
	if err != nil {
		t.Fatalf("LoadSignatures(dir): %v", err)
	}
	if db.Count() != 3 {
		t.Fatalf("Count() = %d, want 3 (warnings: %v)", db.Count(), db.Warnings())
	}
	if db.Skipped() != 1 {
		t.Errorf("Skipped() = %d, want 1", db.Skipped())
	}
	if sig, ok := db.Lookup(hSHA256); !ok || sig.ThreatName != "FamilyA" || sig.HashType != "SHA256" {
		t.Errorf("SHA256 lookup = %+v, %v", sig, ok)
	}
	if sig, ok := db.Lookup(hMD5); !ok || sig.ThreatName != "Win.Trojan.ClamTest" || sig.HashType != "MD5" {
		t.Errorf("MD5 ClamAV lookup = %+v, %v", sig, ok)
	}
	if sig, ok := db.Lookup(hSHA1); !ok || sig.ThreatName != "Linux.Backdoor.ClamWild" || sig.HashType != "SHA1" {
		t.Errorf("SHA1 ClamAV lookup = %+v, %v", sig, ok)
	}
	if db.Source() != dir {
		t.Errorf("Source() = %q, want %q", db.Source(), dir)
	}
}

func TestShippedDatabaseIncludesCuratedRealFamilies(t *testing.T) {
	db, err := LoadSignatures(repoSignatures)
	if err != nil {
		t.Fatal(err)
	}
	if db.Count() < 30 {
		t.Fatalf("shipped database has only %d signatures, expected >= 30 curated real entries", db.Count())
	}
	mustMatch := map[string]string{
		"ce77d116a074dab7a22a0fd4f2c1ab475f16eec42e1ded3c0b0aa8211fe858d6": "SUNBURST",
		"0f5c81f14171b74fcc9777d302304d964e63ffc2d7b634ef023a7249d9b5d875": "XZ Utils",
		"93f4262fce8c6b4f8e239c35a0679fbbbb722141b95a5f2af53a2bcafe4edd1c": "BPFDoor",
		"bbfe7289de6ab1f374d0bcbeecf31cad2333b0928ea883ca13b9e733b58e27b1": "BlackCat",
		"01aa278b07b58dc46c84bd0b1b5c8e9ee4e62ea0bf7a695862444af32e87f1fd": "RTCore64",
	}
	for hash, wantSub := range mustMatch {
		sig, ok := db.Lookup(hash)
		if !ok {
			t.Errorf("missing expected real hash %s (%s)", hash, wantSub)
			continue
		}
		if !strings.Contains(sig.ThreatName, wantSub) {
			t.Errorf("hash %s labelled %q, want substring %q", hash, sig.ThreatName, wantSub)
		}
	}
}
