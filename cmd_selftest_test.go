package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/s-b-repo/cau/internal/report"
)

func TestCLISelftestRecordVerifyTamper(t *testing.T) {
	work := t.TempDir()
	db := filepath.Join(work, "hashes.txt")
	os.WriteFile(db, []byte("SHA256|"+strings.Repeat("a", 64)+"|X\n"), 0o644)
	m := filepath.Join(work, "integrity.json")

	// record
	code, out, errOut := runCLI(t, "selftest", "--record", "--db", db, "--manifest", m)
	if code != report.ExitOK {
		t.Fatalf("record: code=%d err=%s", code, errOut)
	}
	if !strings.Contains(out, "recorded integrity baseline") {
		t.Errorf("record output: %q", out)
	}

	// verify clean
	if code, _, _ := runCLI(t, "selftest", "--db", db, "--manifest", m); code != report.ExitOK {
		t.Errorf("verify clean: code=%d", code)
	}

	// tamper → ExitThreat
	os.WriteFile(db, []byte("SHA256|"+strings.Repeat("b", 64)+"|Evil\n"), 0o644)
	code, _, errOut = runCLI(t, "selftest", "--db", db, "--manifest", m)
	if code != report.ExitThreat {
		t.Errorf("tampered: code=%d, want %d", code, report.ExitThreat)
	}
	if !strings.Contains(errOut, "TAMPER") {
		t.Errorf("expected a TAMPER line: %q", errOut)
	}
}

func TestCLISelftestSignedDefeatsRerecord(t *testing.T) {
	work := t.TempDir()
	db := filepath.Join(work, "hashes.txt")
	os.WriteFile(db, []byte("good\n"), 0o644)
	m := filepath.Join(work, "integrity.json")

	// Operator's signing keypair.
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	keyDir := t.TempDir()
	privFile := filepath.Join(keyDir, "priv.hex")
	pubFile := filepath.Join(keyDir, "pub.hex")
	os.WriteFile(privFile, []byte(hex.EncodeToString(priv.Seed())), 0o600)
	os.WriteFile(pubFile, []byte(hex.EncodeToString(pub)), 0o644)

	// Record a SIGNED baseline.
	if code, _, e := runCLI(t, "selftest", "--record", "--db", db, "--manifest", m, "--sign-key", privFile); code != report.ExitOK {
		t.Fatalf("signed record: code=%d err=%s", code, e)
	}
	// Verify against the pinned public key → OK.
	if code, out, _ := runCLI(t, "selftest", "--db", db, "--manifest", m, "--pubkey", pubFile); code != report.ExitOK {
		t.Fatalf("signed verify: code=%d out=%s", code, out)
	}

	// Attacker edits the content AND re-records the (unsigned) manifest to match.
	os.WriteFile(db, []byte("evil\n"), 0o644)
	if code, _, _ := runCLI(t, "selftest", "--record", "--db", db, "--manifest", m); code != report.ExitOK {
		t.Fatal("attacker re-record failed to run")
	}
	// Digest check alone would now pass — but verifying against the pinned key
	// catches it, because the attacker cannot produce a valid signature.
	code, _, errOut := runCLI(t, "selftest", "--db", db, "--manifest", m, "--pubkey", pubFile)
	if code != report.ExitThreat {
		t.Errorf("re-recorded manifest accepted: code=%d, want %d", code, report.ExitThreat)
	}
	if !strings.Contains(errOut, "signature") {
		t.Errorf("expected a signature failure: %q", errOut)
	}
}

// The kernel guard is the one component this engine cannot watch from inside
// itself: replacing cau-kernel's loader or its eBPF objects makes every
// kernel-level response — the exec freeze, the kill guard, the per-inode
// block — answer to whoever installed the replacement. The baseline has to
// name it, and a drifted object is tamper like any other resource.
func TestCLISelftestCoversTheKernelGuard(t *testing.T) {
	work := t.TempDir()
	db := filepath.Join(work, "hashes.txt")
	if err := os.WriteFile(db, []byte("x\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	bin := filepath.Join(work, "cau-kernel")
	if err := os.WriteFile(bin, []byte("loader\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(work, "objects")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	obj := filepath.Join(dir, "lsm_guard.bpf.o")
	if err := os.WriteFile(obj, []byte("guard\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "lsm_killguard.bpf.o"), []byte("killguard\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	m := filepath.Join(work, "integrity.json")

	record := []string{"selftest", "--record", "--db", db, "--manifest", m, "--kernel-guard-bin", bin, "--kernel-guard-dir", dir}
	if code, _, e := runCLI(t, record...); code != report.ExitOK {
		t.Fatalf("record: code=%d err=%s", code, e)
	}

	// Both guard entries are in the manifest, so the daemon's periodic verify
	// covers them without being told again.
	data, err := os.ReadFile(m)
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Entries []struct {
			Name string `json:"name"`
		} `json:"entries"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	named := map[string]bool{}
	for _, e := range doc.Entries {
		named[e.Name] = true
	}
	for _, want := range []string{"kernel-guard-bin", "kernel-guard-dir"} {
		if !named[want] {
			t.Errorf("baseline has no %q entry; entries: %v", want, named)
		}
	}

	// Clean.
	if code, _, _ := runCLI(t, "selftest", "--db", db, "--manifest", m, "--kernel-guard-bin", bin, "--kernel-guard-dir", dir); code != report.ExitOK {
		t.Errorf("verify clean: code=%d", code)
	}

	// A swapped eBPF object is tamper, and it says which resource drifted.
	if err := os.WriteFile(obj, []byte("replacement\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	code, _, errOut := runCLI(t, "selftest", "--db", db, "--manifest", m, "--kernel-guard-bin", bin, "--kernel-guard-dir", dir)
	if code != report.ExitThreat {
		t.Errorf("swapped eBPF object: code=%d, want %d", code, report.ExitThreat)
	}
	if !strings.Contains(errOut, "kernel-guard-dir") {
		t.Errorf("the drift must name the guard objects: %q", errOut)
	}

	// A missing object is drift too: an attacker who deletes the killguard
	// object disables that guard without replacing anything.
	if err := os.Remove(obj); err != nil {
		t.Fatal(err)
	}
	code, _, errOut = runCLI(t, "selftest", "--db", db, "--manifest", m, "--kernel-guard-bin", bin, "--kernel-guard-dir", dir)
	if code != report.ExitThreat {
		t.Errorf("deleted eBPF object: code=%d, want %d", code, report.ExitThreat)
	}
	if !strings.Contains(errOut, "kernel-guard-dir") {
		t.Errorf("the drift must name the guard objects: %q", errOut)
	}

	// The loader itself: put the objects back, swap the binary.
	if err := os.WriteFile(obj, []byte("guard\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(bin, []byte("replacement loader\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	code, _, errOut = runCLI(t, "selftest", "--db", db, "--manifest", m, "--kernel-guard-bin", bin, "--kernel-guard-dir", dir)
	if code != report.ExitThreat {
		t.Errorf("swapped guard binary: code=%d, want %d", code, report.ExitThreat)
	}
	if !strings.Contains(errOut, "kernel-guard-bin") {
		t.Errorf("the drift must name the guard binary: %q", errOut)
	}
}

// A host with no kernel guard must baseline cleanly: the resource is skipped,
// not failed, so one default command works whether or not the sibling
// project's install is present.
func TestCLISelftestKernelGuardAbsentIsSkipped(t *testing.T) {
	// Point discovery at nothing: a host with no guard install must baseline
	// cleanly, and the candidates are swapped rather than assumed absent
	// because this host — the one the suite runs on — has a real guard.
	oldBin, oldDir := kernelGuardBinPaths, kernelGuardDirPaths
	kernelGuardBinPaths = []string{"/no/such/cau-kernel"}
	kernelGuardDirPaths = []string{"/no/such/cau-kernel-objects"}
	t.Cleanup(func() { kernelGuardBinPaths, kernelGuardDirPaths = oldBin, oldDir })

	work := t.TempDir()
	db := filepath.Join(work, "hashes.txt")
	if err := os.WriteFile(db, []byte("x\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	m := filepath.Join(work, "integrity.json")
	if code, _, e := runCLI(t, "selftest", "--record", "--db", db, "--manifest", m); code != report.ExitOK {
		t.Fatalf("record on a host with no guard: code=%d err=%s", code, e)
	}
	data, err := os.ReadFile(m)
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Entries []struct {
			Name string `json:"name"`
		} `json:"entries"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	for _, e := range doc.Entries {
		if strings.HasPrefix(e.Name, "kernel-guard") {
			t.Errorf("an absent guard was recorded: %q", e.Name)
		}
	}
}

func TestCLISelftestMissingManifest(t *testing.T) {
	work := t.TempDir()
	db := filepath.Join(work, "hashes.txt")
	os.WriteFile(db, []byte("x\n"), 0o644)
	code, _, _ := runCLI(t, "selftest", "--db", db, "--manifest", filepath.Join(work, "nope.json"))
	if code != report.ExitRunFailed {
		t.Errorf("missing manifest: code=%d, want %d", code, report.ExitRunFailed)
	}
}

func TestCLISelftestSignedManifestShape(t *testing.T) {
	work := t.TempDir()
	db := filepath.Join(work, "hashes.txt")
	os.WriteFile(db, []byte("x\n"), 0o644)
	m := filepath.Join(work, "integrity.json")
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	privFile := filepath.Join(work, "priv.hex")
	os.WriteFile(privFile, []byte(hex.EncodeToString(priv.Seed())), 0o600)
	runCLI(t, "selftest", "--record", "--db", db, "--manifest", m, "--sign-key", privFile)
	data, _ := os.ReadFile(m)
	var doc struct {
		Signature string `json:"signature"`
	}
	json.Unmarshal(data, &doc)
	if doc.Signature == "" {
		t.Error("signed manifest has no signature field")
	}
}
