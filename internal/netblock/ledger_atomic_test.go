package netblock

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func ledgerBlocker(t *testing.T, ledger string) *Blocker {
	t.Helper()
	fw := newFakeFW("nft")
	b, err := Open(Options{
		Backend: BackendNFT,
		DryRun:  false,
		Run:     fw.run,
		Look:    fw.look,
		Ledger:  ledger,
		Protect: []string{},
	})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// S2-11: a reason carrying newlines/tabs cannot forge extra ledger lines.
func TestLedgerReasonCannotForgeLines(t *testing.T) {
	ledger := filepath.Join(t.TempDir(), "netblock.log")
	b := ledgerBlocker(t, ledger)
	if _, err := b.Block("203.0.113.9", "incident x\n203.0.113.66\tforged\treason"); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(ledger)
	if err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(strings.TrimRight(string(data), "\n"), "\n"); n != 0 {
		t.Errorf("ledger holds %d embedded newlines; a forged second line exists: %q", n, data)
	}
	if strings.Contains(string(data), "\n203.0.113.66") {
		t.Errorf("ledger contains a forged entry line: %q", data)
	}
}

// S2-11: a symlink at the ledger path receives no append; its target is
// untouched (the block itself still stands, per record's contract).
func TestLedgerSymlinkRefused(t *testing.T) {
	dir := t.TempDir()
	victim := filepath.Join(dir, "victim.log")
	if err := os.WriteFile(victim, []byte("precious\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "netblock.log")
	if err := os.Symlink(victim, link); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	b := ledgerBlocker(t, link)
	if _, err := b.Block("203.0.113.9", "incident x"); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(victim)
	if err != nil || string(got) != "precious\n" {
		t.Errorf("ledger symlink target = %q, %v; want untouched", got, err)
	}
}
