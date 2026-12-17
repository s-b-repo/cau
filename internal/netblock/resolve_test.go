package netblock

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// S2-04: a tool planted in a caller-writable PATH directory must never be
// executed. Resolution searches trusted directories only (here: an empty
// test dir standing in for them), so with no trusted nft the block fails
// visibly instead of running the plant.
func TestEvilPathToolIsNotExecuted(t *testing.T) {
	evilDir := t.TempDir()
	marker := filepath.Join(evilDir, "pwned")
	evil := "#!/bin/sh\ntouch " + marker + "\n"
	if err := os.WriteFile(filepath.Join(evilDir, "nft"), []byte(evil), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", evilDir)

	var ran []string
	run := func(name string, args []string, stdin string) ([]byte, error) {
		ran = append(ran, name+" "+strings.Join(args, " "))
		return nil, nil
	}
	_, err := Open(Options{
		Backend:  BackendNFT,
		Run:      run,
		toolDirs: []string{t.TempDir()}, // trusted dirs, containing no nft
	})
	if err == nil {
		t.Fatal("Open with no trusted nft succeeded, want a visible resolution failure")
	}
	for _, line := range ran {
		if strings.Contains(line, evilDir) {
			t.Errorf("evil tool was executed: %q", line)
		}
	}
	if _, serr := os.Stat(marker); !os.IsNotExist(serr) {
		t.Errorf("evil nft ran (marker exists, stat err = %v)", serr)
	}
}

// S2-15: the protected set is recomputed per Block on Linux paths, so a
// gateway that becomes this peer's address between Open and Block refuses.
func TestLinuxProtectRecheckPerBlock(t *testing.T) {
	proc := t.TempDir()
	if err := os.MkdirAll(filepath.Join(proc, "net"), 0o755); err != nil {
		t.Fatal(err)
	}
	etc := t.TempDir()
	route := filepath.Join(proc, "net", "route")
	// 192.168.1.1 little-endian hex, as /proc/net/route spells it.
	if err := os.WriteFile(route, []byte("Iface\tDestination\tGateway\tFlags\neth0\t00000000\t0101A8C0\t0003\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	fw := newFakeFW("nft")
	b, err := Open(Options{
		Backend: BackendNFT, Run: fw.run, Look: fw.look,
		ProcRoot: proc, EtcRoot: etc,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := b.Block("203.0.113.9", "incident one"); err != nil {
		t.Fatalf("first block (peer not protected yet): %v", err)
	}
	// The gateway changes: 203.0.113.9 is now the default gateway.
	if err := os.WriteFile(route, []byte("Iface\tDestination\tGateway\tFlags\neth0\t00000000\t097100CB\t0003\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := b.Block("203.0.113.9", "incident two"); !errors.Is(err, ErrProtected) {
		t.Fatalf("second block err = %v, want ErrProtected after the gateway moved", err)
	}
	// The old gateway is no longer protected (the set is recomputed, not
	// merely grown), so it may be blocked now.
	if _, err := b.Block("192.168.1.1", "incident three"); err != nil {
		t.Errorf("former gateway should be blockable after recompute: %v", err)
	}
}
