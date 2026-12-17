package bootscan

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

// S2-02 (audit repro): a sysfs attribute symlinked out of the granted root
// must be skipped with a visible note, its content never read.
func TestFirmwareVendorSymlinkEscapeRefused(t *testing.T) {
	root := t.TempDir()
	dev := filepath.Join(root, "bus", "pci", "devices", "0000:01:00.0")
	writeFile(t, filepath.Join(dev, "rom"), "")
	writeFile(t, filepath.Join(dev, "device"), "0x1c82\n")
	writeFile(t, filepath.Join(dev, "class"), "0x030000\n")
	secret := filepath.Join(t.TempDir(), "secret")
	writeFile(t, secret, "0xSECRET\n")
	if err := os.Symlink(secret, filepath.Join(dev, "vendor")); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	rep, _, notes := ScanFirmware(root)
	if rep == nil || len(rep.OptionROMs) != 1 {
		t.Fatalf("report %+v notes %v", rep, notes)
	}
	if got := rep.OptionROMs[0].Vendor; got != "" {
		t.Errorf("vendor = %q: escaped content leaked into the inventory", got)
	}
	if rep.PCIRead {
		t.Error("PCIRead = true despite an escaped attribute; the inventory is incomplete and must say so")
	}
	if !strings.Contains(strings.Join(notes, "\n"), "resolves outside") {
		t.Errorf("notes = %v, want a visible escape note", notes)
	}
	// The sane fields of the same device still read.
	if rep.OptionROMs[0].Device != "0x1c82" {
		t.Errorf("device = %q, want 0x1c82 (in-root files still read)", rep.OptionROMs[0].Device)
	}
}

// S2-02: in-root symlinks are how real sysfs is laid out (bus/pci/devices
// entries link to devices/…) and must keep reading.
func TestFirmwareInRootSymlinksStillRead(t *testing.T) {
	root := t.TempDir()
	realDev := filepath.Join(root, "devices", "0000:02:00.0")
	writeFile(t, filepath.Join(realDev, "rom"), "")
	writeFile(t, filepath.Join(realDev, "vendor"), "0x10de\n")
	writeFile(t, filepath.Join(realDev, "device"), "0x22b0\n")
	writeFile(t, filepath.Join(realDev, "class"), "0x030200\n")
	entries := filepath.Join(root, "bus", "pci", "devices")
	if err := os.MkdirAll(entries, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(realDev), filepath.Join(entries, "0000:02:00.0")); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	// And an attribute-level in-root link.
	writeFile(t, filepath.Join(realDev, "vendor-real"), "0x10de\n")
	if err := os.Remove(filepath.Join(realDev, "vendor")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("vendor-real", filepath.Join(realDev, "vendor")); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	rep, _, notes := ScanFirmware(root)
	if rep == nil || len(rep.OptionROMs) != 1 {
		t.Fatalf("report %+v notes %v", rep, notes)
	}
	rom := rep.OptionROMs[0]
	if rom.Vendor != "0x10de" || rom.Device != "0x22b0" || rom.Class != "0x030200" {
		t.Errorf("in-root symlinked device read = %+v, want vendor/device/class through the links", rom)
	}
	if strings.Contains(strings.Join(notes, "\n"), "resolves outside") {
		t.Errorf("notes = %v, want no escape note for in-root links", notes)
	}
}

// S2-02: an EFI variable symlinked out of efivarfs is unreadable (named),
// never read through.
func TestEFIVarSymlinkEscapeRefused(t *testing.T) {
	dir := t.TempDir()
	secret := filepath.Join(t.TempDir(), "secret")
	writeFile(t, secret, "\x07\x00\x00\x00\x01") // attrs + payload 1 (SecureBoot on)
	link := filepath.Join(dir, "SecureBoot-"+guidGlobal)
	if err := os.Symlink(secret, link); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	rep, _, _ := ScanEFIVars(dir, "")
	if rep == nil {
		t.Fatal("nil report")
	}
	if rep.SecureBoot != nil {
		t.Errorf("SecureBoot = %v: escaped variable content was read", *rep.SecureBoot)
	}
	found := false
	for _, n := range rep.Unreadable {
		if n == "SecureBoot" {
			found = true
		}
	}
	if !found {
		t.Errorf("Unreadable = %v, want SecureBoot named", rep.Unreadable)
	}

	// In-root link to a sibling variable still reads.
	dir3 := t.TempDir()
	writeFile(t, filepath.Join(dir3, "real-"+guidGlobal), "\x07\x00\x00\x00\x01")
	if err := os.Symlink(filepath.Join(dir3, "real-"+guidGlobal), filepath.Join(dir3, "SecureBoot-"+guidGlobal)); err != nil {
		t.Skip(err)
	}
	rep3, _, _ := ScanEFIVars(dir3, "")
	if rep3 == nil || rep3.SecureBoot == nil || !*rep3.SecureBoot {
		t.Errorf("in-root linked SecureBoot = %+v, want true", rep3)
	}
}
