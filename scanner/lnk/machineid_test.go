package lnk

import (
	"encoding/binary"
	"testing"
)

// S1-10 regression test for the MS-SHLLINK StringData layout audit. The spec
// ([MS-SHLLINK] §2.4) defines exactly five StringData entries — NAME_STRING,
// RELATIVE_PATH, WORKING_DIR, COMMAND_LINE_ARGUMENTS, ICON_LOCATION — and
// no MachineID string; MachineID is the 16-byte field inside the
// TrackerDataBlock ExtraData block (§2.5.10). This fixture puts a
// TrackerDataBlock (with a MachineID in it) in ExtraData after a malicious
// argument string: if the parser consumed a phantom MachineID StringData
// entry, the ExtraData walk would misalign and the argument findings would
// be lost or a truncation warning raised instead.
func TestTrackerBlockMachineIDDoesNotMisalignStringData(t *testing.T) {
	base := buildLNK(lnkSpec{
		hasArgs:      true,
		args:         "powershell -enc AAAA",
		hasIcon:      true,
		iconLoc:      `C:\icons\doc.ico`,
		omitTerminal: true,
	})

	// TrackerDataBlock: BlockSize 0x60, signature 0xA0000003, Length 0x58,
	// Version 0, MachineID "test-host" (16 bytes), Droid + DroidBirth zeros.
	block := make([]byte, 0x60)
	binary.LittleEndian.PutUint32(block[0:], 0x60)
	binary.LittleEndian.PutUint32(block[4:], 0xA0000003)
	binary.LittleEndian.PutUint32(block[8:], 0x58)
	copy(block[16:], []byte("test-host"))
	data := append(append([]byte(nil), base...), block...)
	data = append(data, u32b(0)...) // TerminalBlock

	r := Analyze(data, Options{})
	if r.Parsed == nil {
		t.Fatal("no parsed summary")
	}
	if len(r.Parsed.ExtraBlocks) == 0 {
		t.Fatalf("TrackerDataBlock not walked as ExtraData: %+v", r.Parsed)
	}
	foundSig := false
	for _, s := range r.Parsed.ExtraBlocks {
		if s == "0xa0000003" {
			foundSig = true
		}
	}
	if !foundSig {
		t.Fatalf("extra blocks = %v, want the tracker signature present", r.Parsed.ExtraBlocks)
	}
	if _, ok := findClass(r.Findings, "lnk.command.powershell"); !ok {
		t.Fatalf("arguments misaligned by phantom MachineID string: findings %+v parsed %+v", r.Findings, r.Parsed)
	}
	if r.Parsed.Warning != "" {
		// A truncation warning here would mean the walk lost alignment.
		t.Fatalf("unexpected parse warning (misalignment?): %q", r.Parsed.Warning)
	}
}
