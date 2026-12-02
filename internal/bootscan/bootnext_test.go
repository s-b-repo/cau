package bootscan

import (
	"strings"
	"testing"
)

// BootNext is the one-shot override a firmware update uses to boot the updater
// once, and the primitive an attacker uses to boot a loader once. The variable
// is therefore read and reported, and the report distinguishes the three
// shapes: the ordinary update shape (observed, never scored), the entry outside
// the host's own order (scored), and the entry that does not exist at all
// (scored highest, because the next boot has nowhere to go).
func bootnextFixture(t *testing.T, next string, entry bool, inOrder bool) (*EFIReport, []Finding) {
	t.Helper()
	dir := efivars(t, true, false, sigList(1))
	if next != "" {
		// The variable is a little-endian 16-bit entry id: Boot0003 is the
		// bytes {3, 0}, and the reader's Uint16 is what makes that 0x0003. The
		// id's last two characters are its number, so they are the bytes.
		writeVar(t, dir, "BootNext", guidGlobal, []byte{byte(hexNibble(next[3])), byte(hexNibble(next[2]))})
	}
	if entry {
		p := `\EFI\gone\loader.efi`
		if next == "0003" {
			p = `\EFI\evil\bootkit.efi`
		}
		writeVar(t, dir, "Boot"+next, guidGlobal, loadOption(inOrder, "Redirected", p))
		if inOrder {
			writeVar(t, dir, "BootOrder", guidGlobal, []byte{1, 0, 3, 0})
		}
	}
	rep, fs, _ := ScanEFIVars(dir, "")
	return rep, fs
}

func hexNibble(c byte) int {
	switch {
	case c >= '0' && c <= '9':
		return int(c - '0')
	case c >= 'a' && c <= 'f':
		return int(c-'a') + 10
	default:
		return int(c-'A') + 10
	}
}

func TestBootNextIsRead(t *testing.T) {
	rep, _ := bootnextFixture(t, "0003", true, true)
	if rep.BootNext != "0003" {
		t.Errorf("BootNext = %q, want 0003", rep.BootNext)
	}
}

// findingOf returns the finding of a class, or nil. hasClass only says whether
// one is there; these tests read its score and its detail.
func findingOf(fs []Finding, class string) *Finding {
	for i := range fs {
		if fs[i].Class == class {
			return &fs[i]
		}
	}
	return nil
}

// classesOf lists the classes a scan produced, for the failure messages.
func classesOf(fs []Finding) []string {
	out := make([]string, 0, len(fs))
	for _, f := range fs {
		out = append(out, f.Class)
	}
	return out
}

// The ordinary shape: a redirect to an entry the order also lists, which is
// what an update leaves behind. Observed, never scored.
func TestBootNextInOrderIsObservedNotJudged(t *testing.T) {
	_, fs := bootnextFixture(t, "0003", true, true)
	f := findingOf(fs, "efi.bootnext-pending")
	if f == nil {
		t.Fatalf("an in-order pending override must be reported: %v", classesOf(fs))
	}
	if f.Score != 0 {
		t.Errorf("the update shape must not be scored: %+v", f)
	}
}

// An entry outside the host's own order: the next boot goes where this host
// would not choose by itself.
func TestBootNextOutsideOrderIsScored(t *testing.T) {
	_, fs := bootnextFixture(t, "0007", true, false)
	f := findingOf(fs, "efi.bootnext-outside-order")
	if f == nil {
		t.Fatalf("an out-of-order override must be reported: %v", classesOf(fs))
	}
	if f.Score < 1 {
		t.Errorf("the out-of-order shape must be scored: %+v", f)
	}
	if !strings.Contains(f.Detail, "0007") {
		t.Errorf("the entry named must be the one it names: %q", f.Detail)
	}
}

// An override that points nowhere: hostile or broken, and the next boot has
// nothing to run.
func TestBootNextPointingNowhereIsScored(t *testing.T) {
	_, fs := bootnextFixture(t, "0007", false, false)
	f := findingOf(fs, "efi.bootnext-dangling")
	if f == nil {
		t.Fatalf("a dangling override must be reported: %v", classesOf(fs))
	}
	if f.Score < 1 {
		t.Errorf("the dangling shape must be scored: %+v", f)
	}
}

// No BootNext at all is not a finding: most hosts have none, and reporting its
// absence would be reporting the normal.
func TestNoBootNextIsNoFinding(t *testing.T) {
	_, fs := bootnextFixture(t, "", false, false)
	for _, f := range fs {
		if strings.HasPrefix(f.Class, "efi.bootnext-") {
			t.Errorf("no BootNext variable produced %s", f.Class)
		}
	}
}
