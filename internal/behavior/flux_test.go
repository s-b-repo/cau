package behavior

import (
	"strings"
	"testing"
	"time"
)

// fixedClock lets the window be stepped without sleeping.
type fixedClock struct{ t time.Time }

func (c *fixedClock) now() time.Time { return c.t }

func newFluxAt(start time.Time) (*Flux, *fixedClock) {
	c := &fixedClock{t: start}
	f := NewFlux()
	f.now = c.now
	return f, c
}

// burst renames n distinct names into dir, one instant apart.
func burst(f *Flux, dir string, n int) {
	for i := 0; i < n; i++ {
		f.Record(dir+"/doc"+itoa(i)+".locked", true)
	}
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b []byte
	for n > 0 {
		b = append([]byte{byte('0' + n%10)}, b...)
		n /= 10
	}
	return string(b)
}

func TestRenameStormTripsAndOnlyOnRenames(t *testing.T) {
	start := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	f, c := newFluxAt(start)
	dir := "/home/alice/Documents"

	// Red: a whole directory's files renamed in one pass.
	burst(f, dir, DefaultStormThreshold)
	got := f.Findings()
	if len(got) != 1 {
		t.Fatalf("a %d-rename burst in one directory produced %d findings, want 1", DefaultStormThreshold, len(got))
	}
	fl := got[0]
	if fl.Class != ClassRenameStorm || fl.Score != StormScore || fl.Technique != stormTechnique {
		t.Errorf("finding = %+v", fl)
	}
	if !strings.Contains(fl.Detail, "rename-storm") || !strings.Contains(fl.Detail, "file-manager drag") {
		t.Errorf("the detail must name the shape and the honest FP class: %q", fl.Detail)
	}
	// The same burst keeps being reported while it continues, and stops when
	// the window drains: what it described is over.
	if len(f.Findings()) != 0 {
		t.Error("an already-reported storm must not be re-raised every cycle")
	}
	c.t = start.Add(2*DefaultStormWindow + time.Second)
	if len(f.Findings()) != 0 {
		t.Error("a storm older than the window must stop being reported")
	}
}

func TestCreationsAreNotARenameStorm(t *testing.T) {
	start := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	f, _ := newFluxAt(start)
	// The extraction shape: thousands of new names, none moved.
	for i := 0; i < DefaultStormThreshold*3; i++ {
		f.Record("/home/alice/Downloads/extract"+itoa(i), false)
	}
	if got := f.Findings(); got != nil {
		t.Errorf("creation volume reported as a rename storm: %+v", got)
	}
}

func TestStormIsPerDirectory(t *testing.T) {
	start := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	f, _ := newFluxAt(start)
	// A steady drip across many directories is many hosts' worth of ordinary
	// work, not one directory's storm: the count is per directory.
	half := DefaultStormThreshold / 2
	for i := 0; i < half; i++ {
		f.Record("/home/alice/Documents/a"+itoa(i), true)
		f.Record("/home/alice/Downloads/b"+itoa(i), true)
	}
	if got := f.Findings(); got != nil {
		t.Errorf("two half-threshold directories reported: %+v", got)
	}
}

func TestSlidingWindowDrains(t *testing.T) {
	start := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	f, c := newFluxAt(start)
	dir := "/home/alice/Documents"
	burst(f, dir, DefaultStormThreshold)
	if len(f.Findings()) != 1 {
		t.Fatal("the burst did not trip")
	}
	// Moving the clock forward in window-sized steps leaves only the tail.
	c.t = start.Add(DefaultStormWindow + time.Second)
	if f.Findings() != nil {
		t.Fatal("a fully drained window still reported")
	}
}

func TestRepeatedRenameOfOneNameIsOneRename(t *testing.T) {
	start := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	f, _ := newFluxAt(start)
	for i := 0; i < DefaultStormThreshold*2; i++ {
		f.Record("/home/alice/Documents/report.docx", true)
	}
	if got := f.Findings(); got != nil {
		t.Errorf("one name hammered reported as a storm: %+v", got)
	}
}

func TestEncryptExtensionCreationStorm(t *testing.T) {
	start := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	f, c := newFluxAt(start)
	dir := "/home/alice/Documents"

	// Copy-encrypt-delete ransomware writes newly created .locked/.pdf.enc files without renaming.
	for i := 0; i < DefaultEncryptStormThreshold; i++ {
		if i%2 == 0 {
			f.Record(dir+"/doc"+itoa(i)+".pdf.enc", false)
		} else {
			f.Record(dir+"/sheet"+itoa(i)+".locked", false)
		}
	}
	got := f.Findings()
	if len(got) != 1 || got[0].Class != ClassEncryptExtStorm || got[0].Score != StormScore || got[0].Technique != stormTechnique {
		t.Fatalf("expected %s finding, got %+v", ClassEncryptExtStorm, got)
	}
	// Draining the window stops reporting.
	c.t = start.Add(DefaultStormWindow + time.Second)
	if got := f.Findings(); got != nil {
		t.Fatalf("drained encrypt-ext window still reported: %+v", got)
	}
}
