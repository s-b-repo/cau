package ole

import (
	"strings"
	"testing"
)

// S1-07: a printable decoy CompressedContainer placed before the real
// module source must not shadow it. scanForVBASource now evaluates every
// printable candidate and ranks them (declared TextOffset first, then
// macro keywords, printable ratio, length) instead of returning the first.

func TestDecoyContainerDoesNotShadowRealSource(t *testing.T) {
	// Decoy is longer than the real source and perfectly printable, but
	// names no execution primitive. Under first-printable-wins it shadowed
	// the real source entirely.
	decoySrc := strings.Repeat("Sub Tidy()\r\n    Dim total As Long\r\n    total = total + 1\r\nEnd Sub\r\n", 4)
	realSrc := "Attribute VB_Name = \"NewMacros\"\r\n" +
		"Sub AutoOpen()\r\n" +
		"    Shell(\"powershell -nop -w hidden\"), vbHide\r\n" +
		"End Sub\r\n"
	stream := append([]byte{0, 0, 0, 0, 0, 0, 0, 0}, compressVBA([]byte(decoySrc))...)
	stream = append(stream, compressVBA([]byte(realSrc))...)

	data := buildCFB(
		oleEntry{name: "VBA", storage: true},
		oleEntry{name: "dir", content: []byte("not a container")},
		oleEntry{name: "NewMacros", content: stream},
	)
	r := Analyze(data, Options{})
	for _, class := range []string{"ole.vba.autoexec", "ole.exec.shell", "ole.exec.powershell"} {
		if _, ok := findClass(r.Findings, class); !ok {
			t.Fatalf("decoy shadowed the real source: missing %s; findings %+v", class, r.Findings)
		}
	}
	if !r.Detected() {
		t.Fatalf("real AutoOpen/Shell source not detected behind decoy: %+v", r.Findings)
	}
}

// At a declared TextOffset, the candidate there wins over an earlier
// keyword-bearing decoy: ranking puts the stomp-declared source first.
func TestTextOffsetCandidateWinsOverDecoy(t *testing.T) {
	decoySrc := "Sub AutoOpen()\r\n    MsgBox \"nothing here\"\r\nEnd Sub\r\n"
	realSrc := "Attribute VB_Name = \"Module1\"\r\nSub Helper()\r\n    Dim x As Long\r\n    x = 1\r\nEnd Sub\r\n"

	prefix := filler(64)
	decoy := compressVBA([]byte(decoySrc))
	real := compressVBA([]byte(realSrc))
	stream := append(append(append([]byte(nil), prefix...), decoy...), real...)
	textOffset := uint32(len(prefix) + len(decoy))

	data := vbaDoc(nil,
		[]dirMod{{name: "Module1", offset: textOffset}},
		map[string][]byte{"Module1": stream})
	r := Analyze(data, Options{})
	// The decoy AutoOpen was NOT chosen as the module source.
	if _, ok := findClass(r.Findings, "ole.vba.autoexec"); ok {
		t.Fatalf("earlier decoy outranked the TextOffset source: %+v", r.Findings)
	}
	// The declared source is present (stomp pass agrees), and the decoy
	// text sitting in the p-code region is reported as a mismatch, which
	// is the stomping heuristic doing its own job — not a regression here.
	if len(r.Parsed.VBAProjects) != 1 || len(r.Parsed.VBAProjects[0].Modules) != 1 {
		t.Fatalf("module table missing: %+v", r.Parsed)
	}
	if st := r.Parsed.VBAProjects[0].Modules[0].SourceState; st != srcPresent {
		t.Fatalf("source state at TextOffset = %q, want %q", st, srcPresent)
	}
}
