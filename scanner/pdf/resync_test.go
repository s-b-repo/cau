package pdf

import "testing"

// S1-09: an unterminated literal string, hex string, or stream must
// resynchronise at the next object boundary instead of swallowing every
// following object, so a later /OpenAction, /Launch or /EmbeddedFile token
// is still seen. Well-formed files keep the old lexical behaviour: names
// inside terminated strings and stream bodies do not count.

func hasFindingClass(r *Result, class string) bool {
	for _, f := range r.Findings {
		if f.Class == class {
			return true
		}
	}
	return false
}

func TestResyncAfterUnterminatedLiteralString(t *testing.T) {
	data := []byte("%PDF-1.4\n" +
		"1 0 obj\n<< /Title (this literal is never closed\nendobj\n" +
		"2 0 obj\n<< /OpenAction << /S /JavaScript /JS (app.alert(1)) >> >>\nendobj\n")
	r := Analyze(data, Options{})
	if !hasFindingClass(r, "pdf.action.openaction") || !hasFindingClass(r, "pdf.javascript") {
		t.Fatalf("names after unterminated literal were swallowed: %+v parsed %+v", r.Findings, r.Parsed)
	}
	if r.Parsed == nil || !r.Parsed.HasOpenAction || !r.Parsed.HasJavaScript {
		t.Fatalf("parsed summary lost the resynchronised names: %+v", r.Parsed)
	}
	if r.Parsed.Warning == "" {
		t.Fatal("resync happened with no visible warning")
	}
}

func TestResyncAfterUnterminatedHexString(t *testing.T) {
	data := []byte("%PDF-1.4\n" +
		"1 0 obj\n<< /Title <0123ABCDEF\nendobj\n" +
		"2 0 obj\n<< /Launch << /F (cmd.exe) >> >>\nendobj\n")
	r := Analyze(data, Options{})
	if !hasFindingClass(r, "pdf.action.launch") {
		t.Fatalf("/Launch after unterminated hex string was swallowed: %+v", r.Findings)
	}
	if r.Parsed.Warning == "" {
		t.Fatal("resync happened with no visible warning")
	}
}

func TestResyncAfterUnterminatedStream(t *testing.T) {
	data := []byte("%PDF-1.4\n" +
		"1 0 obj\n<< /Length 9 >> stream\ngarbage!!\nendobj\n" +
		"2 0 obj\n<< /EmbeddedFile << /Type /Filespec >> >>\nendobj\n")
	r := Analyze(data, Options{})
	if !hasFindingClass(r, "pdf.embeddedfile") {
		t.Fatalf("/EmbeddedFile after unterminated stream was swallowed: %+v", r.Findings)
	}
	if r.Parsed.Warning == "" {
		t.Fatal("resync happened with no visible warning")
	}
}

// Differential control: in a well-formed file, names inside terminated
// literal/hex strings and stream bodies are prose, not object names, and
// no resync warning appears.
func TestTerminatedStringsStillHideNames(t *testing.T) {
	data := []byte("%PDF-1.4\n" +
		"1 0 obj\n<< /Title (/OpenAction /JavaScript) /Hex <2F4C61756E6368> >>\nendobj\n" +
		"2 0 obj\n<< /Length 4 >> stream\n/URI\nendstream\nendobj\n")
	r := Analyze(data, Options{})
	if r.Score != 0 || len(r.Findings) != 0 {
		t.Fatalf("terminated-string/stream names leaked into detection: %+v", r.Findings)
	}
	if r.Parsed != nil && r.Parsed.Warning != "" {
		t.Fatalf("well-formed file gained a resync warning: %q", r.Parsed.Warning)
	}
}

// An unterminated construct with no following object boundary still ends
// the scan cleanly at EOF (no panic, earlier names kept).
func TestUnterminatedAtEOFIsClean(t *testing.T) {
	data := []byte("%PDF-1.4\n1 0 obj\n<< /URI (http://x) /Title (never closed")
	r := Analyze(data, Options{})
	if !hasFindingClass(r, "pdf.uri") {
		t.Fatalf("/URI before the unterminated tail was lost: %+v", r.Findings)
	}
}
