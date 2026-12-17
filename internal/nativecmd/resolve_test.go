package nativecmd

import (
	"os"
	"path/filepath"
	"testing"
)

func writeExec(t *testing.T, dir, name string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	return p
}

// S2-04: resolution searches only the given trusted dirs and fails visibly
// when the tool is not there — a PATH plant is invisible to it.
func TestResolveInDirsIgnoresPATH(t *testing.T) {
	trusted := t.TempDir()
	evil := t.TempDir()
	want := writeExec(t, trusted, "nft")
	writeExec(t, evil, "nft")
	t.Setenv("PATH", evil)

	got, err := ResolveInDirs("nft", []string{trusted})
	if err != nil {
		t.Fatal(err)
	}
	if got != want {
		t.Errorf("ResolveInDirs = %q, want trusted %q", got, want)
	}
	if _, err := ResolveInDirs("nft", []string{t.TempDir()}); err == nil {
		t.Error("ResolveInDirs resolved via PATH; want a visible failure when no trusted dir has the tool")
	}
	if _, err := ResolveInDirs("definitely-not-a-tool-cau", []string{trusted}); err == nil {
		t.Error("a missing tool resolved; want an error")
	}
	// An explicit operator path is made absolute and required executable.
	if got, err := ResolveInDirs(want, nil); err != nil || got != want {
		t.Errorf("explicit path = %q, %v; want %q", got, err, want)
	}
}
