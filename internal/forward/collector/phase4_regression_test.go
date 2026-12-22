package collector

import (
	"strings"
	"testing"
	"unicode/utf8"
)

func TestSnippetPreservesUTF8Boundary(t *testing.T) {
	in := []byte(strings.Repeat("a", 199) + "é" + "tail")
	got := snippet(in)
	if !utf8.ValidString(got) {
		t.Fatalf("snippet split UTF-8 rune: %q", got)
	}
}
