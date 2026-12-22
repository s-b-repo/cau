package wazuh

import (
	"strings"
	"testing"
	"unicode/utf8"
)

func TestTrimSnippetPreservesUTF8Boundary(t *testing.T) {
	in := []byte(strings.Repeat("a", 199) + "é" + "tail")
	got := trimSnippet(in)
	if !utf8.ValidString(got) {
		t.Fatalf("trimSnippet split UTF-8 rune: %q", got)
	}
}
