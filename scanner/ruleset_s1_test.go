package scanner

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// S1-12: file sources keep libyara include support even when inline Text
// sources are present. Groups compile separately (file group with
// includes, text group without) and the scanner runs over both.
func TestMixedFileIncludeAndInlineCompile(t *testing.T) {
	dir := t.TempDir()
	included := filepath.Join(dir, "included.yar")
	main := filepath.Join(dir, "main.yar")
	if err := os.WriteFile(included, []byte("rule IncludedRule { strings: $a = \"INCLUDED_NEEDLE\" condition: $a }\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	mainSrc := "include \"" + included + "\"\n" +
		"rule MainRule { strings: $a = \"MAIN_NEEDLE\" condition: $a }\n"
	if err := os.WriteFile(main, []byte(mainSrc), 0o644); err != nil {
		t.Fatal(err)
	}

	ys, err := NewYaraScanner([]RuleSource{
		{Path: main},
		{Text: "rule InlineRule { strings: $a = \"INLINE_NEEDLE\" condition: $a }\n", Name: "inline"},
	})
	if err != nil {
		t.Fatalf("mixed file+inline compile failed: %v (warnings %v)", err, ys.Warnings())
	}
	defer ys.Close()
	if got := ys.RuleCount(); got != 3 {
		t.Fatalf("RuleCount = %d, want 3 (included + main + inline); warnings %v", got, ys.Warnings())
	}
	matches, err := ys.ScanMemYara([]byte("xx INCLUDED_NEEDLE yy MAIN_NEEDLE zz INLINE_NEEDLE"))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"IncludedRule", "MainRule", "InlineRule"} {
		found := false
		for _, m := range matches {
			if m.RuleName == want {
				found = true
			}
		}
		if !found {
			t.Fatalf("rule %s did not match (include lost to inline sources?): %v", want, ruleNames(matches))
		}
	}
	// RuleSets exposes BOTH compiled groups (file+text), while Rules()
	// keeps its documented first-group meaning.
	sets := ys.RuleSets()
	if len(sets) != 2 {
		t.Fatalf("RuleSets = %d groups, want 2 (file group + inline group)", len(sets))
	}
	total := 0
	for _, rs := range sets {
		if rs == nil {
			t.Fatal("RuleSets contains a nil group")
		}
		total += len(rs.GetRules())
	}
	if total != 3 {
		t.Fatalf("rules across RuleSets = %d, want 3", total)
	}
}

// A broken inline source drops with a warning and does not take the file
// group (or its includes) down with it.
func TestBrokenInlineDoesNotKillFileGroup(t *testing.T) {
	dir := t.TempDir()
	main := filepath.Join(dir, "main.yar")
	if err := os.WriteFile(main, []byte("rule MainRule { strings: $a = \"MAIN_NEEDLE\" condition: $a }\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	ys, err := NewYaraScanner([]RuleSource{
		{Path: main},
		{Text: "rule Broken { condition: {{{", Name: "broken-inline"},
	})
	if err != nil {
		t.Fatalf("broken inline source aborted the whole load: %v", err)
	}
	defer ys.Close()
	if len(ys.Warnings()) == 0 {
		t.Fatal("broken inline source produced no warning")
	}
	warned := false
	for _, w := range ys.Warnings() {
		if strings.Contains(w.Error(), "broken-inline") {
			warned = true
		}
	}
	if !warned {
		t.Fatalf("warnings do not name the broken inline source: %v", ys.Warnings())
	}
	matches, err := ys.ScanMemYara([]byte("MAIN_NEEDLE"))
	if err != nil {
		t.Fatal(err)
	}
	if len(matches) != 1 || matches[0].RuleName != "MainRule" {
		t.Fatalf("file-group rule lost with broken inline source: %v", ruleNames(matches))
	}
}
