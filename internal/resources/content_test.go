package resources

import (
	"os"
	"path/filepath"
	"testing"
)

func TestContentDigestSortsByBasenameAcrossLayouts(t *testing.T) {
	dir := t.TempDir()
	// Source-tree layout: "rules/z.yar" sorts before "signatures/a.txt" by full
	// path, whereas installed layout "/share/cau/a.txt" sorts before
	// "/share/cau/rules/z.yar" by full path. Sorting by basename guarantees both
	// produce the exact same digest.
	srcRules := filepath.Join(dir, "src", "rules")
	srcSigs := filepath.Join(dir, "src", "signatures")
	instRoot := filepath.Join(dir, "inst")
	instRules := filepath.Join(instRoot, "rules")
	for _, d := range []string{srcRules, srcSigs, instRules} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	ruleBytes := []byte("rule test_rule { condition: true }\n")
	sigBytes := []byte("deadbeef\n")
	srcRule := filepath.Join(srcRules, "z.yar")
	srcSig := filepath.Join(srcSigs, "a.txt")
	instRule := filepath.Join(instRules, "z.yar")
	instSig := filepath.Join(instRoot, "a.txt")
	for p, b := range map[string][]byte{
		srcRule:  ruleBytes,
		srcSig:   sigBytes,
		instRule: ruleBytes,
		instSig:  sigBytes,
	} {
		if err := os.WriteFile(p, b, 0o644); err != nil {
			t.Fatal(err)
		}
	}

	d1, err := ContentDigest([]string{srcRule, srcSig})
	if err != nil {
		t.Fatal(err)
	}
	d2, err := ContentDigest([]string{instRule, instSig})
	if err != nil {
		t.Fatal(err)
	}
	if d1 != d2 {
		t.Fatalf("ContentDigest differed across layouts: src=%s inst=%s", d1, d2)
	}
}

func TestRuleFilesFollowsSymlinkedRoot(t *testing.T) {
	dir := t.TempDir()
	realDir := filepath.Join(dir, "real")
	if err := os.MkdirAll(realDir, 0o755); err != nil {
		t.Fatal(err)
	}
	rule := filepath.Join(realDir, "sample.yar")
	if err := os.WriteFile(rule, []byte("rule x { condition: true }\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	linkDir := filepath.Join(dir, "link")
	if err := os.Symlink(realDir, linkDir); err != nil {
		t.Fatal(err)
	}
	files, err := RuleFiles(linkDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(files) != 1 || filepath.Base(files[0]) != "sample.yar" {
		t.Fatalf("RuleFiles through symlinked root = %v, want [sample.yar]", files)
	}
}
