package scanner

import (
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// Regression test: Engine.SkipFile prevents skipped files (e.g. multi-GB VM
// disk blobs) from being opened or hashed while keeping lexical scan order for
// all remaining files.
func TestEngineSkipFileInDirectoryWalk(t *testing.T) {
	dir := t.TempDir()
	keepA := filepath.Join(dir, "a_keep.txt")
	skipDisk := filepath.Join(dir, "b_disk.qcow2")
	keepC := filepath.Join(dir, "c_keep.php")
	for p, body := range map[string]string{
		keepA:    "benign file\n",
		skipDisk: "QFI\xfb large virtual disk placeholder",
		keepC:    "<?php system($_GET['cmd']); ?>\n",
	} {
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	var skipped []string
	eng := &Engine{
		Tradecraft: true,
		Heuristics: true,
		SkipFile: func(path string, _ fs.DirEntry) bool {
			if strings.HasSuffix(path, ".qcow2") {
				skipped = append(skipped, path)
				return true
			}
			return false
		},
	}

	results, _ := eng.ScanDirectory(dir, nil)
	if !slices.Equal(skipped, []string{skipDisk}) {
		t.Fatalf("skipped = %v, want [%s]", skipped, skipDisk)
	}
	var scanned []string
	for _, r := range results {
		scanned = append(scanned, r.FilePath)
	}
	if !slices.Equal(scanned, []string{keepA, keepC}) {
		t.Fatalf("scanned = %v, want [%s %s]", scanned, keepA, keepC)
	}
}

func TestEngineSkipFileUsesFollowedTarget(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(t.TempDir(), "guest.qcow2")
	data := []byte("virtual disk test fixture")
	if err := os.WriteFile(target, data, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(dir, "alias")); err != nil {
		t.Skipf("cannot create symlink: %v", err)
	}
	eng := &Engine{FollowSymlinks: true, SkipFile: func(path string, d fs.DirEntry) bool {
		info, err := d.Info()
		return err == nil && info.Size() == int64(len(data)) && filepath.Ext(path) == ".qcow2"
	}}
	if results, _ := eng.ScanDirectory(dir, nil); len(results) != 0 {
		t.Fatalf("followed VM disk should be skipped, got %+v", results)
	}
}

// Regression test: Engine.SerialDetectors must yield the exact same detection
// verdicts, fusion tier, and scores as parallel detector execution on both
// malicious and benign files.
func TestEngineSerialDetectorsParity(t *testing.T) {
	dir := t.TempDir()
	mal := filepath.Join(dir, "shell.php")
	ben := filepath.Join(dir, "readme.txt")
	body := "<?php system($_GET['c']); ?>\n" + strings.Repeat("ordinary padding\n", 20_000)
	if err := os.WriteFile(mal, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(ben, []byte("ordinary documentation text\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	makeEng := func(serial bool) *Engine {
		return &Engine{
			Heuristics:      true,
			Static:          true,
			Stego:           true,
			EncChain:        true,
			LNK:             true,
			OLE:             true,
			PDF:             true,
			ISO:             true,
			LinuxPkg:        true,
			Peel:            true,
			Archive:         true,
			CHM:             true,
			Tradecraft:      true,
			SerialDetectors: serial,
		}
	}
	par := makeEng(false)
	ser := makeEng(true)

	for _, p := range []string{mal, ben} {
		rp, hp := par.ScanFile(p)
		rs, hs := ser.ScanFile(p)
		if rp.Verdict != rs.Verdict || rp.SHA256 != rs.SHA256 {
			t.Errorf("%s: verdict/hash mismatch parallel=(%s,%s) serial=(%s,%s)", p, rp.Verdict, rp.SHA256, rs.Verdict, rs.SHA256)
		}
		if (hp == nil) != (hs == nil) || (hp != nil && hp.Score != hs.Score) {
			t.Errorf("%s: heuristic score mismatch parallel=%+v serial=%+v", p, hp, hs)
		}
		if (rp.Fusion == nil) != (rs.Fusion == nil) || (rp.Fusion != nil && (rp.Fusion.Tier != rs.Fusion.Tier || rp.Fusion.Score != rs.Fusion.Score)) {
			t.Errorf("%s: fusion mismatch parallel=%+v serial=%+v", p, rp.Fusion, rs.Fusion)
		}
	}
}
