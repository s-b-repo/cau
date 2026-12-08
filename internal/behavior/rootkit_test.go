package behavior

import (
	"os"
	"path/filepath"
	"testing"
)

func TestHiddenKernelModuleRootkitDetection(t *testing.T) {
	root := t.TempDir()
	procRoot := filepath.Join(root, "proc")
	sysMod := filepath.Join(root, "sys", "module")
	if err := os.MkdirAll(procRoot, 0o755); err != nil {
		t.Fatal(err)
	}
	// /proc/modules lists legitimate modules ext4 and overlay.
	if err := os.WriteFile(filepath.Join(procRoot, "modules"), []byte(
		"ext4 991232 1 - Live 0xffffffffc0100000\n"+
			"overlay 163840 0 - Live 0xffffffffc0200000\n",
	), 0o644); err != nil {
		t.Fatal(err)
	}

	mkMod := func(name string, hasRefcnt bool, initstate string) {
		d := filepath.Join(sysMod, name)
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
		if hasRefcnt {
			if err := os.WriteFile(filepath.Join(d, "refcnt"), []byte("1\n"), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		if initstate != "" {
			if err := os.WriteFile(filepath.Join(d, "initstate"), []byte(initstate+"\n"), 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}

	mkMod("ext4", true, "live")        // listed in /proc/modules -> benign
	mkMod("kernel", false, "")         // built-in (no refcnt) -> benign
	mkMod("unloading", true, "going")  // unloading transition -> benign
	mkMod("diamorphine", true, "live") // live LKM missing from /proc/modules -> rootkit!

	res := Check(Options{ProcRoot: procRoot, Root: root})
	var hidden []Finding
	for _, f := range res.Findings {
		if f.Class == ClassHiddenKernelModule {
			hidden = append(hidden, f)
		}
	}
	if len(hidden) != 1 {
		t.Fatalf("got %d hidden-module findings, want 1: %+v", len(hidden), hidden)
	}
	if hidden[0].Evidence != "/sys/module/diamorphine" || hidden[0].Score != 9 || hidden[0].Technique != "T1014" {
		t.Errorf("unexpected hidden-module finding: %+v", hidden[0])
	}
}
