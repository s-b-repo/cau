package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/s-b-repo/cau/internal/report"
	"github.com/s-b-repo/cau/internal/targets"
)

func createSparseFile(t *testing.T, path string, size int64) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(size); err != nil {
		f.Close()
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestCLIScanExternalWineAndVMs(t *testing.T) {
	root := t.TempDir()
	mustWrite := func(rel, body string) string {
		t.Helper()
		p := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
		return p
	}

	mustWrite("etc/passwd", "alice:x:1000:1000:Alice:/home/alice:/bin/bash\n")

	// 1) External USB mount with hostile autorun.inf.
	usbMount := filepath.Join(root, "media", "alice", "USB")
	autorunFile := mustWrite("media/alice/USB/AUTORUN.INF", "[AutoRun]\nopen=powershell.exe -w hidden -file .hidden/drop.ps1\n")
	mustWrite("mountinfo", "30 22 8:17 / /media/alice/USB rw - vfat /dev/sdb1 rw\n")

	// 2) Wine/Proton prefix with a malicious script in Startup.
	mustWrite("home/alice/.wine/drive_c/users/alice/AppData/Roaming/Microsoft/Windows/Start Menu/Programs/Startup/drop.php",
		"<?php system($_GET['c']); ?>\n")

	// 3) VirtualBox VM with a shared folder containing a hostile webshell,
	//    a small disguised 1 KiB .vmdk containing a webshell (MUST BE SCANNED),
	//    a sparse 20 MiB .vdi (MUST BE SKIPPED), and a sparse 70 MiB .raw (MUST BE SKIPPED).
	shareDir := filepath.Join(root, "home", "alice", "vm-share")
	mustWrite("home/alice/VirtualBox VMs/Lab/Lab.vbox", `<VirtualBox><Machine name="Lab">
  <SharedFolders><SharedFolder name="share" hostPath="`+shareDir+`" writable="true"/></SharedFolders>
</Machine></VirtualBox>`)
	mustWrite("home/alice/vm-share/escape.php", "<?php eval(base64_decode($_POST['x'])); ?>\n")
	mustWrite("home/alice/VirtualBox VMs/Lab/fake_tiny.vmdk", "<?php system($_GET['x']); ?>\n")
	createSparseFile(t, filepath.Join(root, "home", "alice", "VirtualBox VMs", "Lab", "Lab.vdi"), 20<<20)
	createSparseFile(t, filepath.Join(root, "home", "alice", "VirtualBox VMs", "Lab", "Lab.raw"), 70<<20)

	orig := scanTargetOptions
	t.Cleanup(func() { scanTargetOptions = orig })
	scanTargetOptions = func() targets.Options {
		return targets.Options{
			HostRoot:     root,
			MountsPath:   filepath.Join(root, "mountinfo"),
			SysBlockRoot: filepath.Join(root, "sys", "block"),
		}
	}

	// Direct helper checks.
	if !isRawDiskExt("a.raw") || !isRawDiskExt("b.IMG") || !isRawDiskExt("c.ova") || isRawDiskExt("d.txt") {
		t.Error("isRawDiskExt mismatch")
	}

	// No paths and no auto-discovery flags must return ExitUsage.
	code, _, errb := runCLI(t, "scan", "--no-yara", "--db", smokeDB)
	if code != report.ExitUsage {
		t.Fatalf("scan with no targets: exit %d, want %d\nstderr:\n%s", code, report.ExitUsage, errb)
	}

	// Test --external catches hostile autorun.inf and produces valid JSON report.
	code, out, errb := runCLI(t, "scan", "--external", "--no-yara", "--db", smokeDB, "--fail-on", "heuristic", "--format", "json")
	if code != report.ExitThreat {
		t.Fatalf("scan --external: exit %d, want %d\nstdout:\n%s\nstderr:\n%s", code, report.ExitThreat, out, errb)
	}
	if !strings.Contains(errb, usbMount) || !strings.Contains(out, "AUTORUN.INF") {
		t.Errorf("scan --external output missing mount or AUTORUN.INF:\nstdout:\n%s\nstderr:\n%s", out, errb)
	}
	var parsed map[string]any
	if err := json.Unmarshal([]byte(out), &parsed); err != nil {
		t.Errorf("scan --external --format json invalid JSON: %v", err)
	}

	// Test --wine catches malicious file inside ~/.wine.
	code, out, errb = runCLI(t, "scan", "--wine", "--no-yara", "--db", smokeDB, "--fail-on", "heuristic")
	if code != report.ExitThreat {
		t.Fatalf("scan --wine: exit %d, want %d\nstdout:\n%s\nstderr:\n%s", code, report.ExitThreat, out, errb)
	}
	if !strings.Contains(out, "drop.php") {
		t.Errorf("scan --wine output missing drop.php:\n%s", out)
	}

	// Test --vms catches escape.php AND small fake_tiny.vmdk while skipping the 2 large disk blobs (.vdi + .raw).
	code, out, errb = runCLI(t, "scan", "--vms", "--no-yara", "--db", smokeDB, "--fail-on", "heuristic")
	if code != report.ExitThreat {
		t.Fatalf("scan --vms: exit %d, want %d\nstdout:\n%s\nstderr:\n%s", code, report.ExitThreat, out, errb)
	}
	if !strings.Contains(out, "escape.php") || !strings.Contains(out, "fake_tiny.vmdk") {
		t.Errorf("scan --vms output missing escape.php or fake_tiny.vmdk:\n%s", out)
	}
	if !strings.Contains(errb, "Skipped 2 large virtual disk image") {
		t.Errorf("scan --vms did not skip both large disk blobs (.vdi + .raw):\nstderr:\n%s", errb)
	}

	// Test standalone --skip-vm-disks with --dir skips large .vdi/.raw blobs.
	vmDir := filepath.Join(root, "home", "alice", "VirtualBox VMs", "Lab")
	code, out, errb = runCLI(t, "scan", "--dir", vmDir, "--skip-vm-disks", "--no-yara", "--db", smokeDB, "--fail-on", "heuristic")
	if code != report.ExitThreat || !strings.Contains(errb, "Skipped 2 large virtual disk image") || !strings.Contains(out, "fake_tiny.vmdk") {
		t.Errorf("scan --dir --skip-vm-disks failed: code=%d\nstdout:\n%s\nstderr:\n%s", code, out, errb)
	}

	// Test combined --external --wine --vms plus duplicate explicit path deduplication.
	code, out, errb = runCLI(t, "scan", "--external", "--wine", "--vms", "--dir", usbMount, "--no-yara", "--db", smokeDB, "--fail-on", "heuristic")
	if code != report.ExitThreat {
		t.Fatalf("combined scan failed: exit %d\nstderr:\n%s", code, errb)
	}
	if strings.Count(errb, "Scanning directory "+usbMount) != 1 {
		t.Errorf("duplicate target %s scanned more than once:\n%s", usbMount, errb)
	}

	// Test --external --quarantine moves flagged suspicious autorun.inf off USB into the vault.
	vault := filepath.Join(t.TempDir(), "vault")
	code, _, errb = runCLI(t, "scan", "--external", "--quarantine", "--quarantine-level", "suspicious",
		"--quarantine-store", vault, "--no-yara", "--db", smokeDB, "--fail-on", "heuristic")
	if code != report.ExitThreat {
		t.Fatalf("scan --external --quarantine: exit %d\nstderr:\n%s", code, errb)
	}
	if _, err := os.Stat(autorunFile); !os.IsNotExist(err) {
		t.Errorf("expected %s to be quarantined off USB, stat err=%v", autorunFile, err)
	}

	// Empty discovery exits 0 cleanly instead of ExitUsage.
	emptyRoot := t.TempDir()
	scanTargetOptions = func() targets.Options {
		return targets.Options{HostRoot: emptyRoot, MountsPath: filepath.Join(emptyRoot, "none")}
	}
	code, _, errb = runCLI(t, "scan", "--external", "--wine", "--vms", "--no-yara", "--db", smokeDB)
	if code != report.ExitOK {
		t.Fatalf("empty discovery scan exited %d, want %d\nstderr:\n%s", code, report.ExitOK, errb)
	}
}
