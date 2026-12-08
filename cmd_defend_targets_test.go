package main

import (
	"bytes"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/s-b-repo/cau/internal/correlate"
	"github.com/s-b-repo/cau/internal/targets"
	"github.com/s-b-repo/cau/internal/watch"
)

func TestDefendExternalStorageHotplugWineAndVMs(t *testing.T) {
	f := newFixture(t)
	root := f.root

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

	// Start with no external mount in mountinfo, one Wine prefix, and one VirtualBox VM.
	mountsPath := mustWrite("mountinfo", "22 1 8:1 / / rw - ext4 /dev/sda1 rw\n")

	wineTemp := filepath.Join(root, "home", "alice", ".wine", "drive_c", "users", "alice", "AppData", "Local", "Temp")
	wineStartup := filepath.Join(root, "home", "alice", ".wine", "drive_c", "users", "alice", "AppData", "Roaming", "Microsoft", "Windows", "Start Menu", "Programs", "Startup")
	for _, d := range []string{wineTemp, wineStartup} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	mustWrite("home/alice/.wine/user.reg", "WINE REGISTRY Version 2\n")

	vmShare := filepath.Join(root, "home", "alice", "vm-share")
	if err := os.MkdirAll(vmShare, 0o755); err != nil {
		t.Fatal(err)
	}
	mustWrite("home/alice/VirtualBox VMs/Win10/Win10.vbox", `<VirtualBox><Machine name="Win10">
  <SharedFolders><SharedFolder name="share" hostPath="`+vmShare+`" writable="true"/></SharedFolders>
</Machine></VirtualBox>`)
	// Large sparse .vdi disk image (20 MiB) must be skipped cleanly without file.too-large or scanning.
	vdiPath := filepath.Join(root, "home", "alice", "VirtualBox VMs", "Win10", "Win10.vdi")
	createSparseFile(t, vdiPath, 20<<20)

	f.d.watchExternal = true
	f.d.watchWine = true
	f.d.watchVMs = true
	f.d.externalPollEvery = 50 * time.Millisecond
	f.d.targetOpts = targets.Options{
		HostRoot:     root,
		MountsPath:   mountsPath,
		SysBlockRoot: filepath.Join(root, "sys", "block"),
	}

	baseWatch := t.TempDir()
	w, err := watch.New([]string{baseWatch}, 0)
	if err != nil {
		t.Skipf("real-time watcher unavailable: %v", err)
	}
	defer w.Close()

	f.d.syncTargets(w)
	f.d.drainFiles(nil)

	// Verify Wine temp drop zone and VM shared folder are now tracked and watched.
	f.d.targetMu.Lock()
	wineWatched := f.d.activeWineDirs[wineTemp]
	vmWatched := f.d.activeVMDirs[vmShare]
	f.d.targetMu.Unlock()
	if !wineWatched {
		t.Fatalf("Wine Temp drop zone %s was not attached", wineTemp)
	}
	if !vmWatched {
		t.Fatalf("VM shared folder %s was not attached", vmShare)
	}
	// Verify large .vdi disk was skipped cleanly (not recorded in d.files).
	f.d.mu.Lock()
	_, vdiScanned := f.d.files[vdiPath]
	f.d.mu.Unlock()
	if vdiScanned {
		t.Fatalf("20 MiB .vdi virtual disk image should be skipped, not scanned")
	}

	// Simulate hotplugging a USB drive carrying:
	//   - hostile AUTORUN.INF + .hidden/stage.ps1 (correlates across persistence + file!)
	//   - ordinary benign text file
	//   - deep file > defendExternalMaxSweepDepth (skipped by bounded sweep!)
	//   - 70 MiB huge video file > ExternalAutoSweepMaxFileSize (skipped by bounded sweep!)
	usbMount := filepath.Join(root, "media", "alice", "USB1")
	autorunPath := mustWrite("media/alice/USB1/AUTORUN.INF", "[AutoRun]\nopen=powershell.exe -w hidden -file .hidden/stage.ps1\n")
	mustWrite("media/alice/USB1/.hidden/stage.ps1", "<?php system($_GET['c']); ?>\n")
	benignUSB := mustWrite("media/alice/USB1/readme.txt", "benign readme\n")
	deepFile := mustWrite("media/alice/USB1/d1/d2/d3/d4/d5/d6/d7/too_deep.php", fixtureShell)
	hugeMedia := filepath.Join(usbMount, "movie.mkv")
	createSparseFile(t, hugeMedia, 70<<20)

	if err := os.WriteFile(mountsPath, []byte(
		"22 1 8:1 / / rw - ext4 /dev/sda1 rw\n"+
			"30 22 8:17 / /media/alice/USB1 rw - vfat /dev/sdb1 rw\n",
	), 0o644); err != nil {
		t.Fatal(err)
	}

	// Drop payloads into the Wine drop zone and VM shared folder too.
	wineDrop := filepath.Join(wineTemp, "drop.php")
	if err := os.WriteFile(wineDrop, []byte(fixtureShell), 0o644); err != nil {
		t.Fatal(err)
	}
	vmDrop := filepath.Join(vmShare, "guest_drop.php")
	if err := os.WriteFile(vmDrop, []byte(fixtureShell), 0o644); err != nil {
		t.Fatal(err)
	}

	f.d.syncExternalMounts(w)

	// Verify isDynamicDropZone distinguishes drop zones vs persistence/config files.
	if !f.d.isDynamicDropZone(benignUSB) {
		t.Errorf("ordinary USB file %s should be a dynamic drop zone", benignUSB)
	}
	if f.d.isDynamicDropZone(autorunPath) || f.d.isDynamicDropZone(filepath.Join(usbMount, "lure.desktop")) {
		t.Error("USB AUTORUN.INF and .desktop must NOT be treated as drop zones (should wake persistence)")
	}
	if !f.d.isDynamicDropZone(wineDrop) {
		t.Errorf("Wine Temp file %s should be a dynamic drop zone", wineDrop)
	}
	if f.d.isDynamicDropZone(filepath.Join(wineStartup, "evil.exe")) {
		t.Error("Wine Startup folder item must NOT be a drop zone (should wake persistence)")
	}
	if !f.d.isDynamicDropZone(vmDrop) {
		t.Errorf("VM shared folder drop %s should be a dynamic drop zone", vmDrop)
	}
	if f.d.isDynamicDropZone(filepath.Join(root, "home", "alice", "VirtualBox VMs", "Win10", "Win10.vbox")) {
		t.Error("VM .vbox config file must NOT be a drop zone (should wake persistence)")
	}
	if pathDepth("/") != 0 || pathDepth(".") != 0 || pathDepth("/a/b/c") != 3 {
		t.Error("pathDepth calculation mismatch")
	}

	// Exercise periodic sweepDynamicTargets (also covers unchanged-file skipping and depth/size bounds).
	f.d.sweepDynamicTargets()
	f.d.enqueue(wineDrop)
	f.d.enqueue(vmDrop)
	f.d.drainFiles(nil)

	// Verify deep file (>6 levels) and 70 MiB media file on USB were skipped by bounded auto-sweep.
	f.d.mu.Lock()
	_, deepScanned := f.d.files[deepFile]
	_, hugeScanned := f.d.files[hugeMedia]
	_, benignScanned := f.d.files[benignUSB]
	f.d.mu.Unlock()
	if deepScanned {
		t.Errorf("USB file beyond max depth (%s) should have been skipped", deepFile)
	}
	if hugeScanned {
		t.Errorf("70 MiB USB media file (%s) should have been skipped", hugeMedia)
	}
	if !benignScanned {
		t.Errorf("shallow benign USB file (%s) should have been swept and recorded", benignUSB)
	}

	fresh, _ := f.d.join()
	var sawAutorunConfirmed, sawWineDrop, sawVMDrop bool
	for _, inc := range fresh {
		if slices.Contains(inc.Files, autorunPath) && inc.Confirmed {
			if hasLayer(inc, correlate.LayerPersistence) && hasLayer(inc, correlate.LayerFile) {
				sawAutorunConfirmed = true
			}
		}
		if slices.Contains(inc.Files, wineDrop) {
			sawWineDrop = true
		}
		if slices.Contains(inc.Files, vmDrop) {
			sawVMDrop = true
		}
	}
	if !sawAutorunConfirmed {
		t.Errorf("expected CONFIRMED two-layer incident for USB AUTORUN.INF (%s), got: %+v", autorunPath, fresh)
	}
	if !sawWineDrop {
		t.Errorf("expected file incident for Wine Temp drop (%s), got: %+v", wineDrop, fresh)
	}
	if !sawVMDrop {
		t.Errorf("expected file incident for VM shared-folder drop (%s), got: %+v", vmDrop, fresh)
	}

	// Simulate safely unmounting the USB drive + removing Wine prefix & VM: all watches detach cleanly with Lost() == 0.
	if err := os.WriteFile(mountsPath, []byte("22 1 8:1 / / rw - ext4 /dev/sda1 rw\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(filepath.Join(root, "home", "alice", ".wine")); err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(filepath.Join(root, "home", "alice", "VirtualBox VMs")); err != nil {
		t.Fatal(err)
	}
	f.d.syncTargets(w)
	if err := os.RemoveAll(usbMount); err != nil {
		t.Fatal(err)
	}
	f.d.targetMu.Lock()
	remExt := len(f.d.activeExternal)
	remWine := len(f.d.activeWineDirs)
	remVM := len(f.d.activeVMDirs)
	f.d.targetMu.Unlock()
	if remExt != 0 || remWine != 0 || remVM != 0 {
		t.Errorf("expected all dynamic targets cleaned up, got ext=%d wine=%d vm=%d", remExt, remWine, remVM)
	}
	if lost := w.Lost(); lost != 0 {
		t.Errorf("watcher Lost() after unmount & removal = %d, want 0", lost)
	}
}

func TestDefendOnceDrainsWhileDiscoveringTargets(t *testing.T) {
	f := newFixture(t)
	f.d.queue = newFileQueue(1, defendRecheck)
	home := filepath.Join(f.root, "home", "alice")
	prefix := filepath.Join(home, ".wine")
	drop := filepath.Join(prefix, "drive_c", "windows", "Temp")
	if err := os.MkdirAll(drop, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(prefix, "user.reg"), []byte("WINE REGISTRY Version 2\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	paths := []string{filepath.Join(drop, "a.txt"), filepath.Join(drop, "b.txt")}
	for _, p := range paths {
		if err := os.WriteFile(p, []byte("local fixture\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	f.d.watchWine = true
	f.d.targetOpts = targets.Options{HostRoot: f.root, HomeDirs: []string{home}}
	done := make(chan struct{})
	go func() {
		defer close(done)
		f.d.cycle()
	}()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		f.d.queue.close()
		<-done
		t.Fatal("target discovery stalled on a full file queue")
	}
	for _, p := range paths {
		if _, ok := f.d.files[p]; !ok {
			t.Errorf("%s was discovered but never scanned", p)
		}
	}
}

func TestDefendExternalTriageRefreshesExistingMount(t *testing.T) {
	f := newFixture(t)
	mount := filepath.Join(f.root, "media", "USB")
	if err := os.MkdirAll(mount, 0o755); err != nil {
		t.Fatal(err)
	}
	info := filepath.Join(f.root, "mountinfo")
	if err := os.WriteFile(info, []byte("30 22 8:17 / /media/USB rw - vfat /dev/sdb1 rw\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	f.d.watchExternal = true
	f.d.targetOpts = targets.Options{HostRoot: f.root, MountsPath: info}
	w, err := watch.New(nil, 64)
	if err != nil {
		t.Skipf("watcher unavailable: %v", err)
	}
	defer w.Close()
	f.d.syncExternalMounts(w)
	autorun := filepath.Join(mount, "AUTORUN.INF")
	if err := os.WriteFile(autorun, []byte("[AutoRun]\nopen=example.exe\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	f.d.enqueue(autorun)
	f.d.syncExternalMounts(w)
	if len(f.d.views[viewExternal]) == 0 {
		t.Fatal("triage missed the file created on an already mounted volume")
	}
	if err := os.Remove(autorun); err != nil {
		t.Fatal(err)
	}
	f.d.enqueue(autorun)
	f.d.syncExternalMounts(w)
	if len(f.d.views[viewExternal]) != 0 {
		t.Fatal("triage kept an alert for a removed file")
	}
}

func TestDefendTargetFlagSemantics(t *testing.T) {
	// Ensure --no-external / --no-wine / --no-vms parse cleanly and appear in --help.
	var errBuf bytes.Buffer
	fl, err := parseDefendFlags([]string{"--no-external", "--no-wine", "--no-vms"}, &errBuf)
	if err != nil {
		t.Fatalf("parseDefendFlags failed: %v", err)
	}
	if !fl.noExternal || !fl.noWine || !fl.noVMs {
		t.Errorf("flags not set: ext=%v wine=%v vms=%v", fl.noExternal, fl.noWine, fl.noVMs)
	}
	if !fl.given["no-external"] || !fl.given["no-wine"] || !fl.given["no-vms"] {
		t.Errorf("given map missing opt-out flags: %+v", fl.given)
	}

	// Explicit --no-external=false is recorded in given so operators can combine --watch with external monitoring.
	fl2, err := parseDefendFlags([]string{"--watch", t.TempDir(), "--no-external=false"}, &errBuf)
	if err != nil {
		t.Fatalf("parseDefendFlags(--no-external=false) failed: %v", err)
	}
	if fl2.noExternal || !fl2.given["no-external"] {
		t.Errorf("expected noExternal=false with given=true, got noExternal=%v given=%v", fl2.noExternal, fl2.given["no-external"])
	}

	code, _, errb := runCLI(t, "defend", "--help")
	if code != 0 && !strings.Contains(errb, "--no-external") {
		t.Errorf("defend --help missing --no-external:\n%s", errb)
	}
	for _, flagName := range []string{"--no-external", "--no-wine", "--no-vms"} {
		if !strings.Contains(errb, flagName) {
			t.Errorf("defend --help missing %s", flagName)
		}
	}
}
