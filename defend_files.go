package main

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/s-b-repo/cau/internal/correlate"
	"github.com/s-b-repo/cau/internal/parallel"
	"github.com/s-b-repo/cau/internal/quarantine"
	"github.com/s-b-repo/cau/internal/report"
	"github.com/s-b-repo/cau/internal/safefs"
	"github.com/s-b-repo/cau/internal/targets"
	"github.com/s-b-repo/cau/internal/watch"
	"github.com/s-b-repo/cau/scanner"
	"github.com/s-b-repo/cau/scanner/fusion"
)

// defaultWatchRoots lists Linux drop zones and startup directories.
var defaultWatchRoots = []string{
	"/tmp", "/var/tmp", "/dev/shm", "/var/www", "/srv",
	"/etc/cron.d", "/etc/cron.hourly", "/etc/cron.daily", "/etc/cron.weekly", "/etc/cron.monthly",
	"/var/spool/cron", "/etc/systemd/system", "/etc/profile.d", "/etc/udev/rules.d",
	"/etc/update-motd.d", "/etc/apt/apt.conf.d", "/etc/sudoers.d", "/etc/pam.d", "/root/.ssh",
	"/etc/ssh", "/etc/ssh/sshd_config.d", "/etc/NetworkManager/dispatcher.d", "/etc/polkit-1/rules.d",
}

func linuxUserDropZones(homeRoot, userHome string, isRoot bool, maxUsers int) []string {
	var out []string
	if maxUsers <= 0 {
		maxUsers = 32
	}
	if isRoot {
		if entries, err := os.ReadDir(homeRoot); err == nil {
			for _, ent := range entries {
				if len(out) >= maxUsers {
					break
				}
				name := ent.Name()
				if strings.HasPrefix(name, ".") || name == "lost+found" {
					continue
				}
				if ent.Type()&fs.ModeSymlink != 0 || !ent.IsDir() {
					continue
				}
				dl := filepath.Join(homeRoot, name, "Downloads")
				if fi, lerr := os.Lstat(dl); lerr == nil && fi.Mode().IsDir() && fi.Mode()&fs.ModeSymlink == 0 {
					out = append(out, dl)
				}
			}
		}
	}
	if len(out) == 0 && userHome != "" && userHome != "/" {
		dl := filepath.Join(userHome, "Downloads")
		if fi, err := os.Lstat(dl); err == nil && fi.Mode().IsDir() && fi.Mode()&fs.ModeSymlink == 0 {
			out = append(out, dl)
		}
	}
	return out
}

func defendWatchRoots(roots []string) []string {
	if runtime.GOOS == "linux" {
		if len(roots) == 0 {
			out := append([]string(nil), defaultWatchRoots...)
			var home string
			if dir, err := os.UserHomeDir(); err == nil {
				home = dir
			}
			out = append(out, linuxUserDropZones("/home", home, os.Geteuid() == 0, 32)...)
			return out
		}
		return roots
	}
	if len(roots) == 0 {
		var home string
		if directory, err := os.UserHomeDir(); err == nil {
			home = directory
		}
		switch runtime.GOOS {
		case "darwin":
			roots = []string{
				"/private/tmp", "/private/var/tmp", "/Users/Shared",
				"/Library/LaunchAgents", "/Library/LaunchDaemons",
				"/Library/StartupItems", "/Library/Extensions", "/Library/SystemExtensions",
			}
			userAdded := 0
			if os.Geteuid() == 0 {
				if entries, err := os.ReadDir("/Users"); err == nil {
					for _, ent := range entries {
						if userAdded >= 48 {
							break
						}
						name := ent.Name()
						if strings.HasPrefix(name, ".") || name == "Shared" || name == "Guest" {
							continue
						}
						if ent.Type()&fs.ModeSymlink != 0 || !ent.IsDir() {
							continue
						}
						userHome := filepath.Join("/Users", name)
						roots = append(roots, filepath.Join(userHome, "Downloads"), filepath.Join(userHome, "Library", "LaunchAgents"))
						userAdded++
					}
				}
			}
			if userAdded == 0 && home != "" {
				roots = append(roots, filepath.Join(home, "Downloads"), filepath.Join(home, "Library", "LaunchAgents"))
			}
		case "windows":
			roots = []string{os.TempDir()}
			for _, variable := range []string{"APPDATA", "ProgramData"} {
				if dir := os.Getenv(variable); filepath.IsAbs(dir) {
					roots = append(roots, filepath.Join(dir, "Microsoft", "Windows", "Start Menu", "Programs", "Startup"))
				}
			}
			// Under LocalSystem (CauDefend service), %TEMP% and home point at
			// systemprofile rather than interactive user profiles. Enumerate
			// user profiles (bounded so we stay well below maxNativeRoots=128).
			winUsersAdded := 0
			sysDrive := os.Getenv("SystemDrive")
			if sysDrive == "" {
				sysDrive = filepath.VolumeName(os.TempDir())
			}
			if sysDrive != "" {
				usersDir := sysDrive + `\Users`
				if entries, err := os.ReadDir(usersDir); err == nil {
					for _, ent := range entries {
						if winUsersAdded >= 32 {
							break
						}
						name := ent.Name()
						lower := strings.ToLower(name)
						if strings.HasPrefix(name, ".") || lower == "default" || lower == "default user" || lower == "all users" {
							continue
						}
						if ent.Type()&fs.ModeSymlink != 0 || !ent.IsDir() {
							continue
						}
						userDir := filepath.Join(usersDir, name)
						roots = append(roots, filepath.Join(userDir, "Downloads"))
						if lower != "public" {
							roots = append(roots,
								filepath.Join(userDir, "AppData", "Local", "Temp"),
								filepath.Join(userDir, "AppData", "Roaming", "Microsoft", "Windows", "Start Menu", "Programs", "Startup"),
							)
						}
						winUsersAdded++
					}
				}
			}
			if winUsersAdded == 0 && home != "" {
				roots = append(roots, filepath.Join(home, "Downloads"))
			}
		case "android":
			roots = []string{"/data/local/tmp", "/sdcard/Download", "/sdcard/Documents"}
			if home != "" && home != "/" {
				roots = append(roots, home)
			}
		default:
			return defaultWatchRoots
		}
	}
	// Keep sweeps and native notifications keyed by the same absolute path.
	resolved := make([]string, 0, len(roots))
	for _, path := range roots {
		if absolute, err := filepath.Abs(path); err == nil {
			path = absolute
			if canonical, err := filepath.EvalSymlinks(path); err == nil {
				path = canonical
			}
		}
		resolved = append(resolved, path)
	}
	return resolved
}

// dropZones are where a change is a new file to read, not a change to what runs
// at boot. Anything else under a watch needs the persistence audit straight away.
var dropZones = []string{"/tmp/", "/var/tmp/", "/dev/shm/", "/var/www/", "/srv/", "/data/local/tmp/", "/sdcard/Download/", "/sdcard/Documents/"}

func normalizeMatchPath(p, goos string) string {
	if goos == "windows" {
		return strings.ToLower(strings.ReplaceAll(filepath.Clean(p), `\`, "/"))
	}
	if goos == "darwin" {
		return strings.ToLower(filepath.Clean(p))
	}
	return filepath.Clean(p)
}

func sameOrUnderPath(path, root, goos string) bool {
	if root == "" {
		return false
	}
	p := normalizeMatchPath(path, goos)
	r := strings.TrimRight(normalizeMatchPath(root, goos), "/")
	return p == r || strings.HasPrefix(p, r+"/")
}

// isVaultPath reports whether path lies inside the configured quarantine vault
// or is a quarantine staging entry. An empty store never matches arbitrary paths.
func (d *defender) isVaultPath(path string) bool {
	if quarantine.IsStagingFile(path) {
		return true
	}
	if d.store == "" {
		return false
	}
	return sameOrUnderPath(path, d.store, runtime.GOOS)
}

func (d *defender) enqueue(path string) {
	if d.isVaultPath(path) {
		return // the vault's own writes are not new files
	}
	if d.excluded(path) {
		return
	}
	d.noteExternalChange(path)
	if targets.IsVMDiskImageExt(path) {
		if fi, err := os.Lstat(path); err == nil && fi.Mode().IsRegular() && targets.IsVerifiedVMDiskBlob(path, fi.Size()) {
			return
		}
	}
	if !d.queue.push(path) {
		d.requestSweep()
	}
	// A symlink is not a file and the walk never follows one, so a link
	// dropped into a watched tree names nothing to scan — while the payload it
	// points at, usually outside every watched root, is the actual artefact.
	// Resolve it, bounded by the kernel's own loop limits, and enqueue the
	// target as its own file. The target is a regular file, so the resolution
	// does not recurse.
	d.enqueueSymlinkTarget(path)
	// A file landing is a change to what can run and what runs at boot, so the
	// process and persistence layers are re-read. It is not a change to the
	// sockets on this host or to the decoys, so those two keep their interval:
	// waking all four made every file event in a non-drop-zone tree — and every
	// startup directory is one — pay for a full network scan and a canary check
	// that a file cannot affect. On a host whose watched trees are busy that is
	// the difference between answering a change and answering it four times.
	if !d.desktopHost && !isDropZone(path) && !d.isDynamicDropZone(path) {
		d.wakeProcess.fire()
		d.wakePersistence.fire()
	} else if d.desktopHost && startupWatchPath(path) {
		d.wakePersistence.fire()
	}
}

const (
	symlinkFanoutLimit  = 256
	symlinkFanoutWindow = time.Minute
)

type symlinkBudget struct {
	count int
	since time.Time
}

var (
	symlinkMu      sync.Mutex
	symlinkBudgets = map[*defender]*symlinkBudget{}
)

func allowSymlinkFanout(d *defender, now time.Time) bool {
	symlinkMu.Lock()
	defer symlinkMu.Unlock()
	if len(symlinkBudgets) > 64 {
		for k, b := range symlinkBudgets {
			if now.Sub(b.since) > symlinkFanoutWindow {
				delete(symlinkBudgets, k)
			}
		}
	}
	b := symlinkBudgets[d]
	if b == nil || now.Sub(b.since) > symlinkFanoutWindow {
		symlinkBudgets[d] = &symlinkBudget{count: 1, since: now}
		return true
	}
	if b.count >= symlinkFanoutLimit {
		return false
	}
	b.count++
	return true
}

func isVirtualKernelPath(p string) bool {
	clean := filepath.Clean(p)
	for _, root := range []string{"/proc", "/sys", "/dev"} {
		if clean == root || strings.HasPrefix(clean, root+"/") {
			return true
		}
	}
	return false
}

// enqueueSymlinkTarget resolves a newly appeared symlink and enqueues the file
// it names, so a payload kept outside the watched roots and referenced by a
// link inside them is still scanned as it lands. Pseudo-filesystems (/proc,
// /sys, /dev) are never probed, and per-minute fan-out is capped.
func (d *defender) enqueueSymlinkTarget(path string) {
	fi, err := os.Lstat(path)
	if err != nil || fi.Mode()&os.ModeSymlink == 0 {
		return
	}
	if !allowSymlinkFanout(d, time.Now()) {
		d.requestSweep()
		return
	}
	if raw, rerr := os.Readlink(path); rerr == nil {
		rawTarget := raw
		if !filepath.IsAbs(rawTarget) {
			rawTarget = filepath.Join(filepath.Dir(path), rawTarget)
		}
		if isVirtualKernelPath(rawTarget) {
			return
		}
	}
	target, err := filepath.EvalSymlinks(path)
	if err != nil || target == "" || target == path {
		return // dangling, or a link to itself: a sweep will see what is there
	}
	if isVirtualKernelPath(target) {
		return
	}
	tf, err := os.Stat(target)
	if err != nil || !tf.Mode().IsRegular() {
		return // a link to a directory is the walk's own business
	}
	if d.isVaultPath(target) || d.excluded(target) {
		return
	}
	if !d.queue.push(target) {
		d.requestSweep()
	}
}

// excluded is a path inside a tree the operator told the agent not to look at.
//
// The comparison is on cleaned, absolute paths, so an exclusion of /data/corpus
// also covers /data/corpus/smoke/malicious, and nothing can smuggle a path past
// it as /data/./corpus or /data/corpus/../corpus — the walk would otherwise
// enqueue the same directory under a name the exclusion does not recognise.
func (d *defender) excluded(path string) bool {
	if len(d.exclude) == 0 {
		return false
	}
	for _, e := range d.exclude {
		if sameOrUnderPath(path, e, runtime.GOOS) {
			return true
		}
	}
	return false
}

func startupWatchPath(path string) bool {
	for _, part := range strings.Split(filepath.ToSlash(path), "/") {
		if strings.EqualFold(part, "LaunchAgents") || strings.EqualFold(part, "LaunchDaemons") ||
			strings.EqualFold(part, "Startup") || strings.EqualFold(part, "StartupItems") ||
			strings.EqualFold(part, "SystemExtensions") || strings.EqualFold(part, "Extensions") ||
			strings.EqualFold(part, "periodic") {
			return true
		}
	}
	return false
}

func (d *defender) requestSweep() {
	d.sweepDue.Store(true)
	d.wakeSweep.fire()
}

// healWatch tries to put back any watch the kernel took away — a directory
// deleted and recreated, a tmpfs remounted — and queues the files that arrived
// while the watch was gone. It runs from the sweep goroutine, so a path that
// never comes back costs one lstat per sweep interval and is logged once rather
// than flooding the service log.
func (d *defender) healWatch(w *watch.Watcher, status func(string, ...interface{})) {
	if w == nil || w.Lost() == 0 {
		return
	}
	healed := w.Heal(func(e watch.Event) { d.enqueue(e.Path) })
	if len(healed) > 0 {
		status("[*] re-armed real-time watch on %s", report.TermSafe(strings.Join(healed, ", ")))
	}
	if remaining := w.Lost(); remaining == 0 {
		d.watchLostReported.Store(false)
	} else if d.watchLostReported.CompareAndSwap(false, true) {
		status("[WARN] %d watched path(s) are still unwatched, relying on the %s file sweep for gaps",
			remaining, d.sweepEvery)
	}
}

func isLinuxDropZonePath(p string) bool {
	clean := filepath.Clean(p)
	if !strings.HasPrefix(clean, "/home/") {
		return false
	}
	rest := clean[len("/home/"):]
	user, sub, ok := strings.Cut(rest, "/")
	if !ok || user == "" {
		return false
	}
	return sub == "Downloads" || strings.HasPrefix(sub, "Downloads/")
}

func isDropZone(path string) bool {
	if runtime.GOOS == "windows" {
		norm := strings.ToLower(strings.ReplaceAll(path, `\`, "/"))
		for _, m := range []string{"/appdata/local/temp/", "/windows/temp/", "/users/public/", "/downloads/"} {
			if strings.Contains(norm, m) {
				return true
			}
		}
	}
	if runtime.GOOS == "linux" && isLinuxDropZonePath(path) {
		return true
	}
	for _, z := range dropZones {
		if strings.HasPrefix(path, z) {
			return true
		}
	}
	return false
}

// removeRoot drops a watch root that the operator has also excluded, so the
// exclusion is enforced where the watch is set up rather than only where an
// event arrives. A root that is itself inside an excluded tree is dropped whole;
// a root that only contains one is narrowed to what survives.
func removeRoot(roots []string, exclude string) []string {
	kept := make([]string, 0, len(roots))
	for _, r := range roots {
		if sameOrUnderPath(r, exclude, runtime.GOOS) {
			continue
		}
		kept = append(kept, r)
	}
	return kept
}

// unchangedFile reports whether p already has a clean or flagged non-racy
// verdict recorded for its current on-disk stamp, so periodic sweeps skip
// queueing tens of thousands of untouched files.
func (d *defender) unchangedFile(p string, e fs.DirEntry) bool {
	d.mu.Lock()
	entry, ok := d.files[p]
	d.mu.Unlock()
	if !ok || entry.racy {
		return false
	}
	fi, err := e.Info()
	if err != nil || !fi.Mode().IsRegular() {
		return false
	}
	stamp := fileStamp{fi.Size(), fi.ModTime(), nodeOf(fi)}
	return entry.stamp == stamp
}

// sweepRoots queues what is already there: a watch only sees what happens after
// it starts, and an overflow means events were lost.
func (d *defender) sweepRoots() {
	parallel.For(len(d.roots), min(2, len(d.roots)), func(i int) {
		_ = filepath.WalkDir(safefs.WalkRoot(d.roots[i]), func(p string, e fs.DirEntry, err error) error { // audit:ok the root is safefs.WalkRoot, which resolves a symlinked root; individual walk errors skip unreadable entries so the sweep finishes the rest of the tree
			if err != nil { // audit:ok skip unreadable entries and continue sweeping the remaining roots
				return nil
			}
			if e.IsDir() && (quarantine.IsStagingDir(p) || d.excluded(p)) {
				return filepath.SkipDir
			}
			if e.Type()&fs.ModeSymlink != 0 && !d.excluded(p) && !d.isVaultPath(p) {
				d.enqueueSymlinkTarget(p)
				return nil
			}
			if e.Type().IsRegular() && !d.excluded(p) && !d.isVaultPath(p) {
				if d.unchangedFile(p, e) {
					return nil
				}
				if !d.queue.pushBacklog(p) {
					return filepath.SkipAll
				}
			}
			return nil
		})
	})
	d.sweepDynamicTargets()
}

// scanFile runs the engine, once per file version. name is the path the evidence
// is about; read is where the bytes are, which differs for a process, whose
// /proc/<pid>/exe still reads a binary deleted from disk or living in a memfd.
//
// Those are two verdicts. The file at a path and the bytes a process is running
// from it can differ, and a path missing from disk says nothing about the second:
// sharing one entry let the persistence audit, which only has the path, erase what
// the process layer had just found.
func (d *defender) scanFile(name, read string) (scanned bool) {
	key := name
	if read != name {
		key = runningPrefix + name
	}
	// Two scans of one path could finish in the wrong order, and the older
	// verdict would stand with no event left to correct it.
	lock := d.scanning.of(key)
	lock.Lock()
	defer lock.Unlock()

	fi, err := os.Stat(read)
	if err != nil || !fi.Mode().IsRegular() {
		if read == name {
			d.forget(name)
		}
		return false
	}
	stamp := fileStamp{fi.Size(), fi.ModTime(), nodeOf(fi)}
	d.mu.Lock()
	e, ok := d.files[key]
	d.mu.Unlock()
	if ok && e.stamp == stamp && !e.racy {
		return false
	}
	if read == name && targets.IsVerifiedVMDiskBlob(name, fi.Size()) {
		return false
	}
	if fi.Size() > defendMaxScanSize {
		d.record(key, fileEntry{stamp: stamp, hit: true, signal: correlate.Signal{Layer: correlate.LayerFile, Class: classTooLarge, Score: 3, Files: []string{name},
			Detail: fmt.Sprintf("%d bytes is over the %d byte limit, so this file was not read", fi.Size(), int64(defendMaxScanSize))}})
		return true
	}
	racy := time.Since(changedAt(fi)) < defendRacyWindow
	entry := d.verdict(name, read, stamp)
	entry.racy = entry.racy || racy
	if read != name && ok && e.hit && !entry.hit {
		// Two inodes can answer to one path: a flagged decoy started from a clean
		// file there must not wipe the verdict on the implant still running, or the
		// two would flip with every pass. keepRunning retires it when it's done.
		return true
	}
	d.record(key, entry)
	return true
}

func (d *defender) verdict(name, read string, stamp fileStamp) fileEntry {
	d.slots <- struct{}{}
	defer func() { <-d.slots }()
	res, h := d.engine.ScanFile(read)
	if res.Error != nil && d.warn != nil {
		d.warn("[WARN] could not complete scan of %s: %s", report.TermSafe(name), report.TermSafe(res.Error.Error()))
	}
	sig, hit := fileSignal(name, res, h)
	entry := fileEntry{stamp: stamp, signal: sig, hit: hit, digest: res.SHA256, racy: res.Error != nil}
	if !hit {
		entry.signal = correlate.Signal{}
	}
	return entry
}

// keepRunning drops verdicts on binaries no flagged process is running any more.
// The bytes behind a process exist only while it does, so unlike a flagged file
// there is nothing left for that memory to join.
//
// Two layers read processes through /proc now, and each sees its own set: the
// process table flags a masquerade the network layer has no opinion on, and a
// socket held by a memfd binary may belong to a process the process layer
// scored below its threshold. So a layer replaces only its own list, and a
// verdict is dropped when NO layer still names it — otherwise whichever layer
// ran last would erase the other's evidence on every pass.
func (d *defender) keepRunning(id layerID, names []string) {
	d.mu.Lock()
	d.running[id] = names
	live := map[string]bool{}
	for _, layer := range d.running {
		for _, n := range layer {
			live[n] = true
		}
	}
	dropped := false
	for key := range d.hits {
		if name, ok := strings.CutPrefix(key, runningPrefix); ok && !live[name] {
			delete(d.hits, key)
			delete(d.files, key)
			dropped = true
		}
	}
	d.mu.Unlock()
	if dropped {
		d.wakeCorrelate.fire()
	}
}

func (d *defender) forget(name string) {
	d.mu.Lock()
	_, hit := d.hits[name]
	delete(d.files, name)
	delete(d.hits, name)
	d.mu.Unlock()
	if hit {
		d.wakeCorrelate.fire()
	}
}

// record stores a verdict. A new hit is what makes the other layers worth asking
// now rather than at their next pass: the entry that restarts this file, or the
// process running it, may already be there, somewhere no watch would have said.
func (d *defender) record(name string, e fileEntry) {
	d.mu.Lock()
	_, was := d.hits[name]
	if len(d.files) >= defendMaxFiles {
		for k, old := range d.files {
			if !old.hit {
				delete(d.files, k)
			}
		}
	}
	if e.hit && !was && len(d.hits) >= defendMaxFiles {
		// Flagged files can be made faster than anyone reads them, and each one has
		// already been raised. What goes is one of those, never a running process's
		// verdict, whose bytes can't be scanned twice.
		for k := range d.hits {
			if !strings.HasPrefix(k, runningPrefix) {
				delete(d.hits, k)
				delete(d.files, k)
				break
			}
		}
	}
	d.files[name] = e
	if e.hit {
		d.hits[name] = e.signal
	} else {
		delete(d.hits, name)
	}
	d.mu.Unlock()
	if e.hit && !was {
		d.wakeHostLayers()
	}
	if e.hit || was {
		d.wakeCorrelate.fire()
	}
}

// scanAll scans what a layer's evidence names at once and returns when all of it
// is known, so that layer's view joins the verdicts on first publish rather than
// raising a half-joined incident and correcting it a moment later.
func (d *defender) scanAll(names, reads []string) {
	parallel.For(len(names), d.workers, func(i int) { d.scanFile(names[i], reads[i]) })
}

// scanWorker scans queued paths until the queue ends. liveOnly reserves it for
// paths that just changed.
func (d *defender) scanWorker(liveOnly bool) {
	for {
		p, ok := d.queue.pop(liveOnly)
		if !ok {
			return
		}
		func() {
			scanned := false
			defer func() {
				if scanned {
					d.queue.done(p)
				} else {
					d.queue.doneNow(p)
				}
			}()
			scanned = d.scanFile(p, p)
		}()
	}
}

// drainFiles runs optional discovery and the due sweep alongside the workers.
// Discovery can fill the bounded backlog, so workers must already be draining it.
func (d *defender) drainFiles(discover func()) {
	defer d.queue.reopen()
	parallel.Do(
		func() { parallel.For(d.workers, d.workers, func(int) { d.scanWorker(false) }) },
		func() {
			defer d.queue.finish()
			if discover != nil {
				discover()
			}
			if d.sweepDue.Swap(false) {
				d.sweepRoots()
			}
		},
	)
}

// fileSignal reduces fifteen detectors to the file layer's one opinion. The
// lattice has already weighed them against each other.
func fileSignal(path string, r scanner.ScanResult, h *scanner.HeuristicResult) (correlate.Signal, bool) {
	sig := correlate.Signal{Layer: correlate.LayerFile, Files: []string{path}}
	if v := r.Fusion; v != nil {
		sig.Technique = strings.Join(v.Techniques, ",")
		sig.Detail = v.Explanation
	}
	switch {
	case r.Verdict == scanner.VerdictMalicious:
		sig.Class, sig.Score, sig.Definitive = "file.malicious", 10, true
		sig.Detail = maliciousName(r)
		return panicNote(sig, r), true
	case r.Fusion != nil && (r.Fusion.Tier == fusion.TierSuspicious || r.Fusion.Tier == fusion.TierMalicious):
		sig.Class, sig.Score = "file.suspicious", 8
		return panicNote(sig, r), true
	}
	if len(r.Panics) > 0 {
		sig.Class, sig.Score = "file.detector-panic", 6
		return panicNote(sig, r), true
	}
	return sig, false
}

// panicNote says which detectors crashed on the file. On its own this is an
// alert and never a confirmation: a parser bug may be tripped by a harmless file,
// so a crash asks for a human, and it joins other evidence like any file signal.
func panicNote(sig correlate.Signal, r scanner.ScanResult) correlate.Signal {
	for _, p := range r.Panics {
		outcome := "completed on retry"
		if !p.Recovered {
			outcome = fmt.Sprintf("gave up after %d attempts, so this file went without it", p.Attempts)
		}
		note := "detector " + p.Detector + " panicked and " + outcome + ": " + p.Value
		if sig.Detail != "" {
			note = sig.Detail + "; " + note
		}
		sig.Detail = note
	}
	return sig
}
