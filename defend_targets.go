package main

import (
	"io/fs"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/s-b-repo/cau/internal/correlate"
	"github.com/s-b-repo/cau/internal/parallel"
	"github.com/s-b-repo/cau/internal/quarantine"
	"github.com/s-b-repo/cau/internal/report"
	"github.com/s-b-repo/cau/internal/safefs"
	"github.com/s-b-repo/cau/internal/targets"
	"github.com/s-b-repo/cau/internal/watch"
)

const (
	// defendExternalPollEvery is how often cau defend checks the mount table
	// for newly plugged-in or unmounted external storage volumes. Reading
	// /proc/self/mountinfo costs sub-millisecond CPU and ~4 KiB.
	defendExternalPollEvery = 5 * time.Second

	// Watch and auto-sweep caps keep external storage, Wine prefixes, and VM
	// folders from exhausting system inotify slots or stalling the single
	// background backlog worker on multi-terabyte drives.
	defendExternalMaxWatches    = 512
	defendExternalMaxSweepFiles = 4096
	defendExternalMaxSweepDepth = 6
	defendWineMaxWatches        = 64
	defendVMMaxWatches          = 128
	defendDynamicMaxSweepFiles  = 4096
)

type wineWatchTarget struct {
	prefix targets.WinePrefix
	dirs   []string
}

// syncTargets discovers currently mounted external storage, Wine/Proton drop
// zones, and installed VM config/shared-folder directories, attaching bounded
// real-time watches for new ones, detaching watches for unmounted/removed ones,
// and running rapid removable-media triage (T1091) on mounted external volumes.
func (d *defender) syncTargets(w *watch.Watcher) {
	d.syncDiscoveredTargets(w, d.watchExternal)
}

func (d *defender) syncDiscoveredTargets(w *watch.Watcher, external bool) {
	var mounts []targets.ExternalMount
	var wineTargets []wineWatchTarget
	var vmDirs []string
	var discover []func()
	if external {
		discover = append(discover, func() { mounts = targets.DiscoverExternalStorage(d.targetOpts) })
	}
	if d.watchWine {
		discover = append(discover, func() {
			for _, prefix := range targets.DiscoverWinePrefixes(d.targetOpts) {
				if !d.excluded(prefix.Path) {
					wineTargets = append(wineTargets, wineWatchTarget{prefix, prefix.WatchDirs()})
				}
			}
		})
	}
	if d.watchVMs {
		discover = append(discover, func() {
			vmDirs = targets.VMWatchDirs(d.targetOpts, targets.DiscoverVMs(d.targetOpts))
		})
	}
	parallel.Do(discover...)

	// Apply changes in order because all target types share watch capacity.
	if external {
		d.reconcileExternalMounts(w, mounts)
	}
	if d.watchWine {
		d.syncWineTargets(w, wineTargets)
	}
	if d.watchVMs {
		d.syncVMTargets(w, vmDirs)
	}
}

// syncExternalMounts reconciles currently mounted removable/external volumes
// against d.activeExternal. Runs frequently (every defendExternalPollEvery) so
// USB hotplug is detected within seconds.
func (d *defender) syncExternalMounts(w *watch.Watcher) {
	if !d.watchExternal {
		return
	}
	d.reconcileExternalMounts(w, targets.DiscoverExternalStorage(d.targetOpts))
}

func (d *defender) reconcileExternalMounts(w *watch.Watcher, mounts []targets.ExternalMount) {
	current := make(map[string]targets.ExternalMount, len(mounts))
	for _, m := range mounts {
		clean := filepath.Clean(m.Path)
		if d.excluded(clean) {
			continue
		}
		m.Path = clean
		current[clean] = m
	}

	d.targetMu.Lock()
	var added []targets.ExternalMount
	var removed []string
	for p, m := range current {
		old, exists := d.activeExternal[p]
		if !exists || old.Device != m.Device || old.FSType != m.FSType {
			added = append(added, m)
		}
		d.activeExternal[p] = m
	}
	for p := range d.activeExternal {
		if _, ok := current[p]; !ok {
			delete(d.activeExternal, p)
			removed = append(removed, p)
		}
	}
	d.targetMu.Unlock()

	for _, p := range removed {
		d.removeTargetWatch(w, p)
		if d.warn != nil {
			d.warn("[*] external storage unmounted: %s", report.TermSafe(p))
		}
	}

	for _, m := range added {
		if d.warn != nil {
			info := m.FSType
			if m.Device != "" {
				if info != "" {
					info += ", "
				}
				info += m.Device
			}
			if info != "" {
				d.warn("[*] external storage mounted: %s (%s)", report.TermSafe(m.Path), report.TermSafe(info))
			} else {
				d.warn("[*] external storage mounted: %s", report.TermSafe(m.Path))
			}
		}
		if w != nil {
			dirs, hitCap := d.addTargetWatch(w, m.Path, defendExternalMaxWatches)
			if hitCap && d.warn != nil {
				d.warn("[*] external storage %s: watching %d dir(s) (cap reached; bounded sweep covers deeper trees)",
					report.TermSafe(m.Path), dirs)
			}
		}
	}

	// Triage live changes and synchronous passes before scanning the backlog.
	dirty := d.externalTriage.Swap(false)
	if dirty || len(added) > 0 || len(removed) > 0 || w == nil && len(current) > 0 {
		d.publishExternalTriage(current)
	}
	for _, m := range added {
		d.sweepExternalMount(m.Path)
	}
}

func (d *defender) addTargetWatch(w *watch.Watcher, path string, limit int) (int, bool) {
	d.targetWatchMu.Lock()
	defer d.targetWatchMu.Unlock()
	return w.AddRoot(path, limit, nil)
}

func (d *defender) removeTargetWatch(w *watch.Watcher, path string) {
	if w == nil {
		return
	}
	d.targetWatchMu.Lock()
	defer d.targetWatchMu.Unlock()
	d.targetMu.Lock()
	_, external := d.activeExternal[path]
	active := external || d.activeWineDirs[path] || d.activeVMDirs[path]
	d.targetMu.Unlock()
	if !active {
		w.RemoveRoot(path)
	}
}

func (d *defender) noteExternalChange(path string) {
	if !d.watchExternal {
		return
	}
	parent := filepath.Dir(path)
	d.targetMu.Lock()
	_, rootEntry := d.activeExternal[parent]
	_, hiddenChild := d.activeExternal[filepath.Dir(parent)]
	d.targetMu.Unlock()
	if rootEntry || hiddenChild && strings.HasPrefix(filepath.Base(parent), ".") {
		d.externalTriage.Store(true)
	}
}

func (d *defender) publishExternalTriage(active map[string]targets.ExternalMount) {
	if len(active) == 0 {
		d.publish(viewExternal, nil)
		return
	}
	paths := make([]string, 0, len(active))
	for p := range active {
		paths = append(paths, p)
	}
	slices.Sort(paths)

	var signals []correlate.Signal
	var toScan []string
	seenScan := make(map[string]bool)
	skip := func(p string) bool { return d.excluded(p) || d.isVaultPath(p) }
	addScan := func(p string) {
		if p == "" || seenScan[p] {
			return
		}
		seenScan[p] = true
		toScan = append(toScan, p)
	}

	for _, mp := range paths {
		for _, f := range targets.AuditExternalMount(mp, skip) {
			files := []string{f.Path}
			addScan(f.Path)
			if f.Executable != "" && f.Executable != f.Path && !skip(f.Executable) {
				files = append(files, f.Executable)
				addScan(f.Executable)
			}
			detail := f.Detail
			if f.Evidence != "" {
				detail += " (" + f.Evidence + ")"
			}
			// Published on the persistence layer so a matching file-layer hit
			// on the same autorun/payload file correlates as two independent
			// layers while keeping auto-quarantine strictly gated on LayerFile.
			signals = append(signals, correlate.Signal{
				Layer:     correlate.LayerPersistence,
				Class:     f.Class,
				Score:     f.Score,
				Technique: f.Technique,
				Detail:    detail,
				Files:     files,
			})
		}
	}
	if len(toScan) > 0 {
		d.scanAll(toScan, toScan)
	}
	d.publish(viewExternal, signals)
}

func (d *defender) syncWineTargets(w *watch.Watcher, wineTargets []wineWatchTarget) {
	desired := make(map[string]bool)
	newPrefixes := make([]targets.WinePrefix, 0)

	d.targetMu.Lock()
	for _, target := range wineTargets {
		addedAny := false
		for _, dir := range target.dirs {
			if d.excluded(dir) {
				continue
			}
			desired[dir] = true
			if !d.activeWineDirs[dir] {
				addedAny = true
			}
		}
		if addedAny {
			newPrefixes = append(newPrefixes, target.prefix)
		}
	}
	var addedDirs, removedDirs []string
	for dir := range desired {
		if !d.activeWineDirs[dir] {
			d.activeWineDirs[dir] = true
			addedDirs = append(addedDirs, dir)
		}
	}
	for dir := range d.activeWineDirs {
		if !desired[dir] {
			delete(d.activeWineDirs, dir)
			removedDirs = append(removedDirs, dir)
		}
	}
	d.targetMu.Unlock()

	slices.Sort(addedDirs)
	slices.Sort(removedDirs)
	for _, dir := range removedDirs {
		d.removeTargetWatch(w, dir)
	}
	for _, pfx := range newPrefixes {
		if d.warn != nil {
			d.warn("[*] watching Wine prefix drop zones: %s (%s)", report.TermSafe(pfx.Path), pfx.Kind)
		}
	}
	for _, dir := range addedDirs {
		if w != nil {
			d.addTargetWatch(w, dir, defendWineMaxWatches)
		}
		d.sweepDynamicDir(dir, false)
	}
	if len(addedDirs) > 0 {
		d.wakePersistence.fire()
	}
}

func (d *defender) syncVMTargets(w *watch.Watcher, watchDirs []string) {
	desired := make(map[string]bool, len(watchDirs))
	for _, dir := range watchDirs {
		if d.excluded(dir) {
			continue
		}
		desired[dir] = true
	}

	d.targetMu.Lock()
	var addedDirs, removedDirs []string
	for dir := range desired {
		if !d.activeVMDirs[dir] {
			d.activeVMDirs[dir] = true
			addedDirs = append(addedDirs, dir)
		}
	}
	for dir := range d.activeVMDirs {
		if !desired[dir] {
			delete(d.activeVMDirs, dir)
			removedDirs = append(removedDirs, dir)
		}
	}
	d.targetMu.Unlock()

	slices.Sort(addedDirs)
	slices.Sort(removedDirs)
	for _, dir := range removedDirs {
		d.removeTargetWatch(w, dir)
	}
	if len(addedDirs) > 0 && d.warn != nil {
		d.warn("[*] watching %d VM config/shared-folder dir(s): %s (large virtual disk blobs skipped)",
			len(addedDirs), report.TermSafe(strings.Join(addedDirs, ", ")))
	}
	for _, dir := range addedDirs {
		if w != nil {
			d.addTargetWatch(w, dir, defendVMMaxWatches)
		}
		d.sweepDynamicDir(dir, true)
	}
	if len(addedDirs) > 0 {
		d.wakePersistence.fire()
	}
}

// sweepExternalMount performs a bounded, high-risk-first sweep of a mounted
// external storage volume so executables, scripts, shortcuts, autorun files,
// and hidden payloads are queued first while huge media/disk files are skipped.
func (d *defender) sweepExternalMount(mountPath string) {
	walkRoot := safefs.WalkRoot(mountPath)
	baseDepth := pathDepth(walkRoot)
	var highRisk, other []string

	_ = filepath.WalkDir(walkRoot, func(p string, e fs.DirEntry, err error) error { // audit:ok walkRoot is safefs.WalkRoot; unreadable entries are skipped so the rest of the volume is covered
		if err != nil { // audit:ok skip unreadable entries and continue sweeping
			return nil
		}
		if e.IsDir() {
			if quarantine.IsStagingDir(p) || d.excluded(p) {
				return filepath.SkipDir
			}
			if pathDepth(p)-baseDepth > defendExternalMaxSweepDepth {
				return filepath.SkipDir
			}
			return nil
		}
		if !e.Type().IsRegular() || d.excluded(p) || d.isVaultPath(p) {
			return nil
		}
		if d.unchangedFile(p, e) {
			return nil
		}
		fi, infoErr := e.Info()
		if infoErr != nil {
			return nil
		}
		size := fi.Size()
		if size > targets.ExternalAutoSweepMaxFileSize || targets.IsLargeVMDiskBlob(p, size) {
			return nil
		}
		if targets.IsHighRiskFile(p) {
			highRisk = append(highRisk, p)
			if len(highRisk) >= defendExternalMaxSweepFiles {
				return filepath.SkipAll
			}
		} else if len(highRisk)+len(other) < defendExternalMaxSweepFiles {
			other = append(other, p)
		}
		return nil
	})

	budget := defendExternalMaxSweepFiles
	for _, p := range highRisk {
		if budget <= 0 {
			return
		}
		if !d.queue.pushBacklog(p) {
			return
		}
		budget--
	}
	for _, p := range other {
		if budget <= 0 {
			return
		}
		if !d.queue.pushBacklog(p) {
			return
		}
		budget--
	}
}

// sweepDynamicDir sweeps a Wine drop zone or VM config/shared-folder directory
// into the background backlog queue with file-count and VM-disk-blob bounds.
func (d *defender) sweepDynamicDir(dir string, isVM bool) {
	queued := 0
	_ = filepath.WalkDir(safefs.WalkRoot(dir), func(p string, e fs.DirEntry, err error) error { // audit:ok root is safefs.WalkRoot; skip unreadable entries
		if err != nil { // audit:ok skip unreadable entries
			return nil
		}
		if e.IsDir() {
			if quarantine.IsStagingDir(p) || d.excluded(p) {
				return filepath.SkipDir
			}
			return nil
		}
		if !e.Type().IsRegular() || d.excluded(p) || d.isVaultPath(p) {
			return nil
		}
		if d.unchangedFile(p, e) {
			return nil
		}
		if isVM {
			if fi, infoErr := e.Info(); infoErr == nil && targets.IsLargeVMDiskBlob(p, fi.Size()) {
				return nil
			}
		}
		if !d.queue.pushBacklog(p) {
			return filepath.SkipAll
		}
		queued++
		if queued >= defendDynamicMaxSweepFiles {
			return filepath.SkipAll
		}
		return nil
	})
}

// sweepDynamicTargets sweeps all currently active external, Wine, and VM roots
// during periodic sweeps.
func (d *defender) sweepDynamicTargets() {
	d.targetMu.Lock()
	extMounts := make([]string, 0, len(d.activeExternal))
	for p := range d.activeExternal {
		extMounts = append(extMounts, p)
	}
	wineDirs := make([]string, 0, len(d.activeWineDirs))
	for p := range d.activeWineDirs {
		wineDirs = append(wineDirs, p)
	}
	vmDirs := make([]string, 0, len(d.activeVMDirs))
	for p := range d.activeVMDirs {
		vmDirs = append(vmDirs, p)
	}
	d.targetMu.Unlock()

	for _, mp := range extMounts {
		d.sweepExternalMount(mp)
	}
	if len(extMounts) > 0 {
		d.externalTriage.Store(true)
	}
	for _, dir := range wineDirs {
		d.sweepDynamicDir(dir, false)
	}
	for _, dir := range vmDirs {
		d.sweepDynamicDir(dir, true)
	}
}

// isDynamicDropZone reports whether path lies inside an active external mount,
// Wine non-startup drop zone, or VM shared folder (i.e. a file drop that does
// not need to trigger a full host process+persistence re-scan on every write).
func (d *defender) isDynamicDropZone(path string) bool {
	clean := filepath.Clean(path)
	sep := string(filepath.Separator)

	d.targetMu.Lock()
	defer d.targetMu.Unlock()

	for mp := range d.activeExternal {
		if clean == mp || strings.HasPrefix(clean, mp+sep) {
			base := strings.ToLower(filepath.Base(clean))
			// autorun.inf / root .desktop should still wake persistence/triage.
			if base == "autorun.inf" || strings.HasSuffix(base, ".desktop") {
				return false
			}
			return true
		}
	}
	for dir := range d.activeWineDirs {
		if clean == dir || strings.HasPrefix(clean, dir+sep) {
			lower := strings.ToLower(filepath.ToSlash(clean))
			if strings.Contains(lower, "/startup/") || strings.HasSuffix(lower, ".reg") {
				return false
			}
			return true
		}
	}
	for dir := range d.activeVMDirs {
		if clean == dir || strings.HasPrefix(clean, dir+sep) {
			lower := strings.ToLower(filepath.ToSlash(clean))
			if strings.Contains(lower, "/libvirt/hooks") || strings.Contains(lower, "/libvirt/qemu") ||
				strings.HasSuffix(lower, ".vbox") || strings.HasSuffix(lower, ".vmx") || strings.HasSuffix(lower, ".xml") {
				return false
			}
			return true
		}
	}
	return false
}

func pathDepth(p string) int {
	clean := filepath.ToSlash(filepath.Clean(p))
	if clean == "/" || clean == "." {
		return 0
	}
	return strings.Count(strings.Trim(clean, "/"), "/") + 1
}
