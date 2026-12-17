package behavior

import (
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// The rename-storm tripwire — the one ransomware behavior the plan's inversion
// table names as missing outright: "the canonical ransomware tripwire — rapid
// rename/extension mutation on data directories". It is not a NOVEL-catalog
// technique: the plan carries it as an inversion-table row with a real
// ATT&CK anchor (T1486), and that is what this file reports against.
//
// The signal is *cadence in one directory over a window*, and the count is of
// renames only. A creation storm (an archive extraction, a package
// transaction, a sync client) writes new names without moving any, and
// ransomware renames a whole data tree in one pass — every document to a new
// extension within seconds. Counting the two separately is what makes this a
// tripwire rather than a write-volume counter.
//
// The anchor is the location, never the name or the extension: extensions are
// attacker-chosen (the analytic-design rule), a data directory under a user's
// home is where the behavior happens, and the system trees a package
// transaction legitimately rewrites are excluded by construction.
//
// It scores below the response threshold on its own and says why: a user
// dragging five hundred files in a file manager produces the same shape, so
// this is corroboration an analyst reads, never a verdict that stops a
// process. The FP class is stated in the finding's detail, not hidden.
const (
	// ClassRenameStorm is the finding class.
	ClassRenameStorm = "behavior.rename-storm"
	// ClassEncryptExtStorm fires when many new files carrying known ransomware
	// encrypted extensions appear in one directory inside the window (the
	// copy-encrypt-unlink shape that bypasses rename-only counters).
	ClassEncryptExtStorm = "behavior.encrypt-ext-storm"
	// ClassGlobalRenameStorm fires when rapid renames are spread across many
	// directories within the window to stay under the per-directory threshold.
	ClassGlobalRenameStorm = "behavior.rename-storm.global"
	// stormTechnique is Data Encrypted for Impact: the rename IS the impact
	// of the class this catches, and the technique says so honestly.
	stormTechnique = "T1486"
	// stormScore sits below the response threshold: corroboration.
	StormScore = 6
	// DefaultStormWindow is how long a rename counts toward a burst.
	DefaultStormWindow = 30 * time.Second
	// DefaultStormThreshold is how many distinct renamed paths in one
	// directory inside the window make a burst.
	DefaultStormThreshold = 200
	// DefaultGlobalStormThreshold is how many distinct renamed paths spread
	// across at least minGlobalStormDirs directories inside the window trip
	// ClassGlobalRenameStorm.
	DefaultGlobalStormThreshold = DefaultStormThreshold * 2
	minGlobalStormDirs          = 3
	// DefaultEncryptStormThreshold is how many distinct newly created files
	// carrying a ransomware-encrypted extension in one directory inside the
	// window trip ClassEncryptExtStorm.
	DefaultEncryptStormThreshold = 30
	// maxTrackedDirs caps the number of directories tracked simultaneously so
	// low-rate activity across thousands of directories cannot grow memory
	// without bound.
	maxTrackedDirs = 4096
)

// ransomEncryptedExts are unambiguous encrypted-payload suffixes appended by
// copy-encrypt-delete ransomware families. Generic extensions such as ".enc"
// additionally require a prior document/data extension (e.g. "report.pdf.enc")
// so ordinary single-extension tools stay quiet.
var ransomEncryptedExts = map[string]bool{
	".locked":    true,
	".encrypted": true,
	".crypted":   true,
	".crypt":     true,
	".ransom":    true,
	".lockbit":   true,
	".blackcat":  true,
	".alphv":     true,
	".akira":     true,
	".conti":     true,
	".ryuk":      true,
	".phobos":    true,
	".djvu":      true,
	".wannacry":  true,
	".wnry":      true,
	".wcry":      true,
}

func isRansomEncryptedName(path string) bool {
	base := strings.ToLower(filepath.Base(path))
	ext := filepath.Ext(base)
	if ransomEncryptedExts[ext] {
		return true
	}
	if ext == ".enc" {
		stem := strings.TrimSuffix(base, ext)
		if prev := filepath.Ext(stem); prev != "" && len(prev) <= 6 {
			return true
		}
	}
	return false
}

// Flux counts renamed paths per directory over a sliding window and reports
// the directories whose count crossed the threshold. It is fed one name at a
// time — the caller records what the file watcher saw — and read once per
// cycle. It is safe for concurrent use, because the watcher delivers from more
// than one goroutine.
type Flux struct {
	window           time.Duration
	threshold        int
	globalThreshold  int
	encryptThreshold int

	mu           sync.Mutex
	dirs         map[string]*fluxWindow
	encryptDirs  map[string]*fluxWindow
	globalFiring bool
	lastPrune    time.Time
	now          func() time.Time
	dirty        bool
}

type fluxEntry struct {
	path string
	at   time.Time
}

type fluxWindow struct {
	// seen is one entry per renamed path in the window: a repeated rename of
	// the same name is one rename, not two.
	seen map[string]time.Time
	// order records events in chronological order so expiration is amortized
	// O(1) from the head instead of scanning the entire map on every rename.
	order  []fluxEntry
	head   int
	count  int
	since  time.Time
	firing bool
}

// NewFlux returns a Flux with the default window and threshold.
func NewFlux() *Flux {
	return &Flux{
		window:           DefaultStormWindow,
		threshold:        DefaultStormThreshold,
		globalThreshold:  DefaultGlobalStormThreshold,
		encryptThreshold: DefaultEncryptStormThreshold,
		dirs:             map[string]*fluxWindow{},
		encryptDirs:      map[string]*fluxWindow{},
		now:              time.Now,
	}
}

// Record counts one appeared path. Only a rename is counted: a creation is
// not the behavior this watches for, and counting it would turn the tripwire
// into the write-volume counter the plan says it must not be. The caller owes
// the distinction from the platform's event — inotify's IN_MOVED_TO, FSEvents'
// ItemRenamed, Windows' FILE_ACTION_RENAMED_NEW_NAME; this package takes the
// answer rather than re-deriving it, so the rule set stays transport-free.
func (f *Flux) Record(path string, renamed bool) {
	if path == "" {
		return
	}
	if !renamed {
		if !isRansomEncryptedName(path) {
			return
		}
		f.mu.Lock()
		defer f.mu.Unlock()
		now := f.now()
		dir := filepath.Dir(path)
		if f.encryptDirs == nil {
			f.encryptDirs = map[string]*fluxWindow{}
		}
		if len(f.encryptDirs) >= maxTrackedDirs && f.encryptDirs[dir] == nil {
			f.evictMapLocked(f.encryptDirs, now)
		}
		w := f.encryptDirs[dir]
		if w == nil {
			w = &fluxWindow{seen: map[string]time.Time{}, since: now}
			f.encryptDirs[dir] = w
		}
		f.pruneLocked(w, now)
		w.seen[path] = now
		w.order = append(w.order, fluxEntry{path: path, at: now})
		w.count = len(w.seen)
		thr := f.encryptThreshold
		if thr <= 0 {
			thr = DefaultEncryptStormThreshold
		}
		if w.count >= thr {
			f.dirty = true
		}
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	now := f.now()
	dir := filepath.Dir(path)
	if len(f.dirs) >= maxTrackedDirs && f.dirs[dir] == nil {
		f.evictMapLocked(f.dirs, now)
	}
	w := f.dirs[dir]
	if w == nil {
		w = &fluxWindow{seen: map[string]time.Time{}, since: now}
		f.dirs[dir] = w
	}
	f.pruneLocked(w, now)
	w.seen[path] = now
	w.order = append(w.order, fluxEntry{path: path, at: now})
	w.count = len(w.seen)
	if w.count >= f.threshold || len(f.dirs) >= minGlobalStormDirs {
		f.dirty = true
	}
}

// Findings reports the directories currently past the threshold, oldest first.
// A directory stays reported while its window keeps crossing, so a storm that
// continues is still being said; a directory whose window drains stops being
// reported, because what it described is over.
func (f *Flux) Findings() []Finding {
	f.mu.Lock()
	defer f.mu.Unlock()
	now := f.now()
	// Always sweep expired sub-threshold entries periodically even when nothing
	// crossed a threshold, so long-running daemons never accumulate stale map keys.
	if !f.dirty {
		if len(f.dirs)+len(f.encryptDirs) > 0 && (f.lastPrune.IsZero() || now.Sub(f.lastPrune) >= f.window) {
			f.pruneAllLocked(now)
			f.lastPrune = now
		}
		return nil
	}
	f.lastPrune = now
	var out []Finding
	dirs := make([]string, 0, len(f.dirs))
	for d := range f.dirs {
		dirs = append(dirs, d)
	}
	// Deterministic order: the report must not depend on map iteration.
	slices.Sort(dirs)
	anyActive := false
	totalRenames := 0
	activeDirs := 0
	for _, d := range dirs {
		w := f.dirs[d]
		f.pruneLocked(w, now)
		if w.count == 0 {
			delete(f.dirs, d)
			continue
		}
		totalRenames += w.count
		activeDirs++
		if w.count < f.threshold {
			w.firing = false
			continue
		}
		anyActive = true
		if w.firing {
			continue
		}
		w.firing = true
		out = append(out, Finding{
			Class:     ClassRenameStorm,
			Score:     StormScore,
			Technique: stormTechnique,
			Detail: strconv.Itoa(w.count) + " files were renamed into " + d + " within " +
				f.window.String() + ": the rename-storm shape, or a user moving that many files at once (a file-manager drag produces the same count and is why this corroborates rather than acts)",
			Evidence: d,
		})
	}
	globalThr := f.globalThreshold
	if globalThr <= 0 {
		globalThr = DefaultGlobalStormThreshold
	}
	if activeDirs >= minGlobalStormDirs && totalRenames >= globalThr {
		anyActive = true
		if !f.globalFiring {
			f.globalFiring = true
			out = append(out, Finding{
				Class:     ClassGlobalRenameStorm,
				Score:     StormScore,
				Technique: stormTechnique,
				Detail: strconv.Itoa(totalRenames) + " files were renamed across " + strconv.Itoa(activeDirs) +
					" directories within " + f.window.String() + ": the multi-directory rename-storm shape (corroborating signal)",
				Evidence: dirs[0],
			})
		}
	} else {
		f.globalFiring = false
	}
	encThr := f.encryptThreshold
	if encThr <= 0 {
		encThr = DefaultEncryptStormThreshold
	}
	encDirs := make([]string, 0, len(f.encryptDirs))
	for d := range f.encryptDirs {
		encDirs = append(encDirs, d)
	}
	slices.Sort(encDirs)
	for _, d := range encDirs {
		w := f.encryptDirs[d]
		f.pruneLocked(w, now)
		if w.count == 0 {
			delete(f.encryptDirs, d)
			continue
		}
		if w.count < encThr {
			w.firing = false
			continue
		}
		anyActive = true
		if w.firing {
			continue
		}
		w.firing = true
		out = append(out, Finding{
			Class:     ClassEncryptExtStorm,
			Score:     StormScore,
			Technique: stormTechnique,
			Detail: strconv.Itoa(w.count) + " files with ransomware-encrypted extensions were created in " + d + " within " +
				f.window.String() + ": the copy-encrypt-delete ransomware shape (corroborating signal)",
			Evidence: d,
		})
	}
	if !anyActive && len(f.dirs) == 0 && len(f.encryptDirs) == 0 {
		f.dirty = false
	}
	return out
}

func (f *Flux) pruneAllLocked(now time.Time) {
	for d, w := range f.dirs {
		f.pruneLocked(w, now)
		if w.count == 0 {
			delete(f.dirs, d)
		}
	}
	for d, w := range f.encryptDirs {
		f.pruneLocked(w, now)
		if w.count == 0 {
			delete(f.encryptDirs, d)
		}
	}
}

func (f *Flux) evictMapLocked(m map[string]*fluxWindow, now time.Time) {
	for d, w := range m {
		f.pruneLocked(w, now)
		if w.count == 0 {
			delete(m, d)
		}
	}
	if len(m) < maxTrackedDirs {
		return
	}
	// Still at capacity: drop the oldest quiet window to keep memory bounded.
	oldestDir := ""
	var oldest time.Time
	for d, w := range m {
		if w.firing {
			continue
		}
		if oldestDir == "" || w.since.Before(oldest) {
			oldestDir, oldest = d, w.since
		}
	}
	if oldestDir != "" {
		delete(m, oldestDir)
	}
}

// pruneLocked drops entries that fell out of the window in amortized O(1) time.
func (f *Flux) pruneLocked(w *fluxWindow, now time.Time) {
	for w.head < len(w.order) {
		e := w.order[w.head]
		if now.Sub(e.at) <= f.window {
			break
		}
		if cur, ok := w.seen[e.path]; ok && cur.Equal(e.at) {
			delete(w.seen, e.path)
		}
		w.order[w.head] = fluxEntry{}
		w.head++
	}
	if w.head == len(w.order) {
		w.order = w.order[:0]
		w.head = 0
	} else if w.head > 64 && w.head*2 >= len(w.order) {
		rem := copy(w.order, w.order[w.head:])
		clear(w.order[rem:])
		w.order = w.order[:rem]
		w.head = 0
	}
	w.count = len(w.seen)
}
