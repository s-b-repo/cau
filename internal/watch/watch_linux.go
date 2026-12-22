//go:build linux

package watch

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"github.com/s-b-repo/cau/internal/safefs"
)

const mask = syscall.IN_CLOSE_WRITE | syscall.IN_MOVED_TO | syscall.IN_CREATE | syscall.IN_ATTRIB |
	syscall.IN_DELETE | syscall.IN_MOVED_FROM | syscall.IN_DELETE_SELF | syscall.IN_ONLYDIR | syscall.IN_DONT_FOLLOW

// createGrace is how long a new name gets to produce its close before it is
// reported anyway. A normal write closes well inside it, and is reported by that.
const createGrace = 50 * time.Millisecond

const maxPendingCreates = 4096

// maxWalks bounds the new trees walked at once, so renaming a large tree back and
// forth makes the reader wait, and the kernel report lost events, rather than
// growing goroutines without limit.
const maxWalks = 8

// maxLost bounds the paths whose watch the kernel took away and that have not
// come back. A host that deletes directories faster than they return would
// otherwise grow the set without limit; past it the gap is recorded once as
// incomplete coverage and the sweep is what covers the rest.
const maxLost = 4096

// dynamicReserve grants dynamically attached roots (such as hotplugged
// external drives, Wine drop zones, and VM shared folders) dedicated inotify
// headroom when Watcher uses the default directory limit, so a large static
// root like /tmp or /var/www cannot starve real-time USB/Wine/VM watches.
const dynamicReserve = 1024

var (
	errWatchScopeEnded = errors.New("watch: scope was removed")
	errWatchLimit      = errors.New("watch: directory limit reached")
)

// Watcher reports changed files under its roots. Symlinks are not followed: a
// root-run watcher must not be steered into another tree by a link someone
// dropped in /tmp.
type Watcher struct {
	f       *os.File
	maxDirs int

	walks  chan struct{}
	walkWG sync.WaitGroup

	installMu      sync.Mutex // serializes kernel watch changes and their accounting
	mu             sync.Mutex
	dirs           map[int32]string
	truncated      bool
	creating       map[string]*time.Timer // new names waiting for a close
	roots          map[string]bool        // true for roots supplied to New
	lost           map[string]bool        // watched paths whose watch is gone
	stopped        bool
	reportSymlinks atomic.Bool
}

// SetReportSymlinks controls whether newly created symlinks inside watched
// directories emit a KindSymlink event so callers like `cau defend` can
// resolve and scan a regular-file target outside the watched roots without the
// watcher itself walking symlinked directories.
func (w *Watcher) SetReportSymlinks(on bool) {
	if w != nil {
		w.reportSymlinks.Store(on)
	}
}

// New watches roots recursively. A root that does not exist is skipped, so one
// default list works across hosts.
func New(roots []string, maxDirs int) (*Watcher, error) {
	if maxDirs <= 0 {
		maxDirs = DefaultMaxDirs
	}
	fd, err := syscall.InotifyInit1(syscall.IN_CLOEXEC | syscall.IN_NONBLOCK)
	if err != nil {
		return nil, err
	}
	// A non-blocking descriptor in an os.File goes through the runtime poller,
	// so Close unblocks a pending Read.
	w := &Watcher{f: os.NewFile(uintptr(fd), "inotify"), maxDirs: maxDirs, dirs: map[int32]string{},
		walks: make(chan struct{}, maxWalks), creating: map[string]*time.Timer{},
		roots: map[string]bool{}, lost: map[string]bool{}}
	for _, r := range roots {
		// The root is remembered before it is watched: a watch the kernel
		// later takes away is only a permanent blind spot when it was a root,
		// because everything below a re-created root is otherwise announced by
		// the parent that still has a watch.
		w.roots[filepath.Clean(r)] = true
	}
	for _, r := range roots {
		w.addTree(r, nil, nil)
	}
	return w, nil
}

// Truncated reports that coverage is incomplete: the directory limit was
// reached, a watch could not be placed, or a subtree could not be read. In
// every case part of the tree will not produce events.
func (w *Watcher) Truncated() bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.truncated
}

// Dirs reports how many directories are watched.
func (w *Watcher) Dirs() int {
	w.mu.Lock()
	defer w.mu.Unlock()
	return len(w.dirs)
}

// markIncomplete records that part of the tree is not covered. A consumer
// cannot otherwise tell a file nobody watches from a file nothing happened to.
func (w *Watcher) markIncomplete() {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.truncated = true
}

// addTree watches root and everything below it. A directory created under a
// watch can be filled before the watch on it exists, so found, when set,
// receives the files already inside. incomplete is called if the walk misses
// part of the tree or fails to install a watch.
func (w *Watcher) addTree(root string, found func(string), incomplete func()) {
	_, _ = w.addTreeBounded(root, 0, found, incomplete)
}

// addTreeBounded watches root and subdirectories up to maxNewDirs new watches
// (when maxNewDirs > 0) while always respecting w.maxDirs.
func (w *Watcher) addTreeBounded(root string, maxNewDirs int, found func(string), incomplete func()) (added int, hitCap bool) {
	gap := false
	defer func() {
		if gap && incomplete != nil {
			incomplete()
		}
	}()
	walked := root
	if found == nil {
		walked = safefs.WalkRoot(root)
	}
	// The callback below reports every per-path failure. An error returned by
	// the walk itself means it stopped before the tree was exhausted, so
	// whatever is left was watched by nothing: the coverage gap is recorded
	// rather than left as a silent hole.
	err := filepath.WalkDir(walked, func(p string, d fs.DirEntry, err error) error { // audit:ok the root is safefs.WalkRoot, which resolves a symlinked root
		if err != nil {
			// A root that is not there is the documented skip, so one default
			// list works across hosts. Anything else — an unreadable subtree, a
			// directory that went away mid-walk — is a coverage gap, and the
			// files under it would never be reported without it.
			if !(p == walked && errors.Is(err, fs.ErrNotExist)) {
				gap = true
				w.markIncomplete()
			}
			return nil
		}
		if d.Type()&fs.ModeSymlink != 0 {
			return nil
		}
		if !d.IsDir() {
			if found != nil && d.Type().IsRegular() {
				found(p)
			}
			return nil
		}
		if maxNewDirs > 0 && added >= maxNewDirs {
			hitCap = true
			return filepath.SkipDir
		}
		limit := w.maxDirs
		if maxNewDirs > 0 && w.maxDirs >= DefaultMaxDirs {
			limit = w.maxDirs + dynamicReserve
		}
		created, err := w.installWatch(p, limit)
		switch {
		case errors.Is(err, errWatchScopeEnded):
			return filepath.SkipDir
		case errors.Is(err, errWatchLimit):
			w.markIncomplete()
			gap, hitCap = true, true
			return filepath.SkipAll
		case err != nil:
			// ENOSPC is the per-user watch limit and it lands here rather than
			// at the count above: this subtree is unwatched, and silently so.
			w.markIncomplete()
			gap = true
			return filepath.SkipDir
		case created:
			added++
		}
		return nil
	})
	if err != nil {
		gap = true
		w.markIncomplete()
	}
	return added, hitCap
}

func (w *Watcher) coveredLocked(path string) bool {
	for dir := filepath.Clean(path); ; {
		if _, ok := w.roots[dir]; ok {
			return true
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return false
		}
		dir = parent
	}
}

func (w *Watcher) installWatch(path string, limit int) (bool, error) {
	w.installMu.Lock()
	defer w.installMu.Unlock()
	w.mu.Lock()
	if w.stopped || !w.coveredLocked(path) {
		w.mu.Unlock()
		return false, errWatchScopeEnded
	}
	if len(w.dirs) >= limit {
		w.mu.Unlock()
		return false, errWatchLimit
	}
	w.mu.Unlock()

	wd, err := w.addWatch(path)
	if err != nil {
		return false, err
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.stopped {
		return false, errWatchScopeEnded
	}
	path = filepath.Clean(path)
	_, existed := w.dirs[int32(wd)]
	w.dirs[int32(wd)] = path
	delete(w.lost, path)
	return !existed, nil
}

// AddRoot attaches a new watched root while Run is active (for example a newly
// mounted removable drive, Wine drop zone, or VM shared folder). When
// maxNewDirs > 0, at most that many directories are watched for this root so
// a huge external tree cannot exhaust system watch slots.
func (w *Watcher) AddRoot(root string, maxNewDirs int, found func(string)) (added int, truncated bool) {
	clean := filepath.Clean(root)
	w.mu.Lock()
	if _, exists := w.roots[clean]; w.stopped || exists {
		w.mu.Unlock()
		return 0, false
	}
	w.roots[clean] = false
	w.mu.Unlock()
	return w.addTreeBounded(clean, maxNewDirs, found, nil)
}

// RemoveRoot detaches a previously added root and releases its watches without
// counting it as a lost watch (for example when an external drive is unmounted).
func (w *Watcher) RemoveRoot(root string) {
	clean := filepath.Clean(root)
	var wds []int32

	w.installMu.Lock()
	defer w.installMu.Unlock()
	w.mu.Lock()
	if static, exists := w.roots[clean]; w.stopped || !exists || static {
		w.mu.Unlock()
		return
	}
	delete(w.roots, clean)
	outsideScope := func(path string) bool {
		rel, err := filepath.Rel(clean, path)
		return err == nil && filepath.IsLocal(rel) && !w.coveredLocked(path)
	}
	for wd, dir := range w.dirs {
		if outsideScope(dir) {
			delete(w.dirs, wd)
			wds = append(wds, wd)
		}
	}
	for p := range w.lost {
		if outsideScope(p) {
			delete(w.lost, p)
		}
	}
	for p, t := range w.creating {
		if outsideScope(p) {
			t.Stop()
			delete(w.creating, p)
		}
	}
	w.mu.Unlock()

	for _, wd := range wds {
		w.rmWatch(wd)
	}
}

func (w *Watcher) rmWatch(wd int32) {
	sc, err := w.f.SyscallConn()
	if err != nil {
		return
	}
	_ = sc.Control(func(fd uintptr) {
		_, _ = syscall.InotifyRmWatch(int(fd), uint32(wd))
	})
}

// Run delivers events to fn until Close. It returns nil after Close. fn is called
// from more than one goroutine.
func (w *Watcher) Run(fn func(Event)) error {
	buf := make([]byte, 64<<10)
	for {
		n, err := w.f.Read(buf)
		if err != nil {
			if errors.Is(err, os.ErrClosed) {
				return nil
			}
			return err
		}
		for off := 0; off+syscall.SizeofInotifyEvent <= n; {
			ev := (*syscall.InotifyEvent)(unsafe.Pointer(&buf[off]))
			rem := n - off - syscall.SizeofInotifyEvent
			if uint64(ev.Len) > uint64(rem) {
				break
			}
			end := off + syscall.SizeofInotifyEvent + int(ev.Len) // audit:ok bounded to [0, n-off-SizeofInotifyEvent] above
			name := strings.TrimRight(string(buf[off+syscall.SizeofInotifyEvent:end]), "\x00")
			w.handle(ev, name, fn)
			off = end
		}
	}
}

func (w *Watcher) handle(ev *syscall.InotifyEvent, name string, fn func(Event)) {
	if ev.Mask&syscall.IN_Q_OVERFLOW != 0 {
		fn(Event{Overflow: true})
		return
	}
	w.mu.Lock()
	dir, ok := w.dirs[ev.Wd]
	if ev.Mask&syscall.IN_IGNORED != 0 {
		delete(w.dirs, ev.Wd)
		// The kernel took this watch away: the directory was deleted, moved
		// out from under it, or its filesystem was unmounted. Nothing below it
		// produces events again until it is re-armed, so the path is remembered
		// for Heal. When it was a root the gap is recorded here, because a
		// host whose watched root vanished is blind there rather than thin:
		// a re-created root is announced by nobody, since its parent is
		// outside every watch.
		w.markLostLocked(dir)
	}
	w.mu.Unlock()
	if !ok || name == "" {
		return
	}
	p := filepath.Join(dir, name)
	if ev.Mask&syscall.IN_ISDIR != 0 {
		if ev.Mask&(syscall.IN_CREATE|syscall.IN_MOVED_TO) != 0 {
			// Not on this goroutine: the kernel's queue fills while the reader
			// walks, and a new tree is exactly when events arrive fastest. If
			// all walk slots are busy, report an overflow instead of stalling
			// the inotify reader and dropping kernel events.
			w.mu.Lock()
			if w.stopped || !w.coveredLocked(p) {
				w.mu.Unlock()
				return
			}
			select {
			case w.walks <- struct{}{}:
				w.walkWG.Add(1)
				w.mu.Unlock()
				go func() {
					defer w.walkWG.Done()
					defer func() { <-w.walks }()
					w.addTree(p, func(f string) { fn(Event{Path: f}) }, func() { fn(Event{Overflow: true}) })
				}()
			default:
				w.mu.Unlock()
				fn(Event{Overflow: true})
			}
		}
		return
	}
	// IN_CREATE fires while a file is still being written, and the close that
	// follows is what makes it worth reading. But nothing else follows a hard link,
	// or a writer that keeps its descriptor, so a name with no close by the end of
	// the grace period is reported as it stands. IN_ATTRIB is kept because
	// `chmod +x` is often the step that arms a dropped file, and a name going away
	// is reported so whatever was concluded about it can go too.
	switch {
	case ev.Mask&syscall.IN_CREATE != 0:
		if w.reportSymlinks.Load() {
			if fi, err := os.Lstat(p); err == nil && fi.Mode()&os.ModeSymlink != 0 {
				fn(Event{Path: p, Kind: KindSymlink})
				return
			}
		}
		w.expectClose(p, fn)
	case ev.Mask&(syscall.IN_CLOSE_WRITE|syscall.IN_MOVED_TO|syscall.IN_ATTRIB|syscall.IN_DELETE|syscall.IN_MOVED_FROM) != 0:
		if ev.Mask&syscall.IN_ATTRIB == 0 {
			w.cancelClose(p)
		}
		// A rename is kept apart from a creation: the plan's rename-cadence
		// tripwire counts one and ignores the other, and a platform that
		// flattened both would make it a write-volume counter instead.
		kind := KindAppeared
		if ev.Mask&syscall.IN_MOVED_TO != 0 {
			kind = KindRenamed
		}
		fn(Event{Path: p, Kind: kind})
	}
}

func (w *Watcher) expectClose(p string, fn func(Event)) {
	w.mu.Lock()
	if w.stopped || w.creating[p] != nil {
		w.mu.Unlock()
		return
	}
	if len(w.creating) >= maxPendingCreates {
		w.mu.Unlock()
		fn(Event{Overflow: true})
		return
	}
	var timer *time.Timer
	timer = time.AfterFunc(createGrace, func() {
		w.mu.Lock()
		if w.creating[p] != timer {
			w.mu.Unlock()
			return
		}
		delete(w.creating, p)
		w.mu.Unlock()
		// A link must not steer a root-run scan, so only a regular file counts.
		if fi, err := os.Lstat(p); err == nil && fi.Mode().IsRegular() {
			fn(Event{Path: p})
		}
	})
	w.creating[p] = timer
	w.mu.Unlock()
}

func (w *Watcher) cancelClose(p string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if t, ok := w.creating[p]; ok {
		t.Stop()
		delete(w.creating, p)
	}
}

// markLostLocked records a path whose watch is gone. It runs with the mutex
// held, which handle already holds.
func (w *Watcher) markLostLocked(dir string) {
	if dir == "" || w.stopped {
		return
	}
	if len(w.lost) < maxLost {
		w.lost[dir] = true
	} else {
		// Past the bound the set is no longer the record of the gap; the gap
		// is the point, so it is marked and the sweep is what covers the rest.
		w.truncated = true
	}
	if _, root := w.roots[dir]; root {
		// A root the kernel no longer watches has no parent inside any watch
		// to recreate it, so the fallback to sweeps is not a nicety here.
		w.truncated = true
	}
}

// Lost reports how many watched paths have no watch: the kernel took them away
// and Heal has not brought them back. A directory moved away or a filesystem
// unmounted never comes back, so the count is what says the host is thinner
// than its sweep suggests rather than the sweep pretending nothing happened.
func (w *Watcher) Lost() int {
	w.mu.Lock()
	defer w.mu.Unlock()
	return len(w.lost)
}

// Heal re-watches every path whose watch the kernel took away that has come
// back as a directory, and fn receives the files the re-walk finds, so a
// directory deleted and recreated with content already in it is not reported as
// covered when nothing under it ever was. It returns the paths it brought back.
//
// It is safe to call while Run reads: placing a watch already happens on more
// than one goroutine. A consumer calls it from its periodic sweep — the same
// cadence a deleted root would otherwise wait for anyway.
func (w *Watcher) Heal(fn func(Event)) []string {
	w.mu.Lock()
	pending := make([]string, 0, len(w.lost))
	for p := range w.lost {
		pending = append(pending, p)
	}
	w.mu.Unlock()
	// A stable order: a re-armed tree is reported the same way every time, so
	// two hosts with the same history log the same thing.
	sort.Strings(pending)
	var healed, found []string
	for _, p := range pending {
		info, err := os.Lstat(p)
		if err != nil || !info.IsDir() || info.Mode()&fs.ModeSymlink != 0 {
			// Gone, or never a directory to watch. The sweep covers it.
			continue
		}
		var tree []string
		w.addTree(p, func(f string) { tree = append(tree, f) }, nil)
		w.mu.Lock()
		_, still := w.lost[p]
		if !still {
			delete(w.lost, p)
		}
		w.mu.Unlock()
		if still {
			// The walk could not put the watch back (ENOSPC, or the directory
			// vanished between the lstat and the walk): the path stays lost,
			// and addTree has already recorded the coverage gap.
			continue
		}
		healed = append(healed, p)
		found = append(found, tree...)
	}
	// Events are delivered once every tree is re-watched rather than during
	// the walk: a scan that starts mid-heal races the watches the rest of the
	// heal is still installing, and files reported now are found now.
	for _, f := range found {
		fn(Event{Path: f})
	}
	return healed
}

// addWatch installs one inotify watch through SyscallConn so the underlying
// file stays non-blocking in Go's runtime poller and stays pinned against a
// concurrent Close().
func (w *Watcher) addWatch(path string) (int, error) {
	sc, err := w.f.SyscallConn()
	if err != nil {
		return -1, err
	}
	var wd int
	var addErr error
	if err := sc.Control(func(fd uintptr) {
		wd, addErr = syscall.InotifyAddWatch(int(fd), path, mask)
	}); err != nil {
		return -1, err
	}
	return wd, addErr
}

// Close stops Run and releases every watch.
func (w *Watcher) Close() error {
	w.mu.Lock()
	w.stopped = true
	for _, t := range w.creating {
		t.Stop()
	}
	clear(w.creating)
	w.mu.Unlock()
	err := w.f.Close()
	w.walkWG.Wait()
	return err
}
