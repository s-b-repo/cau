//go:build windows || (darwin && cgo)

package watch

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
)

// Native backends subscribe recursively. Bound the number of independent
// subscriptions even when the caller supplies a larger Linux directory limit.
const maxNativeRoots = 128

type nativeWatch struct {
	events    chan Event
	done      chan struct{}
	closeOnce sync.Once
	truncated atomic.Bool
	lost      chan struct{}
	roots     []string
	firstErr  error
}

func newNativeWatch(paths []string, limit int) *nativeWatch {
	w := &nativeWatch{events: make(chan Event, 1024), done: make(chan struct{}), lost: make(chan struct{}, 1)}
	if limit <= 0 || limit > maxNativeRoots {
		limit = maxNativeRoots
	}
	for _, path := range paths {
		info, err := os.Stat(path)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			w.attachmentError(err)
			continue
		}
		if !info.IsDir() {
			w.attachmentError(&os.PathError{Op: "watch", Path: path, Err: errors.New("expected a directory")})
			continue
		}
		absolute, err := filepath.Abs(path)
		if err != nil {
			w.attachmentError(err)
			continue
		}
		root, err := filepath.EvalSymlinks(absolute)
		if err != nil {
			w.attachmentError(err)
			continue
		}
		duplicate := false
		for _, existing := range w.roots {
			if samePath(existing, root) {
				duplicate = true
				break
			}
		}
		if duplicate {
			continue
		}
		if len(w.roots) == limit {
			w.truncated.Store(true)
			break
		}
		w.roots = append(w.roots, root)
	}
	return w
}

func (w *nativeWatch) attachmentError(err error) {
	w.truncated.Store(true)
	if w.firstErr == nil {
		w.firstErr = err
	}
}

// Dirs counts directly subscribed directories. Each subscription is recursive.
func (w *nativeWatch) Dirs() int { return len(w.roots) }

// SetReportSymlinks is a no-op on native recursive watchers: Win32 emits
// reparse-point creation events, while macOS FSEvents currently drops symlink
// events in watch_darwin.go (covered by periodic sweep/lstat).
func (w *nativeWatch) SetReportSymlinks(bool) {}

func (w *nativeWatch) Truncated() bool { return w.truncated.Load() }

// Lost is always zero. These platforms recover a lost subscription in place:
// Windows resubmits the directory request and reports an overflow, macOS repays
// a root change with an overflow of its own, so there is no path left for a
// caller to re-arm — the Linux watcher is the one that forgets a root.
func (w *nativeWatch) Lost() int { return 0 }

// Heal never re-watches anything here, for the same reason Lost is zero: the
// subscription either reports its own loss as an overflow, which the consumer
// answers with a sweep, or it does not.
func (w *nativeWatch) Heal(func(Event)) []string { return nil }

// AddRoot is a no-op on native fixed-root backends; dynamic roots are covered
// by the defender's periodic sweep on these platforms.
func (w *nativeWatch) AddRoot(string, int, func(string)) (int, bool) { return 0, false }

// RemoveRoot is a no-op on native fixed-root backends.
func (w *nativeWatch) RemoveRoot(string) {}

func (w *nativeWatch) Run(fn func(Event)) error {
	for {
		select {
		case <-w.done:
			return nil
		case <-w.lost:
			fn(Event{Overflow: true})
		case event := <-w.events:
			fn(event)
		}
	}
}

func (w *nativeWatch) publish(event Event) {
	if !event.Overflow {
		select {
		case w.events <- event:
			return
		default:
		}
	}
	select {
	case w.lost <- struct{}{}:
	default:
	}
}

// reportPath publishes one path the platform reported. newTree is true when
// the name is new here, so a directory's whole subtree arrived with it; kind
// says how the name appeared, which the rename-cadence tripwire counts
// separately from a creation.
func (w *nativeWatch) reportPath(root, path string, newTree bool, kind Kind) {
	relative, err := filepath.Rel(root, path)
	if err != nil || !filepath.IsLocal(relative) || relative == "." {
		return
	}
	info, err := os.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) {
		w.publish(Event{Path: path, Kind: kind})
		return
	}
	if err != nil || (!info.Mode().IsRegular() && !info.IsDir()) {
		return
	}
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil || !samePath(resolved, path) {
		return
	}
	if info.IsDir() {
		if newTree {
			// A complete directory tree can move in with a single event.
			w.publish(Event{Overflow: true})
		}
		return
	}
	w.publish(Event{Path: path, Kind: kind})
}

func samePath(a, b string) bool {
	if filepath.Separator == '\\' || runtime.GOOS == "darwin" {
		return strings.EqualFold(a, b)
	}
	return a == b
}
