//go:build cgo

package watch

/*
#cgo LDFLAGS: -framework CoreServices -framework CoreFoundation
#include <CoreServices/CoreServices.h>
#include <stdint.h>
#include <stdlib.h>

extern void cauFileEvent(uintptr_t, char *, uint32_t);

static void deliverEvents(ConstFSEventStreamRef stream, void *context,
    size_t count, void *paths, const FSEventStreamEventFlags flags[],
    const FSEventStreamEventId ids[]) {
    char **names = (char **)paths;
    for (size_t i = 0; i < count; i++) {
        cauFileEvent((uintptr_t)context, names[i], flags[i]);
    }
}

static FSEventStreamRef startWatch(CFArrayRef roots, uintptr_t context) {
    FSEventStreamContext data = {0, (void *)context, NULL, NULL, NULL};
    FSEventStreamRef stream = FSEventStreamCreate(NULL, deliverEvents, &data,
        roots, kFSEventStreamEventIdSinceNow, 0.1,
        kFSEventStreamCreateFlagFileEvents | kFSEventStreamCreateFlagWatchRoot);
    if (stream) {
        FSEventStreamScheduleWithRunLoop(stream, CFRunLoopGetCurrent(), kCFRunLoopDefaultMode);
        if (!FSEventStreamStart(stream)) {
            FSEventStreamInvalidate(stream);
            FSEventStreamRelease(stream);
            return NULL;
        }
    }
    return stream;
}

static CFMutableArrayRef watchPaths(void) {
    return CFArrayCreateMutable(NULL, 0, &kCFTypeArrayCallBacks);
}

static int appendWatchPath(CFMutableArrayRef roots, const char *name) {
    CFStringRef path = CFStringCreateWithFileSystemRepresentation(NULL, name);
    if (!path) {
        return 0;
    }
    CFArrayAppendValue(roots, path);
    CFRelease(path);
    return 1;
}
*/
import "C"

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"runtime/cgo"
	"strings"
	"sync"
	"time"
	"unsafe"
)

const (
	maxMacSymlinkHops       = 8
	maxMacSymlinksPerMinute = 256
)

type Watcher struct {
	*nativeWatch
	finished       chan struct{}
	symlinkMu      sync.Mutex
	symlinkWinAt   time.Time
	symlinkWinSeen int
}

func New(roots []string, maxDirs int) (*Watcher, error) {
	w := &Watcher{nativeWatch: newNativeWatch(roots, maxDirs), finished: make(chan struct{})}
	if len(w.roots) == 0 {
		if w.firstErr != nil {
			return nil, w.firstErr
		}
		close(w.finished)
		return w, nil
	}
	started := make(chan error, 1)
	go w.stream(started)
	if err := <-started; err != nil {
		_ = w.Close()
		return nil, err
	}
	return w, nil
}

func (w *Watcher) stream(started chan<- error) {
	defer close(w.finished)
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	roots := C.watchPaths()
	if roots == 0 {
		started <- errors.New("could not allocate FSEvents roots")
		return
	}
	defer C.CFRelease(C.CFTypeRef(roots))
	for _, root := range w.roots {
		name := C.CString(root)
		ok := C.appendWatchPath(roots, name)
		C.free(unsafe.Pointer(name)) // audit:ok releases the matching C.CString allocation
		if ok == 0 {
			started <- errors.New("could not encode FSEvents root")
			return
		}
	}
	handle := cgo.NewHandle(w)
	defer handle.Delete()
	stream := C.startWatch(C.CFArrayRef(roots), C.uintptr_t(handle))
	if stream == nil {
		started <- errors.New("could not start the FSEvents stream")
		return
	}
	defer C.FSEventStreamRelease(stream)
	defer C.FSEventStreamInvalidate(stream)
	defer C.FSEventStreamStop(stream)
	started <- nil
	for {
		select {
		case <-w.done:
			return
		default:
		}
		if C.CFRunLoopRunInMode(C.kCFRunLoopDefaultMode, 0.25, 0) == C.kCFRunLoopRunFinished {
			w.truncated.Store(true)
			w.publish(Event{Overflow: true})
			return
		}
	}
}

//export cauFileEvent
func cauFileEvent(context C.uintptr_t, path *C.char, flags C.uint32_t) {
	w := cgo.Handle(context).Value().(*Watcher)
	if flags&C.kFSEventStreamEventFlagRootChanged != 0 {
		w.truncated.Store(true)
	}
	if flags&(C.kFSEventStreamEventFlagMustScanSubDirs|C.kFSEventStreamEventFlagRootChanged|
		C.kFSEventStreamEventFlagMount|C.kFSEventStreamEventFlagUnmount|C.kFSEventStreamEventFlagEventIdsWrapped) != 0 {
		w.publish(Event{Overflow: true})
		return
	}
	if flags&C.kFSEventStreamEventFlagItemIsSymlink != 0 {
		name := filepath.Clean(C.GoString(path))
		for _, root := range w.roots {
			relative, err := filepath.Rel(root, name)
			if err == nil && filepath.IsLocal(relative) {
				if target, ok := w.resolveMacSymlink(name); ok {
					kind := KindAppeared
					if flags&C.kFSEventStreamEventFlagItemRenamed != 0 {
						kind = KindRenamed
					}
					w.publish(Event{Path: target, Kind: kind})
				}
				return
			}
		}
		return
	}
	directoryChange := flags&C.kFSEventStreamEventFlagItemIsDir != 0 &&
		flags&(C.kFSEventStreamEventFlagItemCreated|C.kFSEventStreamEventFlagItemRenamed) != 0
	if !directoryChange && flags&C.kFSEventStreamEventFlagItemIsFile == 0 {
		return
	}
	kind := KindAppeared
	if flags&C.kFSEventStreamEventFlagItemRenamed != 0 {
		kind = KindRenamed
	}
	name := filepath.Clean(C.GoString(path))
	for _, root := range w.roots {
		relative, err := filepath.Rel(root, name)
		if err == nil && filepath.IsLocal(relative) {
			w.reportPath(root, name, directoryChange, kind)
			return
		}
	}
}

func (w *Watcher) allowMacSymlinkEvent(now time.Time) bool {
	w.symlinkMu.Lock()
	defer w.symlinkMu.Unlock()
	if w.symlinkWinAt.IsZero() || now.Sub(w.symlinkWinAt) >= time.Minute {
		w.symlinkWinAt = now
		w.symlinkWinSeen = 0
	}
	if w.symlinkWinSeen >= maxMacSymlinksPerMinute {
		return false
	}
	w.symlinkWinSeen++
	return true
}

func macSkipSymlinkTarget(p string) bool {
	clean := filepath.Clean(p)
	lower := strings.ToLower(clean)
	if rest, ok := strings.CutPrefix(lower, "/system/volumes/data/"); ok {
		lower = "/" + rest
	}
	// Skip pseudo-devices, sealed OS trees, runtime sockets, and autofs/network
	// mount roots (/net, /Volumes) so a symlink aimed at an unresponsive mount
	// cannot stall the FSEvents CFRunLoop callback. Local removable volumes
	// under /Volumes are watched directly by external_darwin.go instead.
	for _, skip := range []string{"/dev/", "/system/", "/usr/lib/", "/library/apple/", "/private/var/vm/", "/private/var/run/", "/var/run/", "/net/", "/volumes/"} {
		if lower+"/" == skip || strings.HasPrefix(lower+"/", skip) {
			return true
		}
	}
	return false
}

// resolveMacSymlink follows a macOS symlink with strict hop, cycle, rate, and
// OS/device-prefix bounds, returning only a regular file target.
func (w *Watcher) resolveMacSymlink(linkPath string) (string, bool) {
	if !w.allowMacSymlinkEvent(time.Now()) {
		w.publish(Event{Overflow: true})
		return "", false
	}
	cur := filepath.Clean(linkPath)
	seen := make(map[string]bool, maxMacSymlinkHops+1)
	for hop := 0; hop < maxMacSymlinkHops; hop++ {
		key := strings.ToLower(cur)
		if seen[key] {
			return "", false
		}
		seen[key] = true
		info, err := os.Lstat(cur)
		if err != nil {
			return "", false
		}
		if info.Mode()&os.ModeSymlink == 0 {
			if !info.Mode().IsRegular() || macSkipSymlinkTarget(cur) {
				return "", false
			}
			return cur, true
		}
		target, err := os.Readlink(cur)
		if err != nil || target == "" {
			return "", false
		}
		if !filepath.IsAbs(target) {
			target = filepath.Join(filepath.Dir(cur), target)
		}
		cur = filepath.Clean(target)
		if macSkipSymlinkTarget(cur) {
			return "", false
		}
	}
	// Check the final destination after maxMacSymlinkHops without following further.
	info, err := os.Lstat(cur)
	if err != nil || !info.Mode().IsRegular() || macSkipSymlinkTarget(cur) {
		return "", false
	}
	return cur, true
}

func (w *Watcher) Close() error {
	w.closeOnce.Do(func() {
		close(w.done)
		<-w.finished
	})
	return nil
}
