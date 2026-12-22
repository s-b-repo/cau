//go:build linux && !android

package watch

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"os"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"
)

// Linux fanotify constants (linux/fanotify.h). Kept inline so the internal
// package stays pure stdlib and cross-compiles cleanly with CGO_ENABLED=0.
const (
	fanCloexec         = 0x00000001
	fanClassPreContent = 0x00000008
	fanNonBlock        = 0x00000002
	fanUnlimitedQueue  = 0x00000010

	fanMarkAdd      = 0x00000001
	fanMarkMount    = 0x00000010
	fanOpenExecPerm = 0x00040000
	fanOpenPerm     = 0x00010000

	fanAllow = 0x01
	fanDeny  = 0x02

	fanEventMetadataVersion = 3
	fanEventMetadataSize    = 24
	atFDCWD                 = -100
)

// ExecVerdict is the kernel permission decision returned to fanotify.
type ExecVerdict uint32

const (
	ExecAllow ExecVerdict = fanAllow
	ExecDeny  ExecVerdict = fanDeny
)

// ExecEvent describes one pre-execution permission request intercepted by
// Linux fanotify (FAN_OPEN_EXEC_PERM) before the kernel runs the binary.
type ExecEvent struct {
	PID  int32
	Path string
	FD   int32
	Mask uint64
}

// ExecDecisionFunc evaluates an intercepted binary before execution. Returning
// ExecDeny causes the kernel to fail execve() with EPERM.
type ExecDecisionFunc func(ExecEvent) ExecVerdict

// ExecGuard intercepts binary executions synchronously via Linux fanotify
// (FAN_OPEN_EXEC_PERM) without requiring a GRUB reboot for BPF-LSM.
//
// Safety guarantee: every permission check runs under a bounded fail-open
// deadline (default 2s) so a slow or hung scanner can never deadlock host
// execution, and events from cau's own PID are always allowed immediately.
const maxFanotifyWorkers = 8

type ExecGuard struct {
	file     *os.File
	selfPID  int32
	deadline time.Duration
	decide   ExecDecisionFunc
	stopCh   chan struct{}
	closed   atomic.Bool
	slots    chan struct{}
	writeMu  sync.Mutex
	wg       sync.WaitGroup
	allowed  atomic.Uint64
	denied   atomic.Uint64
	failOpen atomic.Uint64
}

type fanotifyResponse struct {
	fd       int32
	response uint32
}

// OpenExecGuard initializes a Linux fanotify pre-execution permission guard on
// the provided mount paths (defaulting to "/" when empty). Returns
// ErrUnsupported if the kernel lacks CONFIG_FANOTIFY_ACCESS_PERMISSIONS or the
// caller lacks CAP_SYS_ADMIN.
func OpenExecGuard(mounts []string, deadline time.Duration, decide ExecDecisionFunc) (*ExecGuard, error) {
	if decide == nil {
		return nil, errors.New("watch: fanotify ExecGuard requires a decision callback")
	}
	if deadline <= 0 {
		deadline = 2 * time.Second
	}
	if len(mounts) == 0 {
		mounts = []string{"/"}
	}

	flags := uintptr(fanCloexec | fanClassPreContent | fanNonBlock)
	evFlags := uintptr(syscall.O_RDONLY | syscall.O_LARGEFILE | syscall.O_CLOEXEC)
	r1, _, errno := syscall.Syscall(syscall.SYS_FANOTIFY_INIT, flags, evFlags, 0)
	if errno != 0 {
		if errno == syscall.EPERM || errno == syscall.ENOSYS || errno == syscall.EINVAL {
			return nil, fmt.Errorf("%w: fanotify_init: %w", ErrUnsupported, errno)
		}
		return nil, fmt.Errorf("watch: fanotify_init: %w", errno)
	}
	fd := int(r1)

	marked := 0
	var lastErr error
	for _, m := range mounts {
		cpath, err := syscall.BytePtrFromString(m)
		if err != nil {
			lastErr = err
			continue
		}
		dirfd := atFDCWD
		// Mark the mount for FAN_OPEN_EXEC_PERM (Linux >= 5.0).
		_, _, mErr := syscall.Syscall6(
			syscall.SYS_FANOTIFY_MARK,
			uintptr(fd),
			uintptr(fanMarkAdd|fanMarkMount),
			uintptr(fanOpenExecPerm),
			uintptr(dirfd),
			uintptr(unsafe.Pointer(cpath)), // audit:ok NUL-terminated cpath passed synchronously to Linux fanotify_mark
			0,
		)
		if mErr == 0 {
			marked++
		} else {
			lastErr = mErr
		}
	}
	if marked == 0 {
		if cerr := syscall.Close(fd); cerr != nil {
			return nil, fmt.Errorf("%w: fanotify_mark failed (close: %w)", ErrUnsupported, cerr)
		}
		if lastErr != nil {
			return nil, fmt.Errorf("%w: fanotify_mark FAN_OPEN_EXEC_PERM: %w", ErrUnsupported, lastErr)
		}
		return nil, fmt.Errorf("%w: fanotify_mark FAN_OPEN_EXEC_PERM rejected on all mounts", ErrUnsupported)
	}

	g := &ExecGuard{
		file:     os.NewFile(uintptr(fd), "fanotify"),
		selfPID:  int32(os.Getpid()),
		deadline: deadline,
		decide:   decide,
		stopCh:   make(chan struct{}),
		slots:    make(chan struct{}, maxFanotifyWorkers),
	}
	g.wg.Add(1)
	go g.loop()
	return g, nil
}

// Stats reports cumulative allow, deny, and fail-open timeout counts.
func (g *ExecGuard) Stats() (allowed, denied, failOpen uint64) {
	return g.allowed.Load(), g.denied.Load(), g.failOpen.Load()
}

// Close stops the fanotify event loop and releases the kernel descriptor.
func (g *ExecGuard) Close() error {
	if !g.closed.CompareAndSwap(false, true) {
		return nil
	}
	close(g.stopCh)
	err := g.file.Close()
	g.wg.Wait()
	return err
}

func (g *ExecGuard) loop() {
	defer g.wg.Done()
	var buf [4096]byte
	for {
		select {
		case <-g.stopCh:
			return
		default:
		}
		// os.File wraps a FAN_NONBLOCK descriptor with Go's runtime poller, so
		// Read parks cleanly without polling timers and wakes immediately on Close.
		n, err := g.file.Read(buf[:])
		if err != nil {
			if errors.Is(err, os.ErrClosed) {
				return
			}
			if errors.Is(err, syscall.EINTR) {
				continue
			}
			return
		}
		if n < fanEventMetadataSize {
			continue
		}
		for _, ev := range parseFanotifyEvents(buf[:n]) {
			select {
			case g.slots <- struct{}{}:
				g.wg.Add(1)
				go func(e ExecEvent) {
					defer g.wg.Done()
					defer func() { <-g.slots }()
					g.handleEvent(e)
				}(ev)
			default:
				// Saturated worker pool: fail open immediately so host exec never stalls.
				g.failOpen.Add(1)
				g.allowed.Add(1)
				g.respond(ev, ExecAllow)
				if ev.FD >= 0 {
					_ = syscall.Close(int(ev.FD))
				}
			}
		}
	}
}

func (g *ExecGuard) respond(ev ExecEvent, verdict ExecVerdict) {
	if ev.Mask&(fanOpenExecPerm|fanOpenPerm) == 0 || ev.FD < 0 {
		return
	}
	var raw [8]byte
	binary.LittleEndian.PutUint32(raw[0:4], uint32(ev.FD))
	binary.LittleEndian.PutUint32(raw[4:8], uint32(verdict))
	g.writeMu.Lock()
	defer g.writeMu.Unlock()
	if g.closed.Load() {
		return
	}
	_, _ = g.file.Write(raw[:])
}

func (g *ExecGuard) handleEvent(ev ExecEvent) {
	verdict := ExecAllow
	var sentCh chan struct{}
	if ev.PID != g.selfPID && ev.FD >= 0 {
		if p, err := os.Readlink(fmt.Sprintf("/proc/self/fd/%d", ev.FD)); err == nil {
			ev.Path = p
		}
		sentCh = make(chan struct{})
		done := make(chan ExecVerdict, 1)
		fdToClose := ev.FD
		go func() {
			v := g.decide(ev)
			done <- v
			// Wait until handleEvent has written the verdict referencing fdToClose
			// so the fd is never closed out from under the callback OR response write.
			<-sentCh
			_ = syscall.Close(int(fdToClose))
		}()
		timer := time.NewTimer(g.deadline)
		select {
		case verdict = <-done:
			timer.Stop()
		case <-timer.C:
			g.failOpen.Add(1)
			verdict = ExecAllow
		}
	}
	if verdict == ExecDeny {
		g.denied.Add(1)
	} else {
		g.allowed.Add(1)
	}
	g.respond(ev, verdict)
	if sentCh != nil {
		close(sentCh)
	} else if ev.FD >= 0 {
		_ = syscall.Close(int(ev.FD))
	}
}

func evaluateWithDeadline(ev ExecEvent, deadline time.Duration, fn ExecDecisionFunc, failOpen *atomic.Uint64) ExecVerdict {
	done := make(chan ExecVerdict, 1)
	go func() {
		done <- fn(ev)
	}()
	timer := time.NewTimer(deadline)
	defer timer.Stop()
	select {
	case v := <-done:
		return v
	case <-timer.C:
		if failOpen != nil {
			failOpen.Add(1)
		}
		return ExecAllow
	}
}

// parseFanotifyEvents decodes a buffer of Linux fanotify_event_metadata structs.
func parseFanotifyEvents(buf []byte) []ExecEvent {
	var out []ExecEvent
	for pos := 0; pos+fanEventMetadataSize <= len(buf); {
		evLenU32 := binary.LittleEndian.Uint32(buf[pos : pos+4])
		ver := buf[pos+4]
		metaLen := binary.LittleEndian.Uint16(buf[pos+6 : pos+8])
		if evLenU32 < fanEventMetadataSize || uint64(evLenU32) > uint64(len(buf)-pos) || evLenU32 > math.MaxInt32 || metaLen < fanEventMetadataSize {
			break
		}
		evLen := int(evLenU32) // audit:ok bounded to [fanEventMetadataSize, min(len(buf)-pos, MaxInt32)] above
		if ver == fanEventMetadataVersion {
			mask := binary.LittleEndian.Uint64(buf[pos+8 : pos+16])
			fd := int32(binary.LittleEndian.Uint32(buf[pos+16 : pos+20]))
			pid := int32(binary.LittleEndian.Uint32(buf[pos+20 : pos+24]))
			out = append(out, ExecEvent{
				PID:  pid,
				FD:   fd,
				Mask: mask,
			})
		}
		pos += evLen
	}
	return out
}
