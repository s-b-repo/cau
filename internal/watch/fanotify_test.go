//go:build linux && !android

package watch

import (
	"encoding/binary"
	"errors"
	"os"
	"sync/atomic"
	"testing"
	"time"
)

func TestParseFanotifyEventsAndFailOpenDeadline(t *testing.T) {
	var buf [48]byte
	// Event 1: valid FAN_OPEN_EXEC_PERM
	binary.LittleEndian.PutUint32(buf[0:4], 24)
	buf[4] = fanEventMetadataVersion
	binary.LittleEndian.PutUint16(buf[6:8], 24)
	binary.LittleEndian.PutUint64(buf[8:16], fanOpenExecPerm)
	binary.LittleEndian.PutUint32(buf[16:20], 42)
	binary.LittleEndian.PutUint32(buf[20:24], 1337)
	// Event 2: second valid event
	binary.LittleEndian.PutUint32(buf[24:28], 24)
	buf[28] = fanEventMetadataVersion
	binary.LittleEndian.PutUint16(buf[30:32], 24)
	binary.LittleEndian.PutUint64(buf[32:40], fanOpenExecPerm)
	binary.LittleEndian.PutUint32(buf[40:44], 43)
	binary.LittleEndian.PutUint32(buf[44:48], 7777)

	evs := parseFanotifyEvents(buf[:])
	if len(evs) != 2 {
		t.Fatalf("parsed %d events, want 2", len(evs))
	}
	if evs[0].PID != 1337 || evs[0].FD != 42 || evs[0].Mask != fanOpenExecPerm {
		t.Fatalf("unexpected event 0: %+v", evs[0])
	}
	if evs[1].PID != 7777 || evs[1].FD != 43 {
		t.Fatalf("unexpected event 1: %+v", evs[1])
	}

	// Fast deny decision returns ExecDeny.
	var failOpen atomic.Uint64
	v := evaluateWithDeadline(evs[0], 200*time.Millisecond, func(ExecEvent) ExecVerdict {
		return ExecDeny
	}, &failOpen)
	if v != ExecDeny || failOpen.Load() != 0 {
		t.Fatalf("expected ExecDeny with 0 failOpen, got v=%v failOpen=%d", v, failOpen.Load())
	}

	// Slow scanner exceeding deadline MUST fail open (ExecAllow) to prevent OS freeze.
	v2 := evaluateWithDeadline(evs[1], 25*time.Millisecond, func(ExecEvent) ExecVerdict {
		time.Sleep(150 * time.Millisecond)
		return ExecDeny
	}, &failOpen)
	if v2 != ExecAllow || failOpen.Load() != 1 {
		t.Fatalf("expected fail-open ExecAllow on timeout, got v=%v failOpen=%d", v2, failOpen.Load())
	}

	// Unprivileged callers must get ErrUnsupported cleanly rather than panicking.
	if os.Geteuid() != 0 {
		_, err := OpenExecGuard([]string{"/"}, time.Second, func(ExecEvent) ExecVerdict { return ExecAllow })
		if !errors.Is(err, ErrUnsupported) {
			t.Fatalf("expected ErrUnsupported for non-root fanotify, got %v", err)
		}
	}
}
