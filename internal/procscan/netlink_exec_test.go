//go:build linux

package procscan

import (
	"encoding/binary"
	"errors"
	"os"
	"syscall"
	"testing"
)

func TestParseProcConnectorAck(t *testing.T) {
	makeAck := func(seq, ack, what, ackErr uint32) []byte {
		var b [56]byte
		binary.LittleEndian.PutUint32(b[0:4], 56)
		binary.LittleEndian.PutUint16(b[4:6], syscall.NLMSG_DONE)
		binary.LittleEndian.PutUint32(b[16:20], cnIdxProc)
		binary.LittleEndian.PutUint32(b[20:24], cnValProc)
		binary.LittleEndian.PutUint32(b[24:28], seq)
		binary.LittleEndian.PutUint32(b[28:32], ack)
		binary.LittleEndian.PutUint16(b[32:34], 20)
		binary.LittleEndian.PutUint32(b[36:40], what)
		binary.LittleEndian.PutUint32(b[52:56], ackErr)
		return b[:]
	}
	if errCode, ok := parseProcConnectorAck(makeAck(16225, 0x43415502, procEventNone, 0), 0x43415502); !ok || errCode != 0 {
		t.Fatalf("expected success ack (0, true), got (%d, %v)", errCode, ok)
	}
	if errCode, ok := parseProcConnectorAck(makeAck(16226, 0x43415502, procEventNone, uint32(syscall.EPERM)), 0x43415502); !ok || errCode != int32(syscall.EPERM) {
		t.Fatalf("expected EPERM ack (%d, true), got (%d, %v)", syscall.EPERM, errCode, ok)
	}
	if _, ok := parseProcConnectorAck(makeAck(16227, 99, procEventNone, 0), 0x43415502); ok {
		t.Fatal("mismatched ack must be ignored")
	}
	if _, ok := parseProcConnectorAck(makeAck(16228, 0x43415502, procEventExec, 0), 0x43415502); ok {
		t.Fatal("PROC_EVENT_EXEC must not be treated as subscribe ack")
	}
	var nlErr [20]byte
	binary.LittleEndian.PutUint32(nlErr[0:4], 20)
	binary.LittleEndian.PutUint16(nlErr[4:6], syscall.NLMSG_ERROR)
	e := -int32(syscall.EPERM)
	binary.LittleEndian.PutUint32(nlErr[16:20], uint32(e))
	if errCode, ok := parseProcConnectorAck(nlErr[:], 0x43415502); !ok || errCode != e {
		t.Fatalf("expected NLMSG_ERROR (%d, true), got (%d, %v)", e, errCode, ok)
	}
}

func TestParseProcConnectorExecMsg(t *testing.T) {
	// Frame 1: PROC_EVENT_EXEC for pid=4242, tgid=4242
	// Frame 2: PROC_EVENT_FORK (must be ignored by exec stream)
	var buf [120]byte
	// nlmsghdr (16) + cn_msg (20) + proc_event (24) = 60 bytes each
	writeFrame := func(dst []byte, what uint32, ts uint64, pid, tgid int32) {
		binary.LittleEndian.PutUint32(dst[0:4], 60)
		binary.LittleEndian.PutUint32(dst[16:20], cnIdxProc)
		binary.LittleEndian.PutUint32(dst[20:24], cnValProc)
		binary.LittleEndian.PutUint16(dst[32:34], 24)
		binary.LittleEndian.PutUint32(dst[36:40], what)
		binary.LittleEndian.PutUint64(dst[44:52], ts)
		binary.LittleEndian.PutUint32(dst[52:56], uint32(pid))
		binary.LittleEndian.PutUint32(dst[56:60], uint32(tgid))
	}
	writeFrame(buf[0:60], procEventExec, 987654321, 4242, 4242)
	writeFrame(buf[60:120], procEventFork, 987654999, 5555, 5555)

	evs := ParseProcConnectorMsg(buf[:])
	if len(evs) != 1 {
		t.Fatalf("parsed %d exec events, want 1", len(evs))
	}
	if evs[0].PID != 4242 || evs[0].TGID != 4242 || evs[0].TimestampNS != 987654321 {
		t.Fatalf("unexpected exec event: %+v", evs[0])
	}

	if os.Geteuid() != 0 {
		m, err := OpenNetlinkExecMonitor(16)
		if err != nil {
			if !errors.Is(err, ErrNetlinkUnavailable) {
				t.Fatalf("expected ErrNetlinkUnavailable when non-root open fails, got %v", err)
			}
		} else {
			if m == nil {
				t.Fatal("OpenNetlinkExecMonitor returned nil monitor and nil error")
			}
			_ = m.Close()
			t.Log("kernel acknowledged unprivileged NETLINK_CONNECTOR PROC_CN_MCAST_LISTEN (ack.err=0)")
		}
	}
}
