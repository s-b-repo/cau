//go:build linux

package procscan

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
)

// Linux proc_connector (NETLINK_CONNECTOR) protocol constants (linux/cn_proc.h).
const (
	netlinkConnector  = 11
	cnIdxProc         = 1
	cnValProc         = 1
	procCNMcastListen = 1
	procCNMcastIgnore = 2
	procEventNone     = 0x00000000
	procEventFork     = 0x00000001
	procEventExec     = 0x00000002
	procSubscribeSeq  = 1
	procSubscribeAck  = 0x43415501
	procAckTimeout    = 500 * time.Millisecond
)

// ErrNetlinkUnavailable reports that the Linux process-exec netlink connector
// cannot be opened (e.g. non-root, missing CAP_NET_ADMIN, or non-Linux OS).
var ErrNetlinkUnavailable = errors.New("procscan: netlink process connector unavailable")

// ExecNotification represents a real-time kernel execve() event captured via
// Linux NETLINK_CONNECTOR (CN_IDX_PROC / PROC_EVENT_EXEC), catching short-lived
// (<50ms) binaries that exit between /proc polling sweeps.
type ExecNotification struct {
	PID         int32
	TGID        int32
	TimestampNS uint64
}

// NetlinkExecMonitor streams live kernel exec events over AF_NETLINK.
type NetlinkExecMonitor struct {
	fd      int
	events  chan ExecNotification
	stopCh  chan struct{}
	closed  atomic.Bool
	dropped atomic.Uint64
	wg      sync.WaitGroup
}

// OpenNetlinkExecMonitor opens a NETLINK_CONNECTOR socket subscribed to
// CN_IDX_PROC and starts streaming PROC_EVENT_EXEC notifications.
func OpenNetlinkExecMonitor(bufSize int) (*NetlinkExecMonitor, error) {
	if bufSize <= 0 {
		bufSize = 1024
	}
	fd, err := syscall.Socket(syscall.AF_NETLINK, syscall.SOCK_DGRAM|syscall.SOCK_CLOEXEC, netlinkConnector)
	if err != nil {
		return nil, fmt.Errorf("%w: socket: %v", ErrNetlinkUnavailable, err)
	}
	sa := &syscall.SockaddrNetlink{
		Family: syscall.AF_NETLINK,
		Pid:    uint32(os.Getpid()),
		Groups: cnIdxProc,
	}
	if err := syscall.Bind(fd, sa); err != nil {
		if cerr := syscall.Close(fd); cerr != nil {
			return nil, fmt.Errorf("%w: bind: %v (close: %v)", ErrNetlinkUnavailable, err, cerr)
		}
		return nil, fmt.Errorf("%w: bind: %v", ErrNetlinkUnavailable, err)
	}
	tv := syscall.Timeval{Sec: 0, Usec: 200_000}
	if err := syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &tv); err != nil {
		if cerr := syscall.Close(fd); cerr != nil {
			return nil, fmt.Errorf("%w: rcvtimeo: %v (close: %v)", ErrNetlinkUnavailable, err, cerr)
		}
		return nil, fmt.Errorf("%w: rcvtimeo: %v", ErrNetlinkUnavailable, err)
	}
	// Send PROC_CN_MCAST_LISTEN and wait for the kernel's PROC_EVENT_NONE ack:
	// on Linux, socket() and bind() succeed unprivileged, and cn_proc reports
	// EPERM in the reply ack rather than from bind() or sendto().
	sub := buildProcConnectorSubscribeMsg(uint32(os.Getpid()), procCNMcastListen)
	if err := syscall.Sendto(fd, sub, 0, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK}); err != nil {
		if cerr := syscall.Close(fd); cerr != nil {
			return nil, fmt.Errorf("%w: subscribe: %v (close: %v)", ErrNetlinkUnavailable, err, cerr)
		}
		return nil, fmt.Errorf("%w: subscribe: %v", ErrNetlinkUnavailable, err)
	}
	if err := waitProcConnectorAck(fd, procSubscribeAck+1, procAckTimeout); err != nil {
		if cerr := syscall.Close(fd); cerr != nil {
			return nil, fmt.Errorf("%w: %v (close: %v)", ErrNetlinkUnavailable, err, cerr)
		}
		return nil, fmt.Errorf("%w: %v", ErrNetlinkUnavailable, err)
	}

	m := &NetlinkExecMonitor{
		fd:     fd,
		events: make(chan ExecNotification, bufSize),
		stopCh: make(chan struct{}),
	}
	m.wg.Add(1)
	go m.loop()
	return m, nil
}

// Events returns the channel of real-time kernel exec notifications.
func (m *NetlinkExecMonitor) Events() <-chan ExecNotification { return m.events }

// Dropped reports how many notifications were dropped under backpressure.
func (m *NetlinkExecMonitor) Dropped() uint64 { return m.dropped.Load() }

// Close unsubscribes and closes the netlink socket cleanly after the reader
// goroutine exits, eliminating concurrent close/recv fd-reuse races.
func (m *NetlinkExecMonitor) Close() error {
	if !m.closed.CompareAndSwap(false, true) {
		return nil
	}
	close(m.stopCh)
	m.wg.Wait()
	unsub := buildProcConnectorSubscribeMsg(uint32(os.Getpid()), procCNMcastIgnore)
	_ = syscall.Sendto(m.fd, unsub, 0, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK})
	err := syscall.Close(m.fd)
	close(m.events)
	return err
}

func (m *NetlinkExecMonitor) loop() {
	defer m.wg.Done()
	var buf [4096]byte
	for {
		select {
		case <-m.stopCh:
			return
		default:
		}
		n, _, err := syscall.Recvfrom(m.fd, buf[:], 0)
		if err != nil {
			if err == syscall.ENOBUFS {
				m.dropped.Add(1)
				continue
			}
			if err == syscall.EAGAIN || err == syscall.EWOULDBLOCK || err == syscall.EINTR {
				continue
			}
			return
		}
		if n <= 0 {
			continue
		}
		for _, ev := range ParseProcConnectorMsg(buf[:n]) {
			select {
			case m.events <- ev:
			default:
				m.dropped.Add(1)
			}
		}
	}
}

// buildProcConnectorSubscribeMsg constructs nlmsghdr(16) + cn_msg(20) + op(4) = 40 bytes.
func buildProcConnectorSubscribeMsg(pid, op uint32) []byte {
	var msg [40]byte
	binary.LittleEndian.PutUint32(msg[0:4], 40) // nlmsg_len
	binary.LittleEndian.PutUint16(msg[4:6], syscall.NLMSG_DONE)
	binary.LittleEndian.PutUint32(msg[12:16], pid)              // nlmsg_pid
	binary.LittleEndian.PutUint32(msg[16:20], cnIdxProc)        // cn_msg.id.idx
	binary.LittleEndian.PutUint32(msg[20:24], cnValProc)        // cn_msg.id.val
	binary.LittleEndian.PutUint32(msg[24:28], procSubscribeSeq) // cn_msg.seq
	binary.LittleEndian.PutUint32(msg[28:32], procSubscribeAck) // cn_msg.ack
	binary.LittleEndian.PutUint16(msg[32:34], 4)                // cn_msg.len
	binary.LittleEndian.PutUint32(msg[36:40], op)               // PROC_CN_MCAST_LISTEN / IGNORE
	return msg[:]
}

func waitProcConnectorAck(fd int, wantAck uint32, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	var buf [4096]byte
	for time.Now().Before(deadline) {
		n, _, err := syscall.Recvfrom(fd, buf[:], 0)
		if err != nil {
			if errors.Is(err, syscall.EINTR) || errors.Is(err, syscall.ENOBUFS) {
				continue
			}
			if errors.Is(err, syscall.EAGAIN) || errors.Is(err, syscall.EWOULDBLOCK) {
				continue
			}
			return fmt.Errorf("subscribe ack recv: %w", err)
		}
		if n <= 0 {
			continue
		}
		ackErr, found := parseProcConnectorAck(buf[:n], wantAck)
		if !found {
			continue
		}
		if ackErr != 0 {
			if ackErr < 0 {
				ackErr = -ackErr
			}
			return fmt.Errorf("subscribe rejected: %w (errno %d)", syscall.Errno(ackErr), ackErr)
		}
		return nil
	}
	return errors.New("subscribe ack timed out")
}

// parseProcConnectorAck scans netlink frames for either NLMSG_ERROR or the
// cn_proc PROC_EVENT_NONE reply matching wantAck.
func parseProcConnectorAck(buf []byte, wantAck uint32) (ackErr int32, found bool) {
	const minAckFrame = 16 + 20 + 20
	for pos := 0; pos+16 <= len(buf); {
		nlLenU32 := binary.LittleEndian.Uint32(buf[pos : pos+4])
		nlType := binary.LittleEndian.Uint16(buf[pos+4 : pos+6])
		if nlLenU32 < 16 || uint64(nlLenU32) > uint64(len(buf)-pos) || nlLenU32 > math.MaxInt32 {
			break
		}
		nlLen := int(nlLenU32) // audit:ok bounded to [16, min(len(buf)-pos, MaxInt32)] above
		if nlType == syscall.NLMSG_ERROR && nlLen >= 20 {
			e := int32(binary.LittleEndian.Uint32(buf[pos+16 : pos+20]))
			return e, true
		}
		if nlType != syscall.NLMSG_NOOP && nlLen >= minAckFrame {
			cn := buf[pos+16 : pos+nlLen]
			idx := binary.LittleEndian.Uint32(cn[0:4])
			val := binary.LittleEndian.Uint32(cn[4:8])
			ack := binary.LittleEndian.Uint32(cn[12:16])
			cnLen := binary.LittleEndian.Uint16(cn[16:18])
			// Linux cn_proc_ack uses the kernel's monotonic per-CPU sequence
			// counter in cn_msg.seq and echoes rcvd_ack+1 in cn_msg.ack.
			if idx == cnIdxProc && val == cnValProc && ack == wantAck && cnLen >= 20 && len(cn) >= 20+20 {
				pe := cn[20:]
				what := binary.LittleEndian.Uint32(pe[0:4])
				if what == procEventNone {
					return int32(binary.LittleEndian.Uint32(pe[16:20])), true
				}
			}
		}
		aligned := (nlLen + 3) &^ 3
		if aligned <= 0 {
			break
		}
		pos += aligned
	}
	return 0, false
}

// ParseProcConnectorMsg decodes one or more netlink messages carrying Linux
// cn_msg + proc_event payloads and extracts PROC_EVENT_EXEC notifications.
//
// Layout (little-endian Linux):
//
//	nlmsghdr:   16 bytes (len u32, type u16, flags u16, seq u32, pid u32)
//	cn_msg:     20 bytes (idx u32, val u32, seq u32, ack u32, len u16, flags u16)
//	proc_event: 16 bytes header (what u32, cpu u32, timestamp_ns u64)
//	  exec_proc_event: 8 bytes (process_pid s32, process_tgid s32)
func ParseProcConnectorMsg(buf []byte) []ExecNotification {
	const minExecFrame = 16 + 20 + 16 + 8
	var out []ExecNotification
	for pos := 0; pos+16 <= len(buf); {
		nlLenU32 := binary.LittleEndian.Uint32(buf[pos : pos+4])
		nlType := binary.LittleEndian.Uint16(buf[pos+4 : pos+6])
		if nlLenU32 < 16 || uint64(nlLenU32) > uint64(len(buf)-pos) || nlLenU32 > math.MaxInt32 {
			break
		}
		nlLen := int(nlLenU32) // audit:ok bounded to [16, min(len(buf)-pos, MaxInt32)] above
		if nlType != syscall.NLMSG_ERROR && nlType != syscall.NLMSG_NOOP && nlLen >= minExecFrame {
			cn := buf[pos+16 : pos+nlLen]
			idx := binary.LittleEndian.Uint32(cn[0:4])
			val := binary.LittleEndian.Uint32(cn[4:8])
			cnLen := binary.LittleEndian.Uint16(cn[16:18])
			if idx == cnIdxProc && val == cnValProc && cnLen >= 24 && len(cn) >= 20+24 {
				pe := cn[20:]
				what := binary.LittleEndian.Uint32(pe[0:4])
				if what == procEventExec {
					ts := binary.LittleEndian.Uint64(pe[8:16])
					pid := int32(binary.LittleEndian.Uint32(pe[16:20]))
					tgid := int32(binary.LittleEndian.Uint32(pe[20:24]))
					if pid > 0 {
						out = append(out, ExecNotification{
							PID:         pid,
							TGID:        tgid,
							TimestampNS: ts,
						})
					}
				}
			}
		}
		// Netlink messages are 4-byte aligned.
		aligned := (nlLen + 3) &^ 3
		if aligned <= 0 {
			break
		}
		pos += aligned
	}
	return out
}
