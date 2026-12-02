//go:build linux && !android

package netscan

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"runtime"
	"strconv"
	"syscall"
	"time"
)

const (
	capturePrefixLimit = 192
	socketLockFilter   = 44 // Linux SO_LOCK_FILTER
)

// The locked filter keeps a short prefix of TCP and ICMP, including tagged
// Ethernet frames or IPv6 extension-header chains that need userspace decoding.
var packetSocketFilter = []syscall.SockFilter{
	{Code: syscall.BPF_LD | syscall.BPF_H | syscall.BPF_ABS, K: 12},             // Ethernet type
	{Code: syscall.BPF_JMP | syscall.BPF_JEQ | syscall.BPF_K, K: 0x0800, Jt: 4}, // IPv4
	{Code: syscall.BPF_JMP | syscall.BPF_JEQ | syscall.BPF_K, K: 0x86dd, Jt: 7}, // IPv6
	{Code: syscall.BPF_JMP | syscall.BPF_JEQ | syscall.BPF_K, K: 0x8100, Jt: 11},
	{Code: syscall.BPF_JMP | syscall.BPF_JEQ | syscall.BPF_K, K: 0x88a8, Jt: 10},
	{Code: syscall.BPF_RET | syscall.BPF_K},
	{Code: syscall.BPF_LD | syscall.BPF_B | syscall.BPF_ABS, K: 23}, // IPv4 protocol
	{Code: syscall.BPF_JMP | syscall.BPF_JEQ | syscall.BPF_K, K: ipTCP, Jt: 7},
	{Code: syscall.BPF_JMP | syscall.BPF_JEQ | syscall.BPF_K, K: ipICMP, Jt: 6},
	{Code: syscall.BPF_RET | syscall.BPF_K},
	{Code: syscall.BPF_LD | syscall.BPF_B | syscall.BPF_ABS, K: 20}, // IPv6 next header
	{Code: syscall.BPF_JMP | syscall.BPF_JEQ | syscall.BPF_K, K: ipUDP, Jt: 2},
	{Code: syscall.BPF_JMP | syscall.BPF_JEQ | syscall.BPF_K, K: 50, Jt: 1}, // ESP
	{Code: syscall.BPF_JMP | syscall.BPF_JA, K: 1},
	{Code: syscall.BPF_RET | syscall.BPF_K},
	{Code: syscall.BPF_RET | syscall.BPF_K, K: capturePrefixLimit},
}

func openPacketSocket(name string) (int, string, error) {
	index := 0
	if name != "any" {
		iface, err := net.InterfaceByName(name)
		if err != nil {
			return -1, "", err
		}
		if len(iface.HardwareAddr) != 6 || iface.Flags&net.FlagLoopback != 0 {
			return -1, "", fmt.Errorf("interface %q has no supported Ethernet framing", name)
		}
		index = iface.Index
	}
	// A zero socket protocol receives nothing until bind supplies ETH_P_ALL.
	fd, err := syscall.Socket(syscall.AF_PACKET, syscall.SOCK_RAW|syscall.SOCK_NONBLOCK|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		return -1, "", fmt.Errorf("opening Linux AF_PACKET (requires CAP_NET_RAW): %w", err)
	}
	ok := false
	defer func() {
		if !ok {
			_ = syscall.Close(fd)
		}
	}()
	if err := syscall.AttachLsf(fd, packetSocketFilter); err != nil {
		return -1, "", fmt.Errorf("attaching packet socket filter: %w", err)
	}
	if err := syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, socketLockFilter, 1); err != nil {
		return -1, "", fmt.Errorf("locking packet socket filter: %w", err)
	}
	if err := syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_RCVBUF, 1<<20); err != nil {
		return -1, "", fmt.Errorf("sizing packet receive buffer: %w", err)
	}
	var stat syscall.Stat_t
	if err := syscall.Fstat(fd, &stat); err != nil {
		return -1, "", fmt.Errorf("identifying packet socket: %w", err)
	}
	protocol := binary.NativeEndian.Uint16([]byte{0, syscall.ETH_P_ALL})
	if err := syscall.Bind(fd, &syscall.SockaddrLinklayer{Ifindex: index, Protocol: protocol}); err != nil {
		return -1, "", fmt.Errorf("binding packet socket to %q: %w", name, err)
	}
	ok = true
	return fd, strconv.FormatUint(uint64(stat.Ino), 10), nil
}

type packetWaiter interface {
	wait() (bool, error)
	close()
}

type packetEpoll struct {
	fd int
}

func openPacketEpoll(socket int) (*packetEpoll, error) {
	fd, err := syscall.EpollCreate1(syscall.EPOLL_CLOEXEC)
	if err != nil {
		return nil, err
	}
	event := &syscall.EpollEvent{Events: syscall.EPOLLIN, Fd: int32(socket)}
	if err := syscall.EpollCtl(fd, syscall.EPOLL_CTL_ADD, socket, event); err != nil {
		_ = syscall.Close(fd)
		return nil, err
	}
	return &packetEpoll{fd}, nil
}

func (e *packetEpoll) wait() (bool, error) {
	var events [1]syscall.EpollEvent
	n, err := syscall.EpollWait(e.fd, events[:], 200)
	if err == syscall.EINTR {
		return false, nil
	}
	if n > 0 && events[0].Events&syscall.EPOLLIN == 0 {
		return false, errors.New("packet socket lost readiness")
	}
	return n > 0, err
}

func (e *packetEpoll) close() { _ = syscall.Close(e.fd) }

func (s *PacketSensor) start(ctx context.Context, name string) {
	fd, inode, err := openPacketSocket(name)
	if err != nil {
		s.status.Error = err.Error()
		close(s.done)
		return
	}
	s.inode = inode
	s.analytics = newPacketAnalytics()
	// Keep setup, submission and waiting on the same kernel task. io_uring
	// poll completion can queue task work on the thread that submitted it.
	started := make(chan struct{})
	go func() {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		defer close(s.done)
		defer syscall.Close(fd)
		s.runCapture(ctx, fd, started)
	}()
	<-started
}

func (s *PacketSensor) runCapture(ctx context.Context, fd int, started chan<- struct{}) {
	waiter, err := openPacketUring(fd)
	if err == nil {
		s.status.Backend = "io_uring"
	} else {
		s.status.Fallback = err.Error()
		waiter, err = openPacketEpoll(fd)
		if err != nil {
			s.status.Error = fmt.Sprintf("opening packet epoll: %v", err)
			close(started)
			return
		}
		s.status.Backend = "epoll"
	}
	defer func() {
		if waiter != nil {
			waiter.close()
		}
	}()
	s.status.State = "active"
	close(started)

	var buffer [capturePrefixLimit]byte
	var batch [64]packetMetadata
	var lastStats time.Time
	for ctx.Err() == nil {
		ready, err := waiter.wait()
		if err != nil {
			s.mu.Lock()
			if s.status.Backend == "io_uring" {
				waiter.close()
				s.status.Fallback = err.Error()
				var epoll *packetEpoll
				epoll, err = openPacketEpoll(fd)
				if err == nil {
					waiter = epoll
					s.status.Backend = "epoll"
					s.mu.Unlock()
					continue
				}
				waiter = nil
			}
			s.status.State, s.status.Error = "unavailable", err.Error()
			s.mu.Unlock()
			return
		}
		n := 0
		if ready {
			n, err = readPacketBatch(fd, buffer[:], batch[:])
			clear(buffer[:])
		}
		now := time.Now()
		s.mu.Lock()
		for _, m := range batch[:n] {
			s.analytics.observe(m, now)
		}
		s.status.Observed += uint64(n)
		s.analytics.sweep(now)
		if now.Sub(lastStats) >= time.Second {
			drops, statsErr := readPacketDrops(fd)
			if statsErr != nil {
				s.status.Error = fmt.Sprintf("reading AF_PACKET loss counters: %v", statsErr)
			}
			s.status.KernelDrops += uint64(drops)
			lastStats = now
		}
		if err != nil {
			s.status.State, s.status.Error = "unavailable", fmt.Sprintf("reading AF_PACKET: %v", err)
		}
		s.mu.Unlock()
		if err != nil {
			return
		}
	}
}

func readPacketBatch(fd int, buffer []byte, batch []packetMetadata) (int, error) {
	n := 0
	for range len(batch) {
		size, addr, err := syscall.Recvfrom(fd, buffer, syscall.MSG_DONTWAIT)
		if err == syscall.EAGAIN || err == syscall.EINTR {
			break
		}
		if err != nil {
			return n, err
		}
		link, ok := addr.(*syscall.SockaddrLinklayer)
		if !ok || link.Hatype != syscall.ARPHRD_ETHER ||
			(link.Pkttype != syscall.PACKET_HOST && link.Pkttype != syscall.PACKET_OUTGOING) {
			continue
		}
		if m, ok := decodePacket(buffer[:size], link.Pkttype == syscall.PACKET_OUTGOING, link.Ifindex); ok {
			batch[n] = m
			n++
		}
	}
	return n, nil
}
