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
	capturePrefixLimit = 512
	socketLockFilter   = 44    // Linux SO_LOCK_FILTER
	arphrdNone         = 65534 // Linux ARPHRD_NONE (WireGuard, TUN L3 tunnels)
	arphrdRawIP        = 519   // Linux ARPHRD_RAWIP (cellular / raw IP tunnels)
)

// The locked filter keeps a bounded prefix (512 B) of IPv4 TCP/UDP/ICMP,
// IPv6 TCP/UDP/ICMPv6/extension headers, ARP (0x0806), and VLAN-tagged frames
// for wire-level NDR metadata (scans, floods, DNS tunneling, TLS ClientHello
// SNI/DoH, ICMP tunneling, ARP spoofing, volumetric exfil).
var packetSocketFilter = []syscall.SockFilter{
	{Code: syscall.BPF_LD | syscall.BPF_H | syscall.BPF_ABS, K: 12},                   // 0: Ethernet type
	{Code: syscall.BPF_JMP | syscall.BPF_JEQ | syscall.BPF_K, K: 0x0800, Jt: 5},       // 1: IPv4 -> 7
	{Code: syscall.BPF_JMP | syscall.BPF_JEQ | syscall.BPF_K, K: 0x86dd, Jt: 14},      // 2: IPv6 -> 17
	{Code: syscall.BPF_JMP | syscall.BPF_JEQ | syscall.BPF_K, K: 0x0806, Jt: 17},      // 3: ARP  -> 21
	{Code: syscall.BPF_JMP | syscall.BPF_JEQ | syscall.BPF_K, K: 0x8100, Jt: 16},      // 4: 802.1Q -> 21
	{Code: syscall.BPF_JMP | syscall.BPF_JEQ | syscall.BPF_K, K: 0x88a8, Jt: 15},      // 5: 802.1ad -> 21
	{Code: syscall.BPF_RET | syscall.BPF_K},                                           // 6: drop
	{Code: syscall.BPF_LD | syscall.BPF_B | syscall.BPF_ABS, K: 23},                   // 7: IPv4 proto
	{Code: syscall.BPF_JMP | syscall.BPF_JEQ | syscall.BPF_K, K: ipTCP, Jt: 12},       // 8: TCP -> 21
	{Code: syscall.BPF_JMP | syscall.BPF_JEQ | syscall.BPF_K, K: ipICMP, Jt: 11},      // 9: ICMP -> 21
	{Code: syscall.BPF_JMP | syscall.BPF_JEQ | syscall.BPF_K, K: ipUDP, Jt: 0, Jf: 5}, // 10: UDP -> 11 else 16
	{Code: syscall.BPF_LDX | syscall.BPF_B | syscall.BPF_MSH, K: 14},                  // 11: X = IPv4 IHL*4
	{Code: syscall.BPF_LD | syscall.BPF_H | syscall.BPF_IND, K: 14},                   // 12: UDP src port
	{Code: syscall.BPF_JMP | syscall.BPF_JEQ | syscall.BPF_K, K: 53, Jt: 7},           // 13: DNS resp -> 21
	{Code: syscall.BPF_LD | syscall.BPF_H | syscall.BPF_IND, K: 16},                   // 14: UDP dst port
	{Code: syscall.BPF_JMP | syscall.BPF_JEQ | syscall.BPF_K, K: 53, Jt: 5},           // 15: DNS query -> 21
	{Code: syscall.BPF_RET | syscall.BPF_K},                                           // 16: drop non-DNS UDP
	{Code: syscall.BPF_LD | syscall.BPF_B | syscall.BPF_ABS, K: 20},                   // 17: IPv6 next header
	{Code: syscall.BPF_JMP | syscall.BPF_JEQ | syscall.BPF_K, K: 50, Jt: 1},           // 18: ESP -> 20 (drop)
	{Code: syscall.BPF_JMP | syscall.BPF_JA, K: 1},                                    // 19: -> 21
	{Code: syscall.BPF_RET | syscall.BPF_K},                                           // 20: drop
	{Code: syscall.BPF_RET | syscall.BPF_K, K: capturePrefixLimit},                    // 21: accept prefix
}

func openPacketSocket(name string) (int, string, error) {
	index := 0
	isL3Tunnel := false
	if name != "any" {
		iface, err := net.InterfaceByName(name)
		if err != nil {
			return -1, "", err
		}
		if iface.Flags&net.FlagLoopback != 0 {
			return -1, "", fmt.Errorf("interface %q is loopback", name)
		}
		if len(iface.HardwareAddr) != 6 {
			if iface.Flags&net.FlagPointToPoint != 0 {
				isL3Tunnel = true
			} else {
				return -1, "", fmt.Errorf("interface %q has no supported Ethernet or L3 tunnel framing", name)
			}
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
	// Do not attach the Ethernet-offset BPF program to "any" (which mixes
	// Ethernet and L3 TUN/WireGuard frames) or to L3 point-to-point tunnels.
	if !isL3Tunnel && name != "any" {
		if err := syscall.AttachLsf(fd, packetSocketFilter); err != nil {
			return -1, "", fmt.Errorf("attaching packet socket filter: %w", err)
		}
		if err := syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, socketLockFilter, 1); err != nil {
			return -1, "", fmt.Errorf("locking packet socket filter: %w", err)
		}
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
		if !ok {
			continue
		}
		outbound := link.Pkttype == syscall.PACKET_OUTGOING
		switch link.Hatype {
		case syscall.ARPHRD_ETHER:
			if link.Pkttype != syscall.PACKET_HOST && !outbound && link.Pkttype != syscall.PACKET_BROADCAST {
				continue
			}
			// Broadcast frames are kept solely for wire-level ARP spoof detection.
			if link.Pkttype == syscall.PACKET_BROADCAST && (size < 14 || binary.BigEndian.Uint16(buffer[12:14]) != 0x0806) {
				continue
			}
			if m, ok := decodePacket(buffer[:size], outbound, link.Ifindex); ok {
				batch[n] = m
				n++
			}
		case arphrdNone, arphrdRawIP:
			if link.Pkttype != syscall.PACKET_HOST && !outbound {
				continue
			}
			if m, ok := decodeRawIPPacket(buffer[:size], outbound, link.Ifindex); ok {
				batch[n] = m
				n++
			}
		}
	}
	return n, nil
}
