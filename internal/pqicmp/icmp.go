package pqicmp

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"time"
)

const (
	icmpv4EchoReply   = 0
	icmpv4EchoRequest = 8
	icmpv6EchoRequest = 128
	icmpv6EchoReply   = 129
	icmpHeaderLen     = 8

	// DefaultChannels is 4, matching the 4-packet QUIC-FEC stripe (3 data +
	// 1 parity): each shard of a stripe rides its own ICMP channel so an
	// entire channel outage still yields 100% lossless recovery.
	DefaultChannels = 4
	MaxChannels     = 16

	// DefaultBaseICMPID is the default base ICMP Echo Identifier. Channel i
	// uses (BaseICMPID + i) so receivers and firewalls can distinguish channels.
	DefaultBaseICMPID uint16 = 0xCA00
)

// PacketTransport abstracts raw ICMP Echo sockets so production runs on real
// IPv4/IPv6 ICMP while unit/integration tests and non-root labs can run over
// UDP or in-memory lossy channels.
type PacketTransport interface {
	SendEcho(ctx context.Context, target string, icmpID, seq uint16, payload []byte) error
	RecvEcho(ctx context.Context) (from string, icmpID, seq uint16, payload []byte, err error)
	Close() error
}

// MarshalICMPEcho builds a valid RFC 792 (IPv4) or RFC 4443 (IPv6) ICMP Echo
// packet with a computed RFC 1071 one's-complement checksum.
func MarshalICMPEcho(ipv6 bool, isReply bool, id, seq uint16, payload []byte) []byte {
	msg := make([]byte, icmpHeaderLen+len(payload))
	switch {
	case ipv6 && isReply:
		msg[0] = icmpv6EchoReply
	case ipv6:
		msg[0] = icmpv6EchoRequest
	case isReply:
		msg[0] = icmpv4EchoReply
	default:
		msg[0] = icmpv4EchoRequest
	}
	msg[1] = 0 // code
	binary.BigEndian.PutUint16(msg[4:6], id)
	binary.BigEndian.PutUint16(msg[6:8], seq)
	copy(msg[icmpHeaderLen:], payload)
	if !ipv6 {
		binary.BigEndian.PutUint16(msg[2:4], icmpChecksum(msg))
	}
	return msg
}

// ParseICMPEcho parses an ICMPv4 or ICMPv6 Echo packet and verifies the
// IPv4 checksum when ipv6 is false.
func ParseICMPEcho(ipv6 bool, raw []byte) (isReply bool, id, seq uint16, payload []byte, err error) {
	if len(raw) < icmpHeaderLen {
		return false, 0, 0, nil, ErrBadPacket
	}
	typ := raw[0]
	if ipv6 {
		if typ != icmpv6EchoRequest && typ != icmpv6EchoReply {
			return false, 0, 0, nil, ErrBadPacket
		}
		isReply = typ == icmpv6EchoReply
	} else {
		if typ != icmpv4EchoRequest && typ != icmpv4EchoReply {
			return false, 0, 0, nil, ErrBadPacket
		}
		if icmpChecksum(raw) != 0 {
			return false, 0, 0, nil, ErrBadCRC
		}
		isReply = typ == icmpv4EchoReply
	}
	id = binary.BigEndian.Uint16(raw[4:6])
	seq = binary.BigEndian.Uint16(raw[6:8])
	return isReply, id, seq, raw[icmpHeaderLen:], nil
}

// icmpChecksum computes the RFC 1071 16-bit one's-complement checksum.
func icmpChecksum(b []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(b); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(b[i : i+2]))
	}
	if len(b)%2 == 1 {
		sum += uint32(b[len(b)-1]) << 8
	}
	for sum>>16 != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}

// RawICMPTransport sends and receives real ICMPv4 or ICMPv6 Echo packets.
type RawICMPTransport struct {
	conn net.PacketConn
	ipv6 bool
	mu   sync.Mutex
}

// OpenRawICMP opens a real ICMP packet socket ("ip4:icmp" or "ip6:ipv6-icmp").
// Requires root / CAP_NET_RAW (Linux/macOS/Android) or Administrator (Windows).
func OpenRawICMP(listenAddr string, ipv6 bool) (*RawICMPTransport, error) {
	network := "ip4:icmp"
	if ipv6 {
		network = "ip6:ipv6-icmp"
	}
	if listenAddr == "" {
		if ipv6 {
			listenAddr = "::"
		} else {
			listenAddr = "0.0.0.0"
		}
	}
	conn, err := net.ListenPacket(network, listenAddr)
	if err != nil {
		return nil, fmt.Errorf("pqicmp: open %s on %s: %w", network, listenAddr, err)
	}
	return &RawICMPTransport{conn: conn, ipv6: ipv6}, nil
}

func (t *RawICMPTransport) SendEcho(ctx context.Context, target string, icmpID, seq uint16, payload []byte) error {
	host := stripPort(target)
	network := "ip4"
	if t.ipv6 {
		network = "ip6"
	}
	dst, err := net.ResolveIPAddr(network, host)
	if err != nil {
		return fmt.Errorf("pqicmp: resolve %s: %w", target, err)
	}
	frame := MarshalICMPEcho(t.ipv6, false, icmpID, seq, payload)
	t.mu.Lock()
	defer t.mu.Unlock()
	dl := time.Now().Add(5 * time.Second)
	if ctxDL, ok := ctx.Deadline(); ok {
		dl = ctxDL
	}
	if err := t.conn.SetWriteDeadline(dl); err != nil {
		return err
	}
	_, err = t.conn.WriteTo(frame, dst)
	return err
}

func (t *RawICMPTransport) RecvEcho(ctx context.Context) (string, uint16, uint16, []byte, error) {
	buf := make([]byte, 4096)
	for {
		if ctx.Err() != nil {
			return "", 0, 0, nil, ctx.Err()
		}
		if err := t.conn.SetReadDeadline(time.Now().Add(250 * time.Millisecond)); err != nil {
			return "", 0, 0, nil, err
		}
		n, addr, err := t.conn.ReadFrom(buf)
		if err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				continue
			}
			return "", 0, 0, nil, err
		}
		_, id, seq, payload, perr := ParseICMPEcho(t.ipv6, buf[:n])
		if perr != nil {
			continue
		}
		cp := append([]byte(nil), payload...)
		return addr.String(), id, seq, cp, nil
	}
}

func (t *RawICMPTransport) Close() error {
	return t.conn.Close()
}

// UDPICMPTransport encapsulates the exact same RFC 792 ICMP Echo + QUIC-FEC +
// ML-KEM-1024 frames over UDP datagrams for unprivileged environments, labs,
// and NAT-traversing relays where raw ICMP sockets are unavailable.
type UDPICMPTransport struct {
	conn net.PacketConn
	mu   sync.Mutex
}

// OpenUDPICMP opens a UDP-encapsulated ICMP carrier socket.
func OpenUDPICMP(listenAddr string) (*UDPICMPTransport, error) {
	if listenAddr == "" {
		listenAddr = "127.0.0.1:0"
	}
	conn, err := net.ListenPacket("udp", listenAddr)
	if err != nil {
		return nil, fmt.Errorf("pqicmp: open udp carrier on %s: %w", listenAddr, err)
	}
	return &UDPICMPTransport{conn: conn}, nil
}

// Addr returns the local UDP address bound by the carrier.
func (t *UDPICMPTransport) Addr() net.Addr { return t.conn.LocalAddr() }

func (t *UDPICMPTransport) SendEcho(ctx context.Context, target string, icmpID, seq uint16, payload []byte) error {
	dst, err := net.ResolveUDPAddr("udp", target)
	if err != nil {
		return fmt.Errorf("pqicmp: resolve udp target %s: %w", target, err)
	}
	frame := MarshalICMPEcho(false, false, icmpID, seq, payload)
	t.mu.Lock()
	defer t.mu.Unlock()
	dl := time.Now().Add(5 * time.Second)
	if ctxDL, ok := ctx.Deadline(); ok {
		dl = ctxDL
	}
	if err := t.conn.SetWriteDeadline(dl); err != nil {
		return err
	}
	_, err = t.conn.WriteTo(frame, dst)
	return err
}

func (t *UDPICMPTransport) RecvEcho(ctx context.Context) (string, uint16, uint16, []byte, error) {
	buf := make([]byte, 4096)
	for {
		if ctx.Err() != nil {
			return "", 0, 0, nil, ctx.Err()
		}
		if err := t.conn.SetReadDeadline(time.Now().Add(250 * time.Millisecond)); err != nil {
			return "", 0, 0, nil, err
		}
		n, addr, err := t.conn.ReadFrom(buf)
		if err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				continue
			}
			return "", 0, 0, nil, err
		}
		_, id, seq, payload, perr := ParseICMPEcho(false, buf[:n])
		if perr != nil {
			continue
		}
		cp := append([]byte(nil), payload...)
		return addr.String(), id, seq, cp, nil
	}
}

func (t *UDPICMPTransport) Close() error {
	return t.conn.Close()
}

func stripPort(addr string) string {
	if host, _, err := net.SplitHostPort(addr); err == nil {
		return host
	}
	return strings.Trim(addr, "[]")
}
