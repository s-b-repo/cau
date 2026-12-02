package netscan

import (
	"encoding/binary"
	"net/netip"
	"testing"
	"time"
)

var packetTestSource = netip.MustParseAddr("192.0.2.10")
var packetTestHost = netip.MustParseAddr("198.51.100.11")

func packetTestTCP(port uint16, flags byte) packetMetadata {
	return packetMetadata{
		src: netip.AddrPortFrom(packetTestSource, 50000), dst: netip.AddrPortFrom(packetTestHost, port),
		interfaceIndex: 3, flags: flags, seq: 100, ack: 500,
	}
}

func packetTestReply(m packetMetadata, flags byte, seq, ack uint32) packetMetadata {
	return packetMetadata{src: m.dst, dst: m.src, interfaceIndex: m.interfaceIndex,
		outbound: !m.outbound, flags: flags, seq: seq, ack: ack}
}

func TestPacketScanTracksDistinctTargetsAndHandshakeState(t *testing.T) {
	now := time.Date(2026, 12, 1, 2, 3, 4, 0, time.UTC)
	for _, test := range []struct {
		name  string
		flags byte
		reset bool
		class string
	}{
		{"ACK with matching reset", tcpACK, true, "ack-scan"},
		{"ACK without visible response", tcpACK, false, "ack-scan"},
		{"failed SYN", tcpSYN, true, "syn-scan"},
		{"unanswered SYN", tcpSYN, false, "syn-scan"},
		{"FIN", tcpFIN, false, "stealth-scan"},
		{"NULL", 0, false, "stealth-scan"},
		{"Xmas", tcpFIN | tcpPSH | tcpURG, false, "stealth-scan"},
		{"conflicting flags", tcpSYN | tcpFIN, false, "stealth-scan"},
	} {
		t.Run(test.name, func(t *testing.T) {
			a := newPacketAnalytics()
			for i := range 20 {
				p := packetTestTCP(6000, test.flags)
				p.src = netip.AddrPortFrom(packetTestSource, 50000+uint16(i))
				a.observe(p, now)
			}
			a.sweep(now.Add(packetHandshakeGrace))
			if len(a.alerts) != 0 {
				t.Fatalf("repeated destination produced a scan: %+v", a.alerts)
			}

			for i := range packetScanTargets {
				p := packetTestTCP(6100+uint16(i), test.flags)
				p.src = netip.AddrPortFrom(packetTestSource, 50000+uint16(i))
				// Space observations across several minutes to exercise the
				// rolling window without using sleeps.
				at := now.Add(15*time.Second + time.Duration(i)*25*time.Second)
				a.observe(p, at)
				if test.reset {
					if p.flags == tcpACK {
						a.observe(packetTestReply(p, tcpRST, p.ack, 0), at)
					} else {
						a.observe(packetTestReply(p, tcpRST|tcpACK, 0, p.seq+1), at)
					}
				}
				a.sweep(at.Add(packetHandshakeGrace))
			}
			if len(a.alerts) != 1 || a.alerts[0].Class != "netscan.packet."+test.class ||
				!a.alerts[0].Advisory || a.alerts[0].Live || a.alerts[0].Definitive {
				t.Fatalf("want one advisory %s: %+v", test.class, a.alerts)
			}
		})
	}
}

func TestPacketCompletedConnectionsAndMidstreamACKsAreQuiet(t *testing.T) {
	a := newPacketAnalytics()
	now := time.Now()
	for i := range packetScanTargets + 2 {
		p := packetTestTCP(8000+uint16(i), tcpSYN)
		a.observe(p, now)
		a.observe(packetTestReply(p, tcpSYN|tcpACK, 500, p.seq+1), now)
		p.flags, p.seq, p.ack = tcpACK, p.seq+1, 501
		a.observe(p, now)
		p.flags = tcpFIN | tcpACK
		a.observe(p, now)
		a.observe(packetTestReply(p, tcpACK, 501, p.seq+1), now)
		p = packetTestTCP(9000+uint16(i), tcpACK)
		a.observe(p, now)
		a.observe(packetTestReply(p, tcpACK, p.ack, p.seq), now)
	}
	a.sweep(now.Add(packetHandshakeGrace))
	if len(a.alerts) != 0 {
		t.Fatalf("normal connections triggered advisories: %+v", a.alerts)
	}
}

func TestPacketHorizontalUDPAndExpiredScanWindow(t *testing.T) {
	a := newPacketAnalytics()
	now := time.Now()
	for i := range packetScanTargets {
		p := packetTestTCP(53, 0)
		p.udpReject = true
		p.dst = netip.AddrPortFrom(netip.AddrFrom4([4]byte{198, 51, 100, byte(30 + i)}), 53)
		a.observe(p, now)
	}
	if len(a.alerts) != 1 || a.alerts[0].Class != "netscan.packet.udp-scan" || a.alerts[0].Port != 53 {
		t.Fatalf("want a horizontal UDP advisory: %+v", a.alerts)
	}

	a = newPacketAnalytics()
	for i := range packetScanTargets + 1 {
		at := now.Add(time.Duration(i) * (packetScanWindow / 2))
		a.observe(packetTestTCP(500+uint16(i), tcpFIN), at)
		a.sweep(at)
	}
	if len(a.alerts) != 0 {
		t.Fatalf("expired destinations counted toward a scan: %+v", a.alerts)
	}
}

func TestPacketSYNFloodRequiresRepliesAndIncompleteHandshakes(t *testing.T) {
	a := newPacketAnalytics()
	now := time.Now()
	for i := range 2 * packetFloodThreshold {
		p := packetTestTCP(443, tcpSYN)
		p.src = netip.AddrPortFrom(packetTestSource, 51000+uint16(i))
		a.observe(p, now)
		a.observe(p, now)
		if i < packetFloodThreshold-1 {
			a.observe(packetTestReply(p, tcpSYN|tcpACK, 500, p.seq+1), now)
		}
	}
	a.sweep(now.Add(packetHandshakeGrace))
	if len(a.alerts) != 0 {
		t.Fatalf("duplicate or unanswered SYNs inflated the half-open count: %+v", a.alerts)
	}
	p := packetTestTCP(443, tcpSYN)
	p.src = netip.AddrPortFrom(packetTestSource, 60000)
	a.observe(p, now.Add(time.Second))
	a.observe(packetTestReply(p, tcpSYN|tcpACK, 700, p.seq+1), now.Add(time.Second))
	a.sweep(now.Add(packetHandshakeGrace + time.Second))
	if len(a.alerts) != 1 || a.alerts[0].Class != "netscan.packet.syn-flood" || a.alerts[0].Port != 443 {
		t.Fatalf("want one half-open flood advisory: %+v", a.alerts)
	}
	a.sweep(now.Add(packetHandshakeGrace + 2*time.Second))
	if len(a.alerts) != 1 {
		t.Fatalf("flood cooldown emitted duplicates: %+v", a.alerts)
	}
}

func TestDecodePacketVLANIPv6TCPAndIPv4UDPQuote(t *testing.T) {
	frame := make([]byte, 18+40+8+20)
	binary.BigEndian.PutUint16(frame[12:14], 0x8100)
	binary.BigEndian.PutUint16(frame[16:18], 0x86dd)
	ip := frame[18:]
	ip[0], ip[6] = 0x60, 0
	binary.BigEndian.PutUint16(ip[4:6], 28)
	copy(ip[8:24], netip.MustParseAddr("2001:db8::1").AsSlice())
	copy(ip[24:40], netip.MustParseAddr("2001:db8::2").AsSlice())
	ip[40] = ipTCP
	tcp := ip[48:]
	binary.BigEndian.PutUint16(tcp[:2], 50000)
	binary.BigEndian.PutUint16(tcp[2:4], 443)
	tcp[12], tcp[13] = 5<<4, tcpACK
	m, ok := decodePacket(frame, false, 3)
	if !ok || m.src.String() != "[2001:db8::1]:50000" || m.dst.Port() != 443 || m.flags != tcpACK || m.dataBytes != 0 {
		t.Fatalf("bad TCP metadata: %+v, %v", m, ok)
	}
	for n := range len(frame) {
		if _, ok := decodePacket(frame[:n], false, 3); ok {
			t.Fatalf("accepted truncated TCP header at %d", n)
		}
	}
	ip[6] = 44
	if _, ok := decodePacket(frame, false, 3); ok {
		t.Fatal("accepted an IPv6 fragment")
	}
	frame = make([]byte, 14+20+8+20+8)
	binary.BigEndian.PutUint16(frame[12:14], 0x0800)
	ip = frame[14:]
	ip[0], ip[9] = 0x45, ipICMP
	binary.BigEndian.PutUint16(ip[2:4], uint16(len(ip)))
	copy(ip[12:16], packetTestHost.AsSlice())
	copy(ip[16:20], packetTestSource.AsSlice())
	ip[20], ip[21] = 3, 3
	quote := ip[28:]
	quote[0], quote[9] = 0x45, ipUDP
	binary.BigEndian.PutUint16(quote[2:4], 64) // only the UDP header is quoted
	copy(quote[12:16], packetTestSource.AsSlice())
	copy(quote[16:20], packetTestHost.AsSlice())
	binary.BigEndian.PutUint16(quote[20:22], 50000)
	binary.BigEndian.PutUint16(quote[22:24], 53)
	binary.BigEndian.PutUint16(quote[24:26], 44)
	m, ok = decodePacket(frame, true, 3)
	if !ok || !m.udpReject || m.src.Addr() != packetTestSource || m.dst.Addr() != packetTestHost || m.dst.Port() != 53 {
		t.Fatalf("bad ICMP quote: %+v, %v", m, ok)
	}
	if _, ok := decodePacket(frame, false, 3); ok {
		t.Fatal("accepted an inbound ICMP rejection")
	}
	quote[16] ^= 1
	if _, ok := decodePacket(frame, true, 3); ok {
		t.Fatal("accepted an ICMP rejection with an unmatched quote")
	}
}
