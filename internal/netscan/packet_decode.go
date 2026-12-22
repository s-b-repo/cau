package netscan

import (
	"encoding/binary"
	"math"
	"net/netip"
	"strings"
)

const (
	ipICMP   = 1
	ipTCP    = 6
	ipUDP    = 17
	ipICMPv6 = 58

	tcpFIN = 0x01
	tcpSYN = 0x02
	tcpRST = 0x04
	tcpPSH = 0x08
	tcpACK = 0x10
	tcpURG = 0x20
)

type packetMetadata struct {
	src, dst       netip.AddrPort
	interfaceIndex int
	outbound       bool
	udpReject      bool
	proto          byte
	flags          byte
	seq, ack       uint32
	dataBytes      int

	// Wire-level NDR metadata extracted from captured headers (never storing payloads):
	tlsSNI         string
	tlsJA3         string
	tlsClientHello bool
	dnsQuery       string
	dnsQType       uint16
	dnsRCode       uint8
	dnsResp        bool
	icmpEcho       bool
	icmpPayloadLen int
	icmpEntropy    float64
	isARP          bool
	arpOp          uint16
	arpSenderIP    netip.Addr
	arpSenderMAC   [6]byte
}

type packetIP struct {
	src, dst netip.Addr
	proto    byte
	body     []byte
	bodySize int
}

// decodePacket retains endpoint and transport metadata only. The captured
// prefix can end before the IP datagram does, so lengths come from IP headers.
func decodePacket(frame []byte, outbound bool, interfaceIndex int) (packetMetadata, bool) {
	if len(frame) < 14 {
		return packetMetadata{}, false
	}
	protocol := binary.BigEndian.Uint16(frame[12:14])
	frame = frame[14:]
	for tags := 0; protocol == 0x8100 || protocol == 0x88a8; tags++ {
		if tags == 2 || len(frame) < 4 {
			return packetMetadata{}, false
		}
		protocol = binary.BigEndian.Uint16(frame[2:4])
		frame = frame[4:]
	}
	if protocol == 0x0806 {
		return decodeARP(frame, outbound, interfaceIndex)
	}
	if len(frame) == 0 ||
		!(protocol == 0x0800 && frame[0]>>4 == 4 || protocol == 0x86dd && frame[0]>>4 == 6) {
		return packetMetadata{}, false
	}
	return decodeRawIPPacket(frame, outbound, interfaceIndex)
}

// decodeRawIPPacket parses an IPv4/IPv6 packet directly (used for both Ethernet
// payloads and L3 point-to-point tunnel interfaces such as WireGuard / TUN).
func decodeRawIPPacket(frame []byte, outbound bool, interfaceIndex int) (packetMetadata, bool) {
	ip, ok := decodePacketIP(frame)
	if !ok {
		return packetMetadata{}, false
	}
	m := packetMetadata{outbound: outbound, interfaceIndex: interfaceIndex, proto: ip.proto}
	switch {
	case ip.proto == ipTCP:
		if len(ip.body) < 20 {
			return packetMetadata{}, false
		}
		header := int(ip.body[12]>>4) * 4
		if header < 20 || header > ip.bodySize {
			return packetMetadata{}, false
		}
		m.src = netip.AddrPortFrom(ip.src, binary.BigEndian.Uint16(ip.body[:2]))
		m.dst = netip.AddrPortFrom(ip.dst, binary.BigEndian.Uint16(ip.body[2:4]))
		m.seq = binary.BigEndian.Uint32(ip.body[4:8])
		m.ack = binary.BigEndian.Uint32(ip.body[8:12])
		m.flags = ip.body[13] & 0x3f // ECN does not change TCP connection state
		m.dataBytes = ip.bodySize - header
		if m.dataBytes > 0 && header < len(ip.body) {
			if sni, ja3, _, isCH := ParseTLSClientHello(ip.body[header:]); isCH {
				m.tlsClientHello = true
				m.tlsSNI = sni
				m.tlsJA3 = ja3
			}
		}
	case ip.proto == ipUDP:
		if len(ip.body) < 8 {
			return packetMetadata{}, false
		}
		udpLen := int(binary.BigEndian.Uint16(ip.body[4:6]))
		if udpLen < 8 || udpLen > ip.bodySize {
			return packetMetadata{}, false
		}
		m.src = netip.AddrPortFrom(ip.src, binary.BigEndian.Uint16(ip.body[:2]))
		m.dst = netip.AddrPortFrom(ip.dst, binary.BigEndian.Uint16(ip.body[2:4]))
		m.dataBytes = udpLen - 8
		if (m.src.Port() == 53 || m.dst.Port() == 53) && len(ip.body) > 8 {
			qname, qtype, rcode, isResp, okDNS := parseDNSPacket(ip.body[8:])
			if okDNS {
				m.dnsQuery = qname
				m.dnsQType = qtype
				m.dnsRCode = rcode
				m.dnsResp = isResp
			}
		} else {
			// Only keep non-DNS UDP packets if they carry meaningful volume for tracking.
			return packetMetadata{}, false
		}
	case outbound && len(ip.body) >= 8 &&
		(ip.proto == ipICMP && ip.src.Is4() && ip.body[0] == 3 && ip.body[1] == 3 ||
			ip.proto == ipICMPv6 && ip.src.Is6() && ip.body[0] == 1 && ip.body[1] == 4):
		quote, valid := decodePacketIP(ip.body[8:])
		if !valid || quote.proto != ipUDP || len(quote.body) < 8 ||
			binary.BigEndian.Uint16(quote.body[4:6]) < 8 || quote.src != ip.dst || quote.dst != ip.src {
			return packetMetadata{}, false
		}
		m.udpReject = true
		m.src = netip.AddrPortFrom(quote.src, binary.BigEndian.Uint16(quote.body[:2]))
		m.dst = netip.AddrPortFrom(quote.dst, binary.BigEndian.Uint16(quote.body[2:4]))
	case len(ip.body) >= 8 &&
		((ip.proto == ipICMP && ip.src.Is4() && (ip.body[0] == 8 || ip.body[0] == 0)) ||
			(ip.proto == ipICMPv6 && ip.src.Is6() && (ip.body[0] == 128 || ip.body[0] == 129))):
		m.icmpEcho = true
		m.src = netip.AddrPortFrom(ip.src, 1)
		m.dst = netip.AddrPortFrom(ip.dst, 1)
		m.icmpPayloadLen = max(0, ip.bodySize-8)
		if len(ip.body) > 8 {
			m.icmpEntropy = byteShannonEntropy(ip.body[8:])
		}
	default:
		return packetMetadata{}, false
	}
	return m, m.src.Port() != 0 && m.dst.Port() != 0 &&
		validPacketAddr(m.src.Addr()) && validPacketAddr(m.dst.Addr()) && m.src.Addr() != m.dst.Addr()
}

func validPacketAddr(a netip.Addr) bool {
	return a.IsGlobalUnicast() || a.IsLinkLocalUnicast()
}

// decodeARP parses IPv4-over-Ethernet ARP packets (28 bytes) for wire-level
// ARP spoofing / gratuitous-ARP conflict detection.
func decodeARP(body []byte, outbound bool, interfaceIndex int) (packetMetadata, bool) {
	if len(body) < 28 {
		return packetMetadata{}, false
	}
	htype := binary.BigEndian.Uint16(body[0:2])
	ptype := binary.BigEndian.Uint16(body[2:4])
	if htype != 1 || ptype != 0x0800 || body[4] != 6 || body[5] != 4 {
		return packetMetadata{}, false
	}
	op := binary.BigEndian.Uint16(body[6:8])
	if op != 1 && op != 2 {
		return packetMetadata{}, false
	}
	var mac [6]byte
	copy(mac[:], body[8:14])
	senderIP := netip.AddrFrom4([4]byte(body[14:18]))
	if !senderIP.IsValid() || senderIP.IsUnspecified() {
		return packetMetadata{}, false
	}
	return packetMetadata{
		interfaceIndex: interfaceIndex,
		outbound:       outbound,
		isARP:          true,
		arpOp:          op,
		arpSenderIP:    senderIP,
		arpSenderMAC:   mac,
	}, true
}

// parseTLSClientHelloSNI extracts the Server Name Indication (SNI) hostname
// from a TLS ClientHello record prefix, bounded strictly to buf without panics.
func parseTLSClientHelloSNI(buf []byte) string {
	// TLS record header: type=0x16 (Handshake), version=0x0300..0x0304, length (2B)
	if len(buf) < 43 || buf[0] != 0x16 || buf[1] != 0x03 {
		return ""
	}
	// Handshake header: type=0x01 (ClientHello), 3B length, 2B version, 32B random
	if buf[5] != 0x01 {
		return ""
	}
	pos := 5 + 4 + 2 + 32 // 43
	if pos >= len(buf) {
		return ""
	}
	// Session ID
	sidLen := int(buf[pos])
	pos += 1 + sidLen
	if pos+2 > len(buf) {
		return ""
	}
	// Cipher Suites
	csLen := int(binary.BigEndian.Uint16(buf[pos : pos+2]))
	pos += 2 + csLen
	if pos+1 > len(buf) {
		return ""
	}
	// Compression Methods
	cmLen := int(buf[pos])
	pos += 1 + cmLen
	if pos+2 > len(buf) {
		return ""
	}
	// Extensions
	extLen := int(binary.BigEndian.Uint16(buf[pos : pos+2]))
	pos += 2
	end := min(pos+extLen, len(buf))
	for pos+4 <= end {
		eType := binary.BigEndian.Uint16(buf[pos : pos+2])
		eLen := int(binary.BigEndian.Uint16(buf[pos+2 : pos+4]))
		pos += 4
		if eLen < 0 || pos+eLen > end {
			break
		}
		if eType == 0x0000 && eLen >= 5 { // server_name extension
			listEnd := pos + 2 + int(binary.BigEndian.Uint16(buf[pos:pos+2]))
			if listEnd > pos+eLen {
				listEnd = pos + eLen
			}
			p := pos + 2
			for p+3 <= listEnd {
				nameType := buf[p]
				nameLen := int(binary.BigEndian.Uint16(buf[p+1 : p+3]))
				p += 3
				if nameLen <= 0 || nameLen > 253 || p+nameLen > listEnd {
					break
				}
				if nameType == 0 {
					return strings.ToLower(string(buf[p : p+nameLen]))
				}
				p += nameLen
			}
			return ""
		}
		pos += eLen
	}
	return ""
}

// parseDNSPacket reads the first question QNAME, QTYPE, RCODE and QR flag from
// a DNS UDP payload prefix without following out-of-bounds pointers.
func parseDNSPacket(buf []byte) (qname string, qtype uint16, rcode uint8, isResp bool, ok bool) {
	if len(buf) < 12 {
		return "", 0, 0, false, false
	}
	flags := binary.BigEndian.Uint16(buf[2:4])
	isResp = flags&0x8000 != 0
	rcode = uint8(flags & 0x000f)
	qdcount := binary.BigEndian.Uint16(buf[4:6])
	if qdcount == 0 {
		return "", 0, 0, false, false
	}
	var labels []string
	pos := 12
	for labelsRead := 0; pos < len(buf) && labelsRead < 64; labelsRead++ {
		l := int(buf[pos])
		if l == 0 {
			pos++
			break
		}
		if l&0xc0 == 0xc0 { // compression pointer in question
			if pos+2 > len(buf) {
				return "", 0, 0, false, false
			}
			pos += 2
			break
		}
		if l > 63 { // RFC 1035 max label length; rejects reserved 0x40/0x80 types
			return "", 0, 0, false, false
		}
		pos++
		if pos+l > len(buf) {
			return "", 0, 0, false, false
		}
		labels = append(labels, strings.ToLower(string(buf[pos:pos+l])))
		pos += l
	}
	if len(labels) == 0 || pos+2 > len(buf) {
		return "", 0, 0, false, false
	}
	qtype = binary.BigEndian.Uint16(buf[pos : pos+2])
	return strings.Join(labels, "."), qtype, rcode, isResp, true
}

func byteShannonEntropy(b []byte) float64 {
	if len(b) == 0 {
		return 0
	}
	var counts [256]int
	for _, c := range b {
		counts[c]++
	}
	inv := 1.0 / float64(len(b))
	var h float64
	for _, n := range counts {
		if n > 0 {
			p := float64(n) * inv
			h -= p * math.Log2(p)
		}
	}
	return h
}

func decodePacketIP(data []byte) (packetIP, bool) {
	if len(data) == 0 {
		return packetIP{}, false
	}
	switch data[0] >> 4 {
	case 4:
		if len(data) < 20 {
			return packetIP{}, false
		}
		header, length := int(data[0]&15)*4, int(binary.BigEndian.Uint16(data[2:4]))
		if header < 20 || header > len(data) || header > length ||
			binary.BigEndian.Uint16(data[6:8])&0x3fff != 0 { // fragments require reassembly
			return packetIP{}, false
		}
		return packetIP{
			src: netip.AddrFrom4([4]byte(data[12:16])), dst: netip.AddrFrom4([4]byte(data[16:20])),
			proto: data[9], body: data[header:min(length, len(data))], bodySize: length - header,
		}, true
	case 6:
		if len(data) < 40 {
			return packetIP{}, false
		}
		length := 40 + int(binary.BigEndian.Uint16(data[4:6]))
		data = data[:min(length, len(data))]
		src, dst := netip.AddrFrom16([16]byte(data[8:24])), netip.AddrFrom16([16]byte(data[24:40]))
		for next, offset, ext := data[6], 40, 0; ; ext++ {
			switch next {
			case 0, 43, 60, 51: // hop-by-hop, routing, destination options, AH
				if ext == 6 || len(data)-offset < 2 {
					return packetIP{}, false
				}
				size := (int(data[offset+1]) + 1) * 8
				if next == 51 {
					size = (int(data[offset+1]) + 2) * 4
				}
				next, offset = data[offset], offset+size
				if offset > len(data) {
					return packetIP{}, false
				}
			case 44: // fragment
				return packetIP{}, false
			default:
				return packetIP{src: src, dst: dst, proto: next, body: data[offset:], bodySize: length - offset}, true
			}
		}
	}
	return packetIP{}, false
}
