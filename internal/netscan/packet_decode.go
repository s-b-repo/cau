package netscan

import (
	"encoding/binary"
	"net/netip"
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
	flags          byte
	seq, ack       uint32
	dataBytes      int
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
	if len(frame) == 0 ||
		!(protocol == 0x0800 && frame[0]>>4 == 4 || protocol == 0x86dd && frame[0]>>4 == 6) {
		return packetMetadata{}, false
	}
	ip, ok := decodePacketIP(frame)
	if !ok {
		return packetMetadata{}, false
	}
	m := packetMetadata{outbound: outbound, interfaceIndex: interfaceIndex}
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
	default:
		return packetMetadata{}, false
	}
	return m, m.src.Port() != 0 && m.dst.Port() != 0 &&
		m.src.Addr().IsGlobalUnicast() && m.dst.Addr().IsGlobalUnicast() && m.src.Addr() != m.dst.Addr()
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
