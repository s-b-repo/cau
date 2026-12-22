package netscan

import (
	"encoding/binary"
	"net/netip"
	"testing"
	"time"
)

func buildSyntheticClientHello(version uint16, ciphers []uint16, sni string, curves []uint16, formats []byte) []byte {
	var exts []byte
	if sni != "" {
		sn := make([]byte, 0, 5+len(sni))
		listLen := 3 + len(sni)
		sn = append(sn, byte(listLen>>8), byte(listLen), 0x00, byte(len(sni)>>8), byte(len(sni)))
		sn = append(sn, []byte(sni)...)
		exts = append(exts, 0x00, 0x00, byte(len(sn)>>8), byte(len(sn)))
		exts = append(exts, sn...)
	}
	if len(curves) > 0 {
		// Include a GREASE curve (0x0a0a) to verify GREASE stripping per RFC 8701 / JA3.
		body := make([]byte, 2+2*(len(curves)+1))
		binary.BigEndian.PutUint16(body[0:2], uint16(2*(len(curves)+1)))
		binary.BigEndian.PutUint16(body[2:4], 0x0a0a)
		for i, c := range curves {
			binary.BigEndian.PutUint16(body[4+2*i:6+2*i], c)
		}
		exts = append(exts, 0x00, 0x0a, byte(len(body)>>8), byte(len(body)))
		exts = append(exts, body...)
	}
	if len(formats) > 0 {
		body := append([]byte{byte(len(formats))}, formats...)
		exts = append(exts, 0x00, 0x0b, byte(len(body)>>8), byte(len(body)))
		exts = append(exts, body...)
	}

	var ch []byte
	ch = append(ch, byte(version>>8), byte(version))
	ch = append(ch, make([]byte, 32)...) // random
	ch = append(ch, 0x00)                // session id len = 0
	// Add a GREASE cipher (0x1a1a) + real ciphers
	allCiphers := append([]uint16{0x1a1a}, ciphers...)
	csLen := len(allCiphers) * 2
	ch = append(ch, byte(csLen>>8), byte(csLen))
	for _, cs := range allCiphers {
		ch = append(ch, byte(cs>>8), byte(cs))
	}
	ch = append(ch, 0x01, 0x00) // compression methods: null
	ch = append(ch, byte(len(exts)>>8), byte(len(exts)))
	ch = append(ch, exts...)

	// Handshake header (type=0x01, 3B len)
	hs := make([]byte, 4+len(ch))
	hs[0] = 0x01
	hs[1] = byte(len(ch) >> 16)
	hs[2] = byte(len(ch) >> 8)
	hs[3] = byte(len(ch))
	copy(hs[4:], ch)

	// TLS record header (0x16, 0x03 0x01, 2B len)
	rec := make([]byte, 5+len(hs))
	rec[0] = 0x16
	rec[1] = 0x03
	rec[2] = 0x01
	binary.BigEndian.PutUint16(rec[3:5], uint16(len(hs)))
	copy(rec[5:], hs)
	return rec
}

func TestParseTLSClientHelloJA3AndEncryptedBeacon(t *testing.T) {
	ch := buildSyntheticClientHello(0x0303, []uint16{0x1301, 0xc02f}, "c2.example.net", []uint16{29, 23}, []byte{0})
	sni, ja3, ja3Str, ok := ParseTLSClientHello(ch)
	if !ok {
		t.Fatal("ParseTLSClientHello returned ok=false")
	}
	if sni != "c2.example.net" {
		t.Fatalf("sni = %q, want c2.example.net", sni)
	}
	wantStr := "771,4865-49199,0-10-11,29-23,0"
	if ja3Str != wantStr {
		t.Fatalf("ja3Str = %q, want %q", ja3Str, wantStr)
	}
	if len(ja3) != 32 {
		t.Fatalf("ja3 hash len = %d, want 32", len(ja3))
	}

	// Verify known malicious JA3 detection + periodic encrypted TLS beacon detection.
	pa := newPacketAnalytics()
	remote := netip.MustParseAddrPort("198.51.100.77:443")
	local := netip.MustParseAddrPort("10.0.0.5:51000")
	base := time.Date(2026, 12, 17, 19, 0, 0, 0, time.UTC)

	// 1. Known CobaltStrike JA3 fires netscan.packet.ja3-c2 immediately.
	pa.observe(packetMetadata{
		src: local, dst: remote, outbound: true, proto: ipTCP,
		tlsClientHello: true, tlsJA3: "a0e9f5d64349fb13191bc781f81f42e1",
	}, base)

	// 2. Six periodic SNI-less TLS 1.3 handshakes every 15s (zero jitter) fire netscan.packet.tls-beacon.
	beaconPeer := netip.MustParseAddrPort("203.0.113.44:8443")
	for i := 0; i < 6; i++ {
		pa.observe(packetMetadata{
			src: local, dst: beaconPeer, outbound: true, proto: ipTCP,
			tlsClientHello: true, tlsJA3: ja3,
		}, base.Add(time.Duration(i*15)*time.Second))
	}

	var gotJA3, gotBeacon bool
	for _, f := range pa.alerts {
		if f.Class == "netscan.packet.ja3-c2" {
			gotJA3 = true
		}
		if f.Class == "netscan.packet.tls-beacon" {
			gotBeacon = true
		}
	}
	if !gotJA3 {
		t.Fatalf("expected netscan.packet.ja3-c2 finding, got %+v", pa.alerts)
	}
	if !gotBeacon {
		t.Fatalf("expected netscan.packet.tls-beacon finding, got %+v", pa.alerts)
	}
}
