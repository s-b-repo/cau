package netscan

import (
	"crypto/md5" //nolint:gosec // JA3 standard is defined over MD5 of the TLS ClientHello fingerprint string
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"math"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

// knownMaliciousJA3 maps well-known C2 / malware TLS ClientHello JA3 MD5
// digests (excluding generic browsers/curl/Go-stdlib hashes that would false-
// positive) to their threat label.
var knownMaliciousJA3 = map[string]string{
	"72a589da586844d7f0818ce684948eea": "CobaltStrike/Meterpreter Windows HTTPS Beacon",
	"a0e9f5d64349fb13191bc781f81f42e1": "CobaltStrike Default Malleable C2",
	"51c64c77e60f3980eea90869b68c58a8": "Metasploit/Meterpreter Reverse HTTPS",
	"6734f37431670b3ab4292b8f60f29984": "TrickBot / BazarLoader C2",
	"4d7a28d6f2263ed61de88ca66eb011e3": "Emotet / QakBot TLS C2",
	"e7d705a3286e19ea42f587b344ee6865": "Tor / Onion TLS Client",
	"b386946a5a44d0ddcc82d6bc33239881": "Sliver / AsyncRAT Implant TLS",
}

// isGREASE returns true for RFC 8701 GREASE codepoints (0x?a?a where hi == lo).
func isGREASE(v uint16) bool {
	return (v&0x0f0f) == 0x0a0a && (v>>8) == (v&0xff)
}

// ParseTLSClientHello extracts the SNI hostname, standard JA3 fingerprint
// string (SSLVersion,Ciphers,Extensions,EllipticCurves,ECPointFormats), and
// lowercase MD5 JA3 digest from a TLS ClientHello payload prefix.
func ParseTLSClientHello(buf []byte) (sni, ja3Hash, ja3Str string, ok bool) {
	// TLS record header: 0x16 (Handshake), 0x03 0x00..0x04, 2B record length.
	if len(buf) < 43 || buf[0] != 0x16 || buf[1] != 0x03 || buf[5] != 0x01 {
		return "", "", "", false
	}
	clientVer := binary.BigEndian.Uint16(buf[9:11])
	pos := 43 // 5 (record) + 4 (handshake) + 2 (version) + 32 (random)
	if pos >= len(buf) {
		return "", "", "", false
	}
	// Session ID
	sidLen := int(buf[pos])
	pos += 1 + sidLen
	if pos+2 > len(buf) {
		return "", "", "", false
	}
	// Cipher Suites
	csLen := int(binary.BigEndian.Uint16(buf[pos : pos+2]))
	pos += 2
	if csLen < 0 || csLen%2 != 0 || pos+csLen > len(buf) {
		return "", "", "", false
	}
	var ciphers []string
	for i := 0; i < csLen; i += 2 {
		cs := binary.BigEndian.Uint16(buf[pos+i : pos+i+2])
		if !isGREASE(cs) {
			ciphers = append(ciphers, strconv.Itoa(int(cs)))
		}
	}
	pos += csLen
	if pos+1 > len(buf) {
		return "", "", "", false
	}
	// Compression Methods
	cmLen := int(buf[pos])
	pos += 1 + cmLen
	if pos > len(buf) {
		return "", "", "", false
	}

	var exts, curves, formats []string
	if pos+2 <= len(buf) {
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
			if !isGREASE(eType) {
				exts = append(exts, strconv.Itoa(int(eType)))
			}
			extBody := buf[pos : pos+eLen]
			switch eType {
			case 0x0000: // server_name (SNI)
				if len(extBody) >= 5 {
					listEnd := min(2+int(binary.BigEndian.Uint16(extBody[:2])), len(extBody))
					p := 2
					for p+3 <= listEnd {
						nameType := extBody[p]
						nameLen := int(binary.BigEndian.Uint16(extBody[p+1 : p+3]))
						p += 3
						if nameLen <= 0 || nameLen > 253 || p+nameLen > listEnd {
							break
						}
						if nameType == 0 && sni == "" {
							sni = strings.ToLower(string(extBody[p : p+nameLen]))
						}
						p += nameLen
					}
				}
			case 0x000a: // supported_groups (elliptic_curves)
				if len(extBody) >= 2 {
					gEnd := min(2+int(binary.BigEndian.Uint16(extBody[:2])), len(extBody))
					for p := 2; p+2 <= gEnd; p += 2 {
						g := binary.BigEndian.Uint16(extBody[p : p+2])
						if !isGREASE(g) {
							curves = append(curves, strconv.Itoa(int(g)))
						}
					}
				}
			case 0x000b: // ec_point_formats
				if len(extBody) >= 1 {
					fEnd := min(1+int(extBody[0]), len(extBody))
					for p := 1; p < fEnd; p++ {
						formats = append(formats, strconv.Itoa(int(extBody[p])))
					}
				}
			}
			pos += eLen
		}
	}

	ja3Str = fmt.Sprintf("%d,%s,%s,%s,%s",
		clientVer,
		strings.Join(ciphers, "-"),
		strings.Join(exts, "-"),
		strings.Join(curves, "-"),
		strings.Join(formats, "-"),
	)
	sum := md5.Sum([]byte(ja3Str)) // audit:ok JA3 fingerprint specification mandates MD5 over canonical ClientHello tuple
	ja3Hash = hex.EncodeToString(sum[:])
	return sni, ja3Hash, ja3Str, true
}

type tlsBeaconKey struct {
	remote  netip.AddrPort
	ifindex int
}

type tlsBeaconTracker struct {
	stamps  []time.Time
	last    time.Time
	alerted time.Time
}

const (
	tlsBeaconMinSamples  = 6
	tlsBeaconMaxHistory  = 16
	tlsBeaconMinInterval = 5 * time.Second
	tlsBeaconMaxCV       = 0.15
)

func (a *packetAnalytics) observeTLSClientHello(remote netip.AddrPort, sni, ja3 string, ifindex int, now time.Time) {
	if sni != "" {
		a.observeTLSSNI(remote, sni, ifindex, now)
	}
	if ja3 != "" {
		if label, matched := knownMaliciousJA3[ja3]; matched {
			alertKey := ja3 + "|" + remote.Addr().String()
			if last, ok := a.ja3Alerted[alertKey]; !ok || now.Sub(last) >= packetScanWindow {
				if len(a.ja3Alerted) < packetGroupLimit {
					a.ja3Alerted[alertKey] = now
				}
				a.emit(Finding{
					Class: "netscan.packet.ja3-c2", Score: 6, Technique: "T1071.001",
					Peer: remote.Addr().String(), Port: int(remote.Port()),
					Detail:   fmt.Sprintf("Observed TLS ClientHello matching known C2/implant JA3 (%s) to %s", label, remote),
					Evidence: fmt.Sprintf("ja3=%s sni=%q interface index %d", ja3, sni, ifindex),
				})
			}
		}
	}

	// Encrypted HTTPS / TLS 1.3 / ECH periodic C2 beacon detector: detects
	// clock-like periodic ClientHellos to external peers without needing TLS
	// decryption (catches DoH-by-IP and SNI-less encrypted C2 implants).
	if remote.Addr().IsLoopback() || remote.Addr().IsPrivate() || remote.Addr().IsLinkLocalUnicast() {
		return
	}
	key := tlsBeaconKey{remote: remote, ifindex: ifindex}
	tr := a.tlsBeacons[key]
	if tr == nil {
		if len(a.tlsBeacons) >= packetGroupLimit {
			return
		}
		tr = &tlsBeaconTracker{}
		a.tlsBeacons[key] = tr
	}
	tr.last = now
	tr.stamps = append(tr.stamps, now)
	if len(tr.stamps) > tlsBeaconMaxHistory {
		tr.stamps = tr.stamps[len(tr.stamps)-tlsBeaconMaxHistory:]
	}
	if len(tr.stamps) < tlsBeaconMinSamples || now.Sub(tr.alerted) < packetScanWindow {
		return
	}

	// Compute inter-arrival mean and coefficient of variation (stddev / mean).
	n := len(tr.stamps) - 1
	var sum float64
	deltas := make([]float64, 0, n)
	for i := 1; i < len(tr.stamps); i++ {
		d := tr.stamps[i].Sub(tr.stamps[i-1]).Seconds()
		if d <= 0 {
			return
		}
		deltas = append(deltas, d)
		sum += d
	}
	mean := sum / float64(len(deltas))
	if mean < tlsBeaconMinInterval.Seconds() {
		return
	}
	var varSum float64
	for _, d := range deltas {
		diff := d - mean
		varSum += diff * diff
	}
	cv := math.Sqrt(varSum/float64(len(deltas))) / mean
	// Require either missing SNI (direct-IP TLS C2) or ultra-regular cadence (CV <= 0.15).
	if cv <= tlsBeaconMaxCV && (sni == "" || mean >= 10.0) {
		tr.alerted = now
		a.emit(Finding{
			Class: "netscan.packet.tls-beacon", Score: 5, Technique: "T1071.001",
			Peer: remote.Addr().String(), Port: int(remote.Port()),
			Detail:   fmt.Sprintf("Observed periodic encrypted TLS beaconing to external peer %s (%d handshakes, mean %.1fs, jitter CV %.3f)", remote, len(tr.stamps), mean, cv),
			Evidence: fmt.Sprintf("ja3=%s sni=%q samples=%d mean=%.2fs cv=%.3f", ja3, sni, len(tr.stamps), mean, cv),
		})
	}
}
