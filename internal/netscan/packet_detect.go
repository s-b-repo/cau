package netscan

import (
	"fmt"
	"net/netip"
	"strings"
	"time"
)

const (
	packetScanWindow     = 5 * time.Minute
	packetScanTargets    = 8
	packetHandshakeGrace = 4 * time.Second
	packetPendingLife    = 15 * time.Second
	packetFlowLife       = 5 * time.Minute
	packetFloodThreshold = 128

	packetFlowLimit  = 32768
	packetGroupLimit = 4096
	packetAlertLimit = 256

	packetSSHBurstWindow    = time.Minute
	packetSSHBurstThreshold = 20

	packetExfilBytesThreshold = 100 << 20 // 100 MiB asymmetric outbound transfer
	packetDNSTunnelLabels     = 10
	packetDNSTXTBurst         = 15
	packetNXDomainThreshold   = 30
	packetICMPTunnelHits      = 10
)

var packetDoHHostnames = map[string]bool{
	"dns.google":                 true,
	"dns.google.com":             true,
	"cloudflare-dns.com":         true,
	"mozilla.cloudflare-dns.com": true,
	"one.one.one.one":            true,
	"dns.quad9.net":              true,
	"doh.opendns.com":            true,
	"dns.adguard-dns.com":        true,
	"dns.nextdns.io":             true,
}

var packetAuthServicePorts = map[uint16]string{
	22:   "SSH",
	445:  "SMB",
	3306: "MySQL",
	3389: "RDP",
	5432: "PostgreSQL",
	5900: "VNC",
}

type packetFlowKey struct {
	local, remote netip.AddrPort
	ifindex       int
}

type packetFlowPhase uint8

const (
	flowSYN packetFlowPhase = iota + 1
	flowSYNACK
	flowOpen
	flowClosing
	flowUntrackedACK
)

type packetFlow struct {
	phase                packetFlowPhase
	initiatorOutbound    bool
	seen, updated        time.Time
	clientACK, serverACK uint32
	probeCounted         bool
}

type packetProbe uint8

const (
	probeSYN packetProbe = iota
	probeACK
	probeStealth
	probeUDP
	probeOutboundSYN
)

var packetProbeClasses = [...]string{"syn-scan", "ack-scan", "stealth-scan", "udp-scan", "outbound-scan"}
var packetProbeDetails = [...]string{
	"TCP SYN attempts without a completed handshake",
	"TCP ACK-only packets outside observed connections",
	"TCP FIN, NULL, Xmas or conflicting flags outside observed connections",
	"UDP attempts with matching ICMP port-unreachable responses",
	"outbound TCP SYN probes without completed handshakes (lateral discovery)",
}

type packetScanKey struct {
	source, host netip.Addr
	port         uint16
	ifindex      int
	probe        packetProbe
}

type packetTarget struct {
	endpoint netip.AddrPort
	at       time.Time
}

type packetScanGroup struct {
	targets       [packetScanTargets]packetTarget
	last, alerted time.Time
}

type packetService struct {
	endpoint netip.AddrPort
	ifindex  int
}

type sshBurstKey struct {
	source  netip.Addr
	port    uint16
	ifindex int
}

type sshBurstGroup struct {
	hits          [packetSSHBurstThreshold]time.Time
	last, alerted time.Time
}

type peerVolume struct {
	txBytes, rxBytes uint64
	since, last      time.Time
	alerted          time.Time
}

type dnsTunnelState struct {
	labels   map[string]time.Time
	txtCount int
	last     time.Time
	alerted  time.Time
}

type icmpTunnelState struct {
	hits          [packetICMPTunnelHits]time.Time
	last, alerted time.Time
}

type wireARPKey struct {
	ip      netip.Addr
	ifindex int
}

type wireARPEntry struct {
	mac           [6]byte
	last, alerted time.Time
}

type packetAnalytics struct {
	flows                  map[packetFlowKey]packetFlow
	scans                  map[packetScanKey]*packetScanGroup
	sshBursts              map[sshBurstKey]*sshBurstGroup
	authBursts             map[sshBurstKey]*sshBurstGroup
	peerVol                map[netip.Addr]*peerVolume
	dnsTunnels             map[string]*dnsTunnelState
	nxdomain               map[string]time.Time
	nxAlerted              time.Time
	dohAlerted             map[string]time.Time
	ja3Alerted             map[string]time.Time
	tlsBeacons             map[tlsBeaconKey]*tlsBeaconTracker
	icmpTunnels            map[netip.Addr]*icmpTunnelState
	wireARP                map[wireARPKey]*wireARPEntry
	floodAlerts            map[packetService]time.Time
	halfOpen               map[packetService]int
	lastSweep              time.Time
	alerts                 []Finding
	stateDrops, alertDrops uint64
}

func newPacketAnalytics() packetAnalytics {
	return packetAnalytics{
		flows:       make(map[packetFlowKey]packetFlow),
		scans:       make(map[packetScanKey]*packetScanGroup),
		sshBursts:   make(map[sshBurstKey]*sshBurstGroup),
		authBursts:  make(map[sshBurstKey]*sshBurstGroup),
		peerVol:     make(map[netip.Addr]*peerVolume),
		dnsTunnels:  make(map[string]*dnsTunnelState),
		nxdomain:    make(map[string]time.Time),
		dohAlerted:  make(map[string]time.Time),
		ja3Alerted:  make(map[string]time.Time),
		tlsBeacons:  make(map[tlsBeaconKey]*tlsBeaconTracker),
		icmpTunnels: make(map[netip.Addr]*icmpTunnelState),
		wireARP:     make(map[wireARPKey]*wireARPEntry),
		floodAlerts: make(map[packetService]time.Time),
		halfOpen:    make(map[packetService]int),
	}
}

func (a *packetAnalytics) emit(f Finding) {
	if len(a.alerts) == packetAlertLimit {
		a.alertDrops++
		return
	}
	f.Advisory = true
	a.alerts = append(a.alerts, f)
}

func (a *packetAnalytics) emitVerified(f Finding) {
	if len(a.alerts) == packetAlertLimit {
		a.alertDrops++
		return
	}
	a.alerts = append(a.alerts, f)
}

func (a *packetAnalytics) remember(key packetFlowKey, f packetFlow) {
	if _, found := a.flows[key]; !found && len(a.flows) == packetFlowLimit {
		a.stateDrops++
		return
	}
	a.flows[key] = f
}

func (a *packetAnalytics) observe(m packetMetadata, now time.Time) {
	if m.isARP {
		a.observeARP(m, now)
		return
	}
	if m.udpReject {
		a.probe(m.src, m.dst, m.interfaceIndex, probeUDP, now)
		return
	}
	if m.icmpEcho {
		a.observeICMPEcho(m, now)
		return
	}
	if m.dnsQuery != "" {
		a.observeDNS(m, now)
		return
	}

	local, remote := m.dst, m.src
	if m.outbound {
		local, remote = m.src, m.dst
	}
	if m.dataBytes > 0 {
		a.observeVolume(remote.Addr(), m.outbound, uint64(m.dataBytes), m.interfaceIndex, now)
	}
	if m.tlsClientHello && m.outbound {
		a.observeTLSClientHello(remote, m.tlsSNI, m.tlsJA3, m.interfaceIndex, now)
	} else if m.tlsSNI != "" && m.outbound {
		a.observeTLSSNI(remote, m.tlsSNI, m.interfaceIndex, now)
	}

	key := packetFlowKey{local, remote, m.interfaceIndex}
	f := a.flows[key]
	flags := m.flags

	if flags == tcpSYN {
		ack := m.seq + 1 + uint32(m.dataBytes)
		if !(f.phase == flowSYN || f.phase == flowSYNACK) || f.initiatorOutbound != m.outbound || f.clientACK != ack {
			if !m.outbound && local.Port() == 22 && f.phase == 0 {
				a.observeSSHBurst(remote.Addr(), m.interfaceIndex, now)
			}
			a.remember(key, packetFlow{phase: flowSYN, initiatorOutbound: m.outbound, clientACK: ack, seen: now, updated: now})
		}
		return
	}
	if flags == tcpSYN|tcpACK {
		if (f.phase == flowSYN || f.phase == flowSYNACK) && f.initiatorOutbound != m.outbound && m.ack == f.clientACK {
			f.phase, f.serverACK, f.updated = flowSYNACK, m.seq+1+uint32(m.dataBytes), now
			a.flows[key] = f
		}
		return
	}
	if flags&tcpRST != 0 && flags&(tcpSYN|tcpFIN) == 0 {
		switch f.phase {
		case flowSYN, flowSYNACK:
			fromInitiator := f.initiatorOutbound == m.outbound
			fromResponder := !fromInitiator && flags&tcpACK != 0 && m.ack == f.clientACK
			if !fromResponder && !(fromInitiator && m.seq == f.clientACK) {
				return
			}
			if !f.probeCounted {
				if !f.initiatorOutbound {
					a.probe(remote, local, key.ifindex, probeSYN, now)
				} else {
					a.probe(local, remote, key.ifindex, probeOutboundSYN, now)
				}
			}
			delete(a.flows, key)
		case flowUntrackedACK:
			if m.outbound && flags == tcpRST && m.seq == f.clientACK {
				a.probe(remote, local, key.ifindex, probeACK, now)
				delete(a.flows, key)
			}
		case flowOpen:
			// A reset can be rejected by the endpoint. Keep a short grace
			// period and restore the flow on subsequent outbound traffic.
			f.phase, f.updated = flowClosing, now
			a.flows[key] = f
		}
		return
	}

	conflicting := flags&tcpSYN != 0 && flags&tcpFIN != 0 ||
		flags&tcpRST != 0 && flags&(tcpFIN|tcpSYN) != 0
	if conflicting {
		if !m.outbound {
			a.probe(remote, local, key.ifindex, probeStealth, now)
		}
		return
	}

	switch f.phase {
	case flowOpen, flowClosing:
		if flags&tcpACK != 0 {
			f.updated = now
			if m.outbound {
				f.phase = flowOpen
			}
			a.flows[key] = f
		}
		return
	case flowSYN, flowSYNACK:
		if f.phase == flowSYNACK && f.initiatorOutbound == m.outbound &&
			flags&tcpACK != 0 && m.ack == f.serverACK && m.seq == f.clientACK {
			f.phase, f.updated = flowOpen, now
			a.flows[key] = f
			// Non-spoofable completed-handshake service brute-force tracking.
			if !f.initiatorOutbound {
				if svc, ok := packetAuthServicePorts[local.Port()]; ok {
					a.observeAuthHandshake(remote.Addr(), local.Port(), svc, key.ifindex, now)
				}
			}
		}
		// A stray ACK against a pending handshake must not complete it.
		return
	}

	if m.outbound {
		if flags&tcpACK != 0 {
			// Capture may start after the handshake. Ordinary outbound
			// traffic establishes context for its reciprocal inbound ACKs.
			a.remember(key, packetFlow{phase: flowOpen, updated: now})
		}
		return
	}
	switch flags {
	case 0, tcpFIN, tcpFIN | tcpPSH | tcpURG:
		if m.dataBytes == 0 {
			a.probe(remote, local, key.ifindex, probeStealth, now)
		}
	case tcpACK:
		if m.dataBytes == 0 && f.phase != flowUntrackedACK {
			a.remember(key, packetFlow{phase: flowUntrackedACK, clientACK: m.ack, seen: now})
		}
	}
}

func (a *packetAnalytics) observeVolume(peer netip.Addr, outbound bool, bytes uint64, ifindex int, now time.Time) {
	if !peer.IsValid() || peer.IsLoopback() || peer.IsPrivate() || peer.IsLinkLocalUnicast() {
		return
	}
	v := a.peerVol[peer]
	if v == nil {
		if len(a.peerVol) >= packetGroupLimit {
			a.stateDrops++
			return
		}
		v = &peerVolume{since: now}
		a.peerVol[peer] = v
	}
	if now.Sub(v.since) > packetScanWindow {
		v.txBytes, v.rxBytes, v.since = 0, 0, now
	}
	if outbound {
		v.txBytes += bytes
	} else {
		v.rxBytes += bytes
	}
	v.last = now
	if v.txBytes >= packetExfilBytesThreshold && v.txBytes/10 > v.rxBytes && now.Sub(v.alerted) >= packetScanWindow {
		v.alerted = now
		a.emit(Finding{
			Class: "netscan.packet.volumetric-exfil", Score: 6, Technique: "T1048",
			Peer:     peer.String(),
			Detail:   fmt.Sprintf("Observed %d MiB outbound vs %d MiB inbound to external peer %s within %s", v.txBytes>>20, v.rxBytes>>20, peer, packetScanWindow),
			Evidence: fmt.Sprintf("interface index %d, tx=%d rx=%d", ifindex, v.txBytes, v.rxBytes),
		})
	}
}

func (a *packetAnalytics) observeTLSSNI(remote netip.AddrPort, sni string, ifindex int, now time.Time) {
	if !packetDoHHostnames[sni] {
		return
	}
	if last, ok := a.dohAlerted[sni]; ok && now.Sub(last) < packetScanWindow {
		return
	}
	if len(a.dohAlerted) < packetGroupLimit {
		a.dohAlerted[sni] = now
	}
	a.emit(Finding{
		Class: "netscan.packet.doh-escape", Score: 5, Technique: techProtoTunnel,
		Peer: remote.Addr().String(), Port: int(remote.Port()),
		Detail:   fmt.Sprintf("Observed TLS ClientHello to DNS-over-HTTPS resolver %s (%s), bypassing host DNS visibility", sni, remote),
		Evidence: fmt.Sprintf("SNI=%s interface index %d", sni, ifindex),
	})
}

func (a *packetAnalytics) observeDNS(m packetMetadata, now time.Time) {
	q := strings.TrimSuffix(strings.ToLower(m.dnsQuery), ".")
	if q == "" {
		return
	}
	// NXDOMAIN burst (rcode == 3 on DNS response) -> DGA indicator.
	if m.dnsResp && m.dnsRCode == 3 {
		if now.Sub(a.nxAlerted) >= packetScanWindow {
			cutoff := now.Add(-time.Minute)
			for name, ts := range a.nxdomain {
				if ts.Before(cutoff) {
					delete(a.nxdomain, name)
				}
			}
			if len(a.nxdomain) < packetGroupLimit {
				a.nxdomain[q] = now
			}
			if len(a.nxdomain) >= packetNXDomainThreshold {
				a.nxAlerted = now
				a.emit(Finding{
					Class: "netscan.packet.dns-nxdomain", Score: 5, Technique: techDNSProto,
					Peer: m.src.Addr().String(), Port: 53,
					Detail:   fmt.Sprintf("Observed %d distinct NXDOMAIN DNS failures within 1m (DGA or DNS scan pattern)", len(a.nxdomain)),
					Evidence: fmt.Sprintf("latest=%s interface index %d", q, m.interfaceIndex),
				})
				clear(a.nxdomain)
			}
		}
		return
	}
	if m.dnsResp {
		return
	}
	// DNS tunneling: high-entropy long subdomains or TXT (16) / NULL (10) bursts per base domain.
	parts := strings.Split(q, ".")
	if len(parts) < 2 {
		return
	}
	base := parts[len(parts)-2] + "." + parts[len(parts)-1] // audit:ok len(parts) >= 2 checked above
	longestLabel := 0
	for _, p := range parts[:len(parts)-2] { // audit:ok len(parts) >= 2 checked above
		if len(p) > longestLabel {
			longestLabel = len(p)
		}
	}
	sub := ""
	if len(parts) > 2 {
		sub = strings.Join(parts[:len(parts)-2], ".") // audit:ok len(parts) > 2 checked above
	}
	suspiciousLabel := (longestLabel >= 45 || len(q) >= 90) && byteShannonEntropy([]byte(sub)) >= 3.8
	suspiciousType := m.dnsQType == 16 || m.dnsQType == 10 // TXT or NULL
	if !suspiciousLabel && !suspiciousType {
		return
	}
	st := a.dnsTunnels[base]
	if st == nil {
		if len(a.dnsTunnels) >= packetGroupLimit {
			a.stateDrops++
			return
		}
		st = &dnsTunnelState{labels: make(map[string]time.Time)}
		a.dnsTunnels[base] = st
	}
	st.last = now
	if now.Sub(st.alerted) < packetScanWindow {
		return
	}
	if suspiciousLabel && len(st.labels) < 64 {
		st.labels[sub] = now
	}
	if suspiciousType {
		st.txtCount++
	}
	if len(st.labels) >= packetDNSTunnelLabels || st.txtCount >= packetDNSTXTBurst {
		st.alerted = now
		a.emit(Finding{
			Class: "netscan.packet.dns-tunnel", Score: 6, Technique: techDNSProto,
			Peer: m.dst.Addr().String(), Port: 53,
			Detail:   fmt.Sprintf("Observed DNS tunneling shape toward %s (%d high-entropy subdomains, %d TXT/NULL queries)", base, len(st.labels), st.txtCount),
			Evidence: fmt.Sprintf("domain=%s sample=%s interface index %d", base, truncate(q, 96), m.interfaceIndex),
		})
		clear(st.labels)
		st.txtCount = 0
	}
}

func (a *packetAnalytics) observeICMPEcho(m packetMetadata, now time.Time) {
	if m.icmpPayloadLen <= 128 || m.icmpEntropy < 5.5 {
		return
	}
	peer := m.src.Addr()
	if m.outbound {
		peer = m.dst.Addr()
	}
	st := a.icmpTunnels[peer]
	if st == nil {
		if len(a.icmpTunnels) >= packetGroupLimit {
			a.stateDrops++
			return
		}
		st = &icmpTunnelState{}
		a.icmpTunnels[peer] = st
	}
	if now.Sub(st.alerted) < packetScanWindow {
		return
	}
	st.last = now
	cutoff := now.Add(-time.Minute)
	free, count := -1, 0
	for i, ts := range st.hits {
		if !ts.After(cutoff) {
			free = i
			continue
		}
		count++
	}
	if free >= 0 {
		st.hits[free] = now
	}
	if count+1 < packetICMPTunnelHits {
		return
	}
	st.alerted = now
	a.emit(Finding{
		Class: "netscan.packet.icmp-tunnel", Score: 6, Technique: "T1095",
		Peer:     peer.String(),
		Detail:   fmt.Sprintf("Observed %d oversized high-entropy ICMP echo packets (%d bytes, entropy %.2f) with %s within 1m", packetICMPTunnelHits, m.icmpPayloadLen, m.icmpEntropy, peer),
		Evidence: fmt.Sprintf("interface index %d", m.interfaceIndex),
	})
}

func (a *packetAnalytics) observeARP(m packetMetadata, now time.Time) {
	key := wireARPKey{ip: m.arpSenderIP, ifindex: m.interfaceIndex}
	prev := a.wireARP[key]
	if prev == nil {
		if len(a.wireARP) >= packetGroupLimit {
			a.stateDrops++
			return
		}
		a.wireARP[key] = &wireARPEntry{mac: m.arpSenderMAC, last: now}
		return
	}
	oldMAC := prev.mac
	prev.last = now
	if oldMAC == m.arpSenderMAC {
		return
	}
	prev.mac = m.arpSenderMAC
	if now.Sub(prev.alerted) < packetScanWindow {
		return
	}
	prev.alerted = now
	a.emit(Finding{
		Class: "netscan.packet.arp-spoof", Score: 7, Technique: techARPPoison,
		Peer: m.arpSenderIP.String(),
		Detail: fmt.Sprintf("Observed wire ARP claim changing hardware address for %s from %02x:%02x:%02x:%02x:%02x:%02x to %02x:%02x:%02x:%02x:%02x:%02x",
			m.arpSenderIP, oldMAC[0], oldMAC[1], oldMAC[2], oldMAC[3], oldMAC[4], oldMAC[5],
			m.arpSenderMAC[0], m.arpSenderMAC[1], m.arpSenderMAC[2], m.arpSenderMAC[3], m.arpSenderMAC[4], m.arpSenderMAC[5]),
		Evidence: fmt.Sprintf("arp op=%d interface index %d", m.arpOp, m.interfaceIndex),
	})
}

func (a *packetAnalytics) observeAuthHandshake(source netip.Addr, port uint16, svc string, ifindex int, now time.Time) {
	if !source.IsValid() || source.IsLoopback() {
		return
	}
	key := sshBurstKey{source: source, port: port, ifindex: ifindex}
	group := a.authBursts[key]
	if group == nil {
		if len(a.authBursts) == packetGroupLimit {
			a.stateDrops++
			return
		}
		group = &sshBurstGroup{}
		a.authBursts[key] = group
	}
	if now.Sub(group.alerted) < packetScanWindow {
		return
	}
	group.last = now
	cutoff := now.Add(-packetSSHBurstWindow)
	free, count := -1, 0
	for i, ts := range group.hits {
		if !ts.After(cutoff) {
			free = i
			continue
		}
		count++
	}
	if free >= 0 {
		group.hits[free] = now
	}
	if count+1 < packetSSHBurstThreshold {
		return
	}
	group.alerted = now
	// Completed 3-way TCP handshakes prove the remote source address is not
	// blindly spoofed, so this finding can legitimately corroborate correlation.
	a.emitVerified(Finding{
		Class: "netscan.packet.service-bruteforce", Score: 6, Technique: techBruteForce,
		Peer: source.String(), Port: int(port),
		Detail:   fmt.Sprintf("Observed source %s complete %d %s (port %d) TCP handshakes within %s", source, packetSSHBurstThreshold, svc, port, packetSSHBurstWindow),
		Evidence: fmt.Sprintf("interface index %d, %s rolling window (completed handshakes)", ifindex, packetSSHBurstWindow),
	})
}

func (a *packetAnalytics) probe(src, dst netip.AddrPort, index int, kind packetProbe, now time.Time) {
	a.addScanTarget(packetScanKey{source: src.Addr(), host: dst.Addr(), ifindex: index, probe: kind},
		netip.AddrPortFrom(netip.Addr{}, dst.Port()), now)
	a.addScanTarget(packetScanKey{source: src.Addr(), port: dst.Port(), ifindex: index, probe: kind},
		netip.AddrPortFrom(dst.Addr(), 0), now)
}

func (a *packetAnalytics) addScanTarget(key packetScanKey, target netip.AddrPort, now time.Time) {
	group := a.scans[key]
	if group == nil {
		if len(a.scans) == packetGroupLimit {
			a.stateDrops++
			return
		}
		group = &packetScanGroup{}
		a.scans[key] = group
	}
	if now.Sub(group.alerted) < packetScanWindow {
		return
	}
	group.last = now
	cutoff := now.Add(-packetScanWindow)
	free, count := -1, 0
	for i, seen := range group.targets {
		if !seen.at.After(cutoff) {
			free = i
			continue
		}
		if seen.endpoint == target {
			group.targets[i].at = now
			return
		}
		count++
	}
	if free < 0 {
		return
	}
	group.targets[free] = packetTarget{endpoint: target, at: now}
	if count+1 < packetScanTargets {
		return
	}
	group.alerted = now
	scope := fmt.Sprintf("%d ports on %s", packetScanTargets, key.host)
	if !key.host.IsValid() {
		scope = fmt.Sprintf("%d hosts on port %d", packetScanTargets, key.port)
	}
	a.emit(Finding{
		Class: "netscan.packet." + packetProbeClasses[key.probe], Score: 6, Technique: techDiscovery,
		Peer: key.source.String(), Port: int(key.port),
		Detail:   fmt.Sprintf("Observed source %s targeted %s with %s", key.source, scope, packetProbeDetails[key.probe]),
		Evidence: fmt.Sprintf("interface index %d, %s rolling window", key.ifindex, packetScanWindow),
	})
}

func (a *packetAnalytics) observeSSHBurst(source netip.Addr, ifindex int, now time.Time) {
	if !source.IsValid() || source.IsLoopback() {
		return
	}
	key := sshBurstKey{source: source, port: 22, ifindex: ifindex}
	group := a.sshBursts[key]
	if group == nil {
		if len(a.sshBursts) == packetGroupLimit {
			a.stateDrops++
			return
		}
		group = &sshBurstGroup{}
		a.sshBursts[key] = group
	}
	if now.Sub(group.alerted) < packetScanWindow {
		return
	}
	group.last = now
	cutoff := now.Add(-packetSSHBurstWindow)
	free, count := -1, 0
	for i, ts := range group.hits {
		if !ts.After(cutoff) {
			free = i
			continue
		}
		count++
	}
	if free >= 0 {
		group.hits[free] = now
	}
	if count+1 < packetSSHBurstThreshold {
		return
	}
	group.alerted = now
	a.emit(Finding{
		Class: "netscan.packet.ssh-bruteforce", Score: 6, Technique: techBruteForce,
		Peer: source.String(), Port: 22,
		Detail:   fmt.Sprintf("Observed source %s initiate %d SSH (port 22) connection attempts within %s", source, packetSSHBurstThreshold, packetSSHBurstWindow),
		Evidence: fmt.Sprintf("interface index %d, %s rolling window", ifindex, packetSSHBurstWindow),
	})
}

func (a *packetAnalytics) sweep(now time.Time) {
	if now.Sub(a.lastSweep) < time.Second {
		return
	}
	a.lastSweep = now
	clear(a.halfOpen)
	for key, f := range a.flows {
		switch f.phase {
		case flowOpen, flowClosing:
			life := packetFlowLife
			if f.phase == flowClosing {
				life = packetPendingLife
			}
			if now.Sub(f.updated) >= life {
				delete(a.flows, key)
			}
		case flowUntrackedACK:
			if now.Sub(f.seen) >= packetHandshakeGrace {
				a.probe(key.remote, key.local, key.ifindex, probeACK, now)
				delete(a.flows, key)
			}
		default:
			age := now.Sub(f.seen)
			if age >= packetHandshakeGrace {
				if !f.probeCounted {
					if !f.initiatorOutbound {
						a.probe(key.remote, key.local, key.ifindex, probeSYN, now)
					} else {
						a.probe(key.local, key.remote, key.ifindex, probeOutboundSYN, now)
					}
					f.probeCounted = true
					a.flows[key] = f
				}
				// Require a SYN-ACK from the service so filtered or closed
				// ports alone cannot appear to have half-open connections.
				if !f.initiatorOutbound && age < packetPendingLife && f.phase == flowSYNACK {
					a.halfOpen[packetService{key.local, key.ifindex}]++
				}
			}
			if age >= packetPendingLife {
				delete(a.flows, key)
			}
		}
	}
	for key, last := range a.floodAlerts {
		if now.Sub(last) >= packetScanWindow {
			delete(a.floodAlerts, key)
		}
	}
	for service, count := range a.halfOpen {
		if count < packetFloodThreshold || !a.floodAlerts[service].IsZero() {
			continue
		}
		if len(a.floodAlerts) == packetGroupLimit {
			a.stateDrops++
			break
		}
		a.floodAlerts[service] = now
		a.emit(Finding{
			Class: "netscan.packet.syn-flood", Score: 7, Technique: "T1498.001", Port: int(service.endpoint.Port()),
			Detail:   fmt.Sprintf("Observed at least %d unanswered SYN-ACKs for %s", packetFloodThreshold, service.endpoint),
			Evidence: fmt.Sprintf("interface index %d, handshake incomplete after %s", service.ifindex, packetHandshakeGrace),
		})
	}
	for key, group := range a.scans {
		if now.Sub(group.last) >= packetScanWindow {
			delete(a.scans, key)
		}
	}
	for key, group := range a.sshBursts {
		if now.Sub(group.last) >= packetScanWindow {
			delete(a.sshBursts, key)
		}
	}
	for key, group := range a.authBursts {
		if now.Sub(group.last) >= packetScanWindow {
			delete(a.authBursts, key)
		}
	}
	for peer, v := range a.peerVol {
		if now.Sub(v.last) >= packetScanWindow {
			delete(a.peerVol, peer)
		}
	}
	for base, st := range a.dnsTunnels {
		if now.Sub(st.last) >= packetScanWindow {
			delete(a.dnsTunnels, base)
		}
	}
	for peer, st := range a.icmpTunnels {
		if now.Sub(st.last) >= packetScanWindow {
			delete(a.icmpTunnels, peer)
		}
	}
	for k, e := range a.wireARP {
		if now.Sub(e.last) >= packetScanWindow {
			delete(a.wireARP, k)
		}
	}
	for sni, ts := range a.dohAlerted {
		if now.Sub(ts) >= packetScanWindow {
			delete(a.dohAlerted, sni)
		}
	}
	for k, ts := range a.ja3Alerted {
		if now.Sub(ts) >= packetScanWindow {
			delete(a.ja3Alerted, k)
		}
	}
	for k, tr := range a.tlsBeacons {
		if now.Sub(tr.last) >= packetScanWindow {
			delete(a.tlsBeacons, k)
		}
	}
	nxCutoff := now.Add(-time.Minute)
	for name, ts := range a.nxdomain {
		if ts.Before(nxCutoff) {
			delete(a.nxdomain, name)
		}
	}
}
