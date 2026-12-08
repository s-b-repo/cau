package netscan

import (
	"fmt"
	"net/netip"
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
)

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
)

var packetProbeClasses = [...]string{"syn-scan", "ack-scan", "stealth-scan", "udp-scan"}
var packetProbeDetails = [...]string{
	"TCP SYN attempts without a completed handshake",
	"TCP ACK-only packets outside observed connections",
	"TCP FIN, NULL, Xmas or conflicting flags outside observed connections",
	"UDP attempts with matching ICMP port-unreachable responses",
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
	ifindex int
}

type sshBurstGroup struct {
	hits          [packetSSHBurstThreshold]time.Time
	last, alerted time.Time
}

type packetAnalytics struct {
	flows                  map[packetFlowKey]packetFlow
	scans                  map[packetScanKey]*packetScanGroup
	sshBursts              map[sshBurstKey]*sshBurstGroup
	floodAlerts            map[packetService]time.Time
	halfOpen               map[packetService]int
	lastSweep              time.Time
	alerts                 []Finding
	stateDrops, alertDrops uint64
}

func newPacketAnalytics() packetAnalytics {
	return packetAnalytics{
		flows: make(map[packetFlowKey]packetFlow), scans: make(map[packetScanKey]*packetScanGroup),
		sshBursts:   make(map[sshBurstKey]*sshBurstGroup),
		floodAlerts: make(map[packetService]time.Time), halfOpen: make(map[packetService]int),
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

func (a *packetAnalytics) remember(key packetFlowKey, f packetFlow) {
	if _, found := a.flows[key]; !found && len(a.flows) == packetFlowLimit {
		a.stateDrops++
		return
	}
	a.flows[key] = f
}

func (a *packetAnalytics) observe(m packetMetadata, now time.Time) {
	if m.udpReject {
		a.probe(m.src, m.dst, m.interfaceIndex, probeUDP, now)
		return
	}

	local, remote := m.dst, m.src
	if m.outbound {
		local, remote = m.src, m.dst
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
			if !f.initiatorOutbound && !f.probeCounted {
				a.probe(remote, local, key.ifindex, probeSYN, now)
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
	key := sshBurstKey{source: source, ifindex: ifindex}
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
			if !f.initiatorOutbound && age >= packetHandshakeGrace {
				if !f.probeCounted {
					a.probe(key.remote, key.local, key.ifindex, probeSYN, now)
					f.probeCounted = true
					a.flows[key] = f
				}
				// Require a SYN-ACK from the service so filtered or closed
				// ports alone cannot appear to have half-open connections.
				if age < packetPendingLife && f.phase == flowSYNACK {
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
}
