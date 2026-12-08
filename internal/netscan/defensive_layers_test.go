package netscan

import (
	"fmt"
	"net/netip"
	"testing"
	"time"
)

func hasNetClass(findings []Finding, class string) bool {
	for _, f := range findings {
		if f.Class == class {
			return true
		}
	}
	return false
}

func TestDefensiveNetworkLayerChecks(t *testing.T) {
	socks := []Socket{
		// Rogue SSH listener on port 22 from /tmp.
		{Proto: "tcp", State: stateListen, Local: Endpoint{IP: "0.0.0.0", Port: 22}, PID: 10, Comm: "evilsshd", Exe: "/tmp/evilsshd"},
		// Legitimate system sshd on port 22 (different namespace/test — must NOT trigger rogue-ssh).
		{Proto: "tcp", State: stateListen, Local: Endpoint{IP: "127.0.0.1", Port: 22}, PID: 11, Comm: "sshd", Exe: "/usr/sbin/sshd", NetNS: "ns2"},
		// Non-system binary connecting out to SSH port 22.
		{Proto: "tcp", State: stateEstablished, Local: Endpoint{IP: "10.0.0.2", Port: 41000}, Remote: Endpoint{IP: "198.51.100.5", Port: 22}, PID: 12, Comm: "lateral", Exe: "/tmp/lateral"},
		// Legitimate ssh client connecting to port 22 (must NOT trigger ssh-nonclient).
		{Proto: "tcp", State: stateEstablished, Local: Endpoint{IP: "10.0.0.2", Port: 41001}, Remote: Endpoint{IP: "198.51.100.6", Port: 22}, PID: 13, Comm: "ssh", Exe: "/usr/bin/ssh"},
		// Wine external listener + Cobalt Strike handler egress.
		{Proto: "tcp", State: stateListen, Local: Endpoint{IP: "0.0.0.0", Port: 8444}, PID: 14, Comm: "beacon.exe", Exe: "/usr/bin/wine64-preloader"},
		{Proto: "tcp", State: stateEstablished, Local: Endpoint{IP: "10.0.0.2", Port: 42000}, Remote: Endpoint{IP: "198.51.100.7", Port: 50050}, PID: 14, Comm: "beacon.exe", Exe: "/usr/bin/wine64-preloader"},
		// IMDS metadata SSRF from python3 vs exempt cloud-init.
		{Proto: "tcp", State: stateEstablished, Local: Endpoint{IP: "10.0.0.2", Port: 43000}, Remote: Endpoint{IP: "169.254.169.254", Port: 80}, PID: 15, Comm: "python3", Exe: "/usr/bin/python3"},
		{Proto: "tcp", State: stateEstablished, Local: Endpoint{IP: "10.0.0.2", Port: 43001}, Remote: Endpoint{IP: "169.254.169.254", Port: 80}, PID: 16, Comm: "cloud-init", Exe: "/usr/bin/cloud-init"},
		// Tor egress + SOCKS listener.
		{Proto: "tcp", State: stateEstablished, Local: Endpoint{IP: "127.0.0.1", Port: 44000}, Remote: Endpoint{IP: "127.0.0.1", Port: 9050}, PID: 17, Comm: "implant", Exe: "/tmp/implant"},
		{Proto: "tcp", State: stateListen, Local: Endpoint{IP: "0.0.0.0", Port: 1080}, PID: 18, Comm: "gost", Exe: "/tmp/gost"},
		// Dual-role pivot proxy (chisel holding listener + external connection).
		{Proto: "tcp", State: stateListen, Local: Endpoint{IP: "127.0.0.1", Port: 9998}, PID: 19, Comm: "chisel", Exe: "/tmp/chisel"},
		{Proto: "tcp", State: stateEstablished, Local: Endpoint{IP: "10.0.0.2", Port: 45000}, Remote: Endpoint{IP: "198.51.100.9", Port: 8000}, PID: 19, Comm: "chisel", Exe: "/tmp/chisel"},
		// Benign dual-role nginx must NOT trigger pivot-proxy.
		{Proto: "tcp", State: stateListen, Local: Endpoint{IP: "0.0.0.0", Port: 80}, PID: 20, Comm: "nginx", Exe: "/usr/sbin/nginx"},
		{Proto: "tcp", State: stateEstablished, Local: Endpoint{IP: "10.0.0.2", Port: 45001}, Remote: Endpoint{IP: "198.51.100.10", Port: 443}, PID: 20, Comm: "nginx", Exe: "/usr/sbin/nginx"},
	}

	// Add 8 distinct SSH peers for brute-force sweep on PID 21.
	for i := 1; i <= 8; i++ {
		socks = append(socks, Socket{
			Proto: "tcp", State: stateSynSent,
			Local:  Endpoint{IP: "10.0.0.2", Port: 50000 + i},
			Remote: Endpoint{IP: fmt.Sprintf("198.51.100.%d", 100+i), Port: 22},
			PID:    21, Comm: "scanner", Exe: "/tmp/scanner",
		})
	}

	findings := detect(socks, Options{})
	for _, want := range []string{
		"netscan.listen.rogue-ssh",
		"netscan.egress.ssh-nonclient",
		"netscan.listen.wine-external",
		"netscan.egress.wine-suspicious",
		"netscan.egress.imds-metadata",
		"netscan.egress.tor-proxy",
		"netscan.listen.socks-proxy",
		"netscan.tunnel.pivot-proxy",
		"netscan.sweep.ssh-bruteforce",
	} {
		if !hasNetClass(findings, want) {
			t.Errorf("missing expected network finding class %q", want)
		}
	}

	for _, f := range findings {
		if f.Class == "netscan.listen.rogue-ssh" && f.PID == 11 {
			t.Errorf("legitimate system sshd falsely flagged as rogue-ssh: %+v", f)
		}
		if f.Class == "netscan.egress.ssh-nonclient" && f.PID == 13 {
			t.Errorf("legitimate ssh client falsely flagged: %+v", f)
		}
		if f.Class == "netscan.egress.imds-metadata" && f.PID == 16 {
			t.Errorf("cloud-init falsely flagged for IMDS access: %+v", f)
		}
		if f.Class == "netscan.tunnel.pivot-proxy" && f.PID == 20 {
			t.Errorf("nginx falsely flagged as pivot-proxy: %+v", f)
		}
	}
}

func TestPacketSSHBruteForceBurst(t *testing.T) {
	a := newPacketAnalytics()
	base := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	srcIP := netip.MustParseAddr("203.0.113.55")
	dst := netip.AddrPortFrom(netip.MustParseAddr("10.0.0.2"), 22)

	// Retransmits on the same client port must not trigger the burst.
	for i := 0; i < 25; i++ {
		a.observe(packetMetadata{
			src: netip.AddrPortFrom(srcIP, 40000), dst: dst,
			flags: tcpSYN, seq: 100, interfaceIndex: 2,
		}, base.Add(time.Duration(i)*time.Second))
	}
	if len(a.alerts) != 0 {
		t.Fatalf("SYN retransmits on same port triggered burst: %+v", a.alerts)
	}

	// 20 distinct new connections within 60s trigger netscan.packet.ssh-bruteforce.
	for i := 1; i <= packetSSHBurstThreshold; i++ {
		a.observe(packetMetadata{
			src: netip.AddrPortFrom(srcIP, uint16(41000+i)), dst: dst,
			flags: tcpSYN, seq: uint32(1000 + i), interfaceIndex: 2,
		}, base.Add(time.Duration(i)*time.Second))
	}
	if !hasNetClass(a.alerts, "netscan.packet.ssh-bruteforce") {
		t.Fatalf("expected netscan.packet.ssh-bruteforce alert, got %+v", a.alerts)
	}
}
