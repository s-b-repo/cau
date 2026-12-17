package netscan

import (
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"

	"github.com/s-b-repo/cau/internal/intel"
	"github.com/s-b-repo/cau/internal/procscan"
)

// ClassWatchlistEgress identifies connections flagged through external intel.
const ClassWatchlistEgress = "netscan.egress.watchlist"

// ClassDeletedExecutable reports socket ownership after an executable was unlinked.
const ClassDeletedExecutable = "netscan.exe.deleted"

// handlerPorts are the default listen ports of the common reverse-shell and
// implant handlers (Metasploit, the shell one-liners that circulate, a few
// botnet families). A developer can bind any of them, so a handler port is
// never more than context: it is scored low on purpose and reaches the
// reporting threshold only next to something else about the same process.
var handlerPorts = map[int]string{
	1337: "handler", 4444: "metasploit default", 4445: "metasploit default",
	5554: "handler", 6666: "handler", 7777: "handler", 9001: "handler",
	9999: "handler", 12345: "handler", 31337: "handler", 50050: "cobalt-strike",
	53413: "implant",
}

// sshServerComms are legitimate SSH daemon or port-forwarding system binaries
// expected to bind TCP port 22.
var sshServerComms = map[string]bool{
	"sshd": true, "sshd-session": true, "dropbear": true, "systemd": true,
	"docker-proxy": true, "containerd": true, "ssh": true,
}

// imdsAgentComms are cloud guest agents whose normal job is reading instance
// metadata from 169.254.169.254 / fd00:ec2::254.
var imdsAgentComms = map[string]bool{
	"cloud-init": true, "waagent": true, "google_guest_ag": true,
	"google_guest_agent": true, "amazon-ssm-agen": true, "amazon-ssm-agent": true,
	"ecs-agent": true, "systemd-network": true, "systemd-networkd": true,
	"dhclient": true, "NetworkManager": true,
}

// dualRoleBenignComms are system daemons, proxies, browsers, databases, and
// development servers that routinely hold both a listener and external outbound
// connections at the same time.
var dualRoleBenignComms = map[string]bool{
	"systemd": true, "sshd": true, "sshd-session": true,
	"dockerd": true, "docker-proxy": true, "containerd": true, "tailscaled": true,
	"nginx": true, "apache2": true, "httpd": true, "caddy": true,
	"haproxy": true, "envoy": true, "traefik": true,
	"postgres": true, "mysqld": true, "mariadbd": true, "redis-server": true, "mongod": true,
	"node": true, "java": true, "beam.smp": true,
	"firefox": true, "chrome": true, "chromium": true, "brave": true,
	"code": true, "code-server": true, "syncthing": true, "tor": true,
	"avahi-daemon": true, "cupsd": true, "smbd": true, "named": true,
	"unbound": true, "dnsmasq": true, "transmission-da": true, "qbittorrent": true,
	"kdeconnectd": true, "spotify": true, "steam": true,
}

var torPorts = map[int]bool{9050: true, 9051: true, 9150: true}
var socksPorts = map[int]bool{1080: true, 1081: true, 9050: true, 9051: true, 9150: true}

const sweepSSHPeers = 8

// resolverComms are the programs whose job is DNS. One of them talking to a
// nameserver, over any protocol, is the system working as configured.
var resolverComms = map[string]bool{
	"systemd-resolve": true, "systemd-resolved": true, "resolved": true,
	"dnsmasq": true, "named": true, "unbound": true, "nscd": true,
	"dnscrypt-proxy": true, "stubby": true, "knot-resolver": true, "kresd": true,
	"pdns_recursor": true, "coredns": true, "avahi-daemon": true,
}

// publicResolvers are the nameservers a host is routinely, legitimately pointed
// at. A resolv.conf naming one of these is normal; one naming some other
// address outside the local networks is the signal.
var publicResolvers = map[string]bool{
	"8.8.8.8": true, "8.8.4.4": true, "1.1.1.1": true, "1.0.0.1": true,
	"9.9.9.9": true, "149.112.112.112": true, "208.67.222.222": true,
	"208.67.220.220": true, "76.76.2.0": true, "94.140.14.14": true,
	"2001:4860:4860::8888": true, "2001:4860:4860::8844": true,
	"2606:4700:4700::1111": true, "2606:4700:4700::1001": true,
	"2620:fe::fe": true, "2620:fe::9": true,
}

// sweepPending is how many connections one process may have in flight before
// the shape is service discovery rather than an application opening sockets. A
// browser loading a page holds a handful; a sweep holds dozens.
const sweepPending = 12

// sweepPeers is the distinct-peer count at which even completed connections
// from a process no package installed look like enumeration.
const sweepPeers = 64

// detectCtx is everything the per-socket analytics need besides the socket.
type detectCtx struct {
	feed      *intel.Feed
	resolvers map[string]bool
	watch     map[string]string
	native    bool
}

func detect(socks []Socket, opts Options) []Finding {
	ctx := detectCtx{feed: opts.Intel, resolvers: map[string]bool{}, watch: opts.Watch}
	for _, r := range Resolvers(etcRoot(opts)) {
		ctx.resolvers[r] = true
	}
	var out []Finding
	for s := range socketsByHolder(socks) {
		if isCapture(s.Proto) {
			if opts.Packet != nil && opts.Packet.inode != "" && s.Proto == protoPacket && s.Inode == opts.Packet.inode {
				continue
			}
			out = append(out, captureFindings(s)...)
			continue
		}
		out = append(out, socketFindings(s, ctx)...)
	}
	out = append(out, sweepFindings(socks)...)
	out = append(out, tunnelFindings(socks)...)
	return append(out, sharedPortFindings(socks)...)
}

// sharedPortFindings is the per-port binder reconciliation (NOVEL-003): two
// listeners on one port, in one network namespace, that are not the same
// program. The port-sharing shape is how a bind shell coexists with the real
// service it hides behind, and the kernel's socket-group membership is in the
// table already: SO_REUSEPORT gives each binder its own socket, so the
// listeners are told apart by inode and by owner.
//
// The benign shapes are excluded by construction. One binary's own workers
// under SO_REUSEPORT share an executable, and workers are excluded; systemd
// socket activation is ONE socket handed to one service, not two binders; and
// a container's sockets live in that container's namespace, which the grouping
// is keyed by. What is left is two different programs answering on one port,
// which no ordinary service does — reported, never acted on, because the shape
// is the evidence and an operator can arrange it deliberately.
// sharedPortBenign are the ports where the protocol itself expects many
// binders, so two of them is the network working rather than a shape. UDP 5353
// is mDNS: every responder on the segment binds it with SO_REUSEPORT, and on a
// desktop host avahi-daemon and kdeconnectd both hold it as a matter of course.
// The first live measurement of this check produced that pair and nothing else,
// which is why the exclusion is here rather than in a tuning pass after release.
var sharedPortBenignPort = 5353

// benignSharedPort reports whether the protocol at this port expects many
// binders by design.
func benignSharedPort(proto string, port int) bool {
	return port == sharedPortBenignPort && (proto == "udp" || proto == "udp6")
}

func sharedPortFindings(socks []Socket) []Finding {
	type binder struct {
		exe string
		pid int
		at  string // the bound address, so the report can say which listener
	}
	// The group is keyed by proto, namespace and port; the port rides along
	// so the finding never re-parses a port back out of the key it made.
	type group struct {
		port int
		exes map[string]binder
	}
	byPort := map[string]*group{}
	for _, s := range socks {
		if !s.listening() || s.Local.Port == 0 {
			continue
		}
		if benignSharedPort(s.Proto, s.Local.Port) {
			continue // a port the protocol shares is not a shape
		}
		key := s.Proto + "/" + s.NetNS + ":" + strconv.Itoa(s.Local.Port)
		g := byPort[key]
		if g == nil {
			g = &group{port: s.Local.Port, exes: map[string]binder{}}
			byPort[key] = g
		}
		exe := TrimDeleted(s.Exe)
		if prev, ok := g.exes[exe]; ok {
			// Same executable again: a worker, an inherited descriptor, or a
			// dual-stack bind. One binder, however many sockets it holds.
			if prev.pid == 0 {
				prev.pid, prev.at = s.PID, s.Local.String()
				g.exes[exe] = prev
			}
			continue
		}
		g.exes[exe] = binder{exe: exe, pid: s.PID, at: s.Local.String()}
	}
	ports := make([]string, 0, len(byPort))
	for p := range byPort {
		ports = append(ports, p)
	}
	sort.Strings(ports)

	var out []Finding
	for _, key := range ports {
		g := byPort[key]
		if len(g.exes) < 2 {
			continue
		}
		// An unattributed listener counts as a second binder only when
		// something on the port is attributable: without root, another user's
		// process can hold a socket whose executable cannot be read, and one
		// nameless socket beside nothing else is not a reconciliation.
		named := 0
		for exe := range g.exes {
			if exe != "" {
				named++
			}
		}
		if named == 0 {
			continue
		}
		holders := make([]string, 0, len(g.exes))
		for _, exe := range sortedKeys(g.exes) {
			b := g.exes[exe]
			who := b.at + ": an unattributed listener (its holder was not readable)"
			if exe != "" {
				who = b.at + ": " + exe
				if b.pid > 0 {
					who += " pid " + strconv.Itoa(b.pid)
				}
			}
			holders = append(holders, who)
		}
		out = append(out, Finding{
			Class: "netscan.listen.shared-port", Score: 7, Technique: "",
			Detail: fmt.Sprintf("%s is held by %d binders that are not one program: %s. The port-sharing shape (the plan catalogues it as NOVEL-003): a bind shell can answer on the port of the service it hides behind",
				sharedPortLabel(key), len(holders), strings.Join(holders, "; ")),
			Evidence: sharedPortLabel(key), Port: g.port,
		})
	}
	return out
}

// sharedPortLabel renders the group as proto/address:port, so a dual-stack
// pair or two namespaces never render as the same unnamed port.
func sharedPortLabel(key string) string {
	slash := strings.IndexByte(key, '/')
	colon := strings.LastIndexByte(key, ':')
	if slash < 0 || colon < slash {
		return key
	}
	return key[:slash] + " " + key[slash+1:colon]
}

// socketFindings scores one socket. It is a pure function of the row and the
// context, which is what makes the policy testable without a host or an attack.
func socketFindings(s Socket, ctx detectCtx) []Finding {
	at := func(f Finding) Finding {
		f.PID, f.Exe, f.subj = s.PID, TrimDeleted(s.Exe), s.subject()
		f.StartTicks, f.ProcessExe = s.startTicks, s.Exe
		return f
	}
	var out []Finding
	listening := s.listening()
	remote := net.ParseIP(s.Remote.IP)
	local := net.ParseIP(s.Local.IP)
	// A peer on this host is inter-process communication that happens to use the
	// IP stack. It is not network presence, and flagging it would report every
	// database client on the machine.
	loopbackPeer := remote != nil && remote.IsLoopback()
	localOnly := listening && local != nil && local.IsLoopback()
	talking := s.State == stateEstablished || s.State == stateSynSent

	// An unlinked executable can be a service running through a package upgrade.
	// Reserve live fileless findings for anonymous memory and shared-memory paths.
	if s.ExeKind != "" && (talking || listening) {
		class, tech, what := "netscan.egress.fileless", techFileless+","+techAppLayer, "connected to "+s.Remote.String()
		if listening {
			class, tech, what = "netscan.listen.fileless", techFileless+","+techNonStdPort, "listening on "+s.Local.String()
		}
		if s.ExeKind == "deleted" {
			out = append(out, at(Finding{Class: ClassDeletedExecutable, Score: 6, Technique: techFileless,
				Detail:   fmt.Sprintf("%s is %s after its executable was unlinked", s.procName(), what),
				Evidence: s.Exe, Peer: s.peerAddr(), Port: s.port()}))
		} else {
			out = append(out, at(Finding{
				Class: class, Score: 9, Technique: tech, Live: true,
				Detail:   fmt.Sprintf("%s (%s executable, nothing on disk) is %s", s.procName(), s.ExeKind, what),
				Evidence: s.Exe, Peer: s.peerAddr(), Port: s.port(),
			}))
		}
	}

	if !s.sharedOwner && talking && !loopbackPeer && ctx.feed != nil {
		if hit, ok := ctx.feed.MatchHost(s.Remote.IP); ok {
			label := hit.Label
			if label == "" {
				label = "listed indicator"
			}
			out = append(out, at(Finding{
				Class: "netscan.egress.intel", Score: 9, Technique: techAppLayer, Definitive: true,
				Detail: fmt.Sprintf("%s is connected to %s, a known-bad %s in the feed: %s",
					s.procName(), s.Remote.String(), hit.Kind, truncate(label, 120)),
				Evidence: string(hit.Kind) + " " + hit.Value, Peer: s.peerAddr(), Port: s.port(),
			}))
		}
	}

	// An address somebody else has already identified. The score is enough to
	// be reported on its own, because the identification did not come from this
	// host's own guesswork — but it is not definitive here, since what the
	// other source knows cannot be checked from here.
	if why, ok := ctx.watch[remote.String()]; !s.sharedOwner && ok && talking && !loopbackPeer {
		out = append(out, at(Finding{
			Class: ClassWatchlistEgress, Score: 6, Technique: techAppLayer,
			Detail: fmt.Sprintf("%s is connected to %s, an address already identified elsewhere: %s",
				s.procName(), s.Remote.String(), truncate(why, 160)),
			Evidence: s.Remote.String(), Peer: s.peerAddr(), Port: s.Remote.Port,
		}))
	}

	switch {
	case listening && !localOnly && procscan.IsShellRelayOrExe(s.Comm, s.Exe):
		// nc, ncat, socat or telnet waiting for a peer. The program is the
		// behaviour: there is no configuration in which one of these is a
		// service, and the port it offers is whatever connects to it.
		out = append(out, at(Finding{
			Class: "netscan.listen.relay-tool", Score: 7, Technique: techUnixShell,
			Detail:   fmt.Sprintf("%s, a network relay, is listening on %s: the bind-shell shape", s.procName(), s.Local.String()),
			Evidence: s.Comm + " " + s.Local.String(), Port: s.Local.Port,
		}))
	case listening && !localOnly && procscan.IsInterpreterOrExe(s.Comm, s.Exe):
		out = append(out, at(Finding{
			Class: "netscan.listen.interpreter", Score: 4, Technique: techUnixShell,
			Detail:   fmt.Sprintf("the interpreter %s is listening on %s", s.procName(), s.Local.String()),
			Evidence: s.Comm + " " + s.Local.String(), Port: s.Local.Port,
		}))
	case !ctx.native && listening && s.wildcard() && s.Exe != "" && !procscan.SystemPath(TrimDeleted(s.Exe)):
		out = append(out, at(Finding{
			Class: "netscan.listen.nonsystem", Score: 3, Technique: techNonStdPort,
			Detail:   fmt.Sprintf("%s, which no package installed, is listening on every address at %s", s.procName(), s.Local.String()),
			Evidence: s.Exe, Port: s.Local.Port,
		}))
	}

	if listening && s.wildcard() {
		if svc, ok := exposedDatastorePorts[s.Local.Port]; ok {
			out = append(out, at(Finding{
				Class: "netscan.listen.exposed-service", Score: 5, Technique: "T1190",
				Detail:   fmt.Sprintf("%s exposes sensitive service %s on wildcard %s", s.procName(), svc, s.Local.String()),
				Evidence: s.Local.String(), Port: s.Local.Port,
			}))
		}
	}

	if talking && !loopbackPeer && procscan.IsShellRelayOrExe(s.Comm, s.Exe) {
		out = append(out, at(Finding{
			Class: "netscan.egress.relay-tool", Score: 5, Technique: techUnixShell,
			Detail:   fmt.Sprintf("%s, a network relay, is connected out to %s", s.procName(), s.Remote.String()),
			Evidence: s.Comm + " → " + s.Remote.String(), Peer: s.peerAddr(), Port: s.Remote.Port,
		}))
	} else if talking && !loopbackPeer && procscan.IsInterpreterOrExe(s.Comm, s.Exe) && !ordinaryWebOrAdminPort[s.Remote.Port] {
		// Interactive shell/interpreter talking to a non-web external port
		// (reverse shell / C2 shape, excluding 80/443/53/22/8080/8443).
		out = append(out, at(Finding{
			Class: "netscan.egress.interpreter", Score: 5, Technique: techUnixShell,
			Detail:   fmt.Sprintf("interpreter %s holds an external connection to non-web port %s", s.procName(), s.Remote.String()),
			Evidence: s.Comm + " → " + s.Remote.String(), Peer: s.peerAddr(), Port: s.Remote.Port,
		}))
	}

	if what, ok := handlerPorts[s.Remote.Port]; ok && talking && !loopbackPeer {
		out = append(out, at(Finding{
			Class: "netscan.egress.handler-port", Score: 3, Technique: techNonStdPort,
			Detail:   fmt.Sprintf("%s is connected to %s, the %s port", s.procName(), s.Remote.String(), what),
			Evidence: s.Remote.String(), Peer: s.peerAddr(), Port: s.Remote.Port,
		}))
	}
	if what, ok := handlerPorts[s.Local.Port]; ok && listening && !localOnly {
		out = append(out, at(Finding{
			Class: "netscan.listen.handler-port", Score: 4, Technique: techNonStdPort,
			Detail:   fmt.Sprintf("%s is listening on %s, the %s port", s.procName(), s.Local.String(), what),
			Evidence: s.Local.String(), Port: s.Local.Port,
		}))
	}

	out = append(out, sshWineProxyFindings(s, ctx, at, listening, localOnly, talking, loopbackPeer)...)

	if !ctx.native {
		out = append(out, dnsFindings(s, ctx, at)...)
	}
	return out
}

// sshWineProxyFindings adds defensive network-plane analytics for SSH abuse,
// Wine/Proton Windows-on-Linux network activity, cloud IMDS metadata SSRF, and
// Tor/SOCKS proxy listeners and egress.
func sshWineProxyFindings(s Socket, ctx detectCtx, at func(Finding) Finding, listening, localOnly, talking, loopbackPeer bool) []Finding {
	var out []Finding
	cleanExe := TrimDeleted(s.Exe)
	commLower := strings.ToLower(s.Comm)
	isTCP := strings.HasPrefix(s.Proto, "tcp")
	isWine := procscan.IsWineRuntime(s.Comm, cleanExe)
	nonSystem := !ctx.native && cleanExe != "" && !procscan.SystemPath(cleanExe)

	// 1) Rogue SSH listener on TCP port 22.
	if isTCP && listening && s.Local.Port == 22 && s.PID > 0 {
		if !sshServerComms[commLower] || nonSystem {
			out = append(out, at(Finding{
				Class: "netscan.listen.rogue-ssh", Score: 8, Technique: techSSH,
				Detail:   fmt.Sprintf("%s is listening on TCP port 22 (SSH) without being a system SSH daemon", s.procName()),
				Evidence: s.Local.String() + " " + cleanExe, Port: 22,
			}))
		}
	}

	// 2) Unexpected outbound SSH connection (port 22) from Wine, relays, or non-system binaries.
	if isTCP && talking && !loopbackPeer && s.Remote.Port == 22 && s.PID > 0 && !procscan.IsSSHClient(s.Comm) && !sshServerComms[commLower] {
		switch {
		case isWine || nonSystem || procscan.IsShellRelay(s.Comm):
			out = append(out, at(Finding{
				Class: "netscan.egress.ssh-nonclient", Score: 5, Technique: techSSH,
				Detail:   fmt.Sprintf("%s (not an SSH client) is connected to SSH on %s", s.procName(), s.Remote.String()),
				Evidence: s.Comm + " → " + s.Remote.String(), Peer: s.peerAddr(), Port: 22,
			}))
		case procscan.IsInterpreter(s.Comm):
			out = append(out, at(Finding{
				Class: "netscan.egress.ssh-nonclient", Score: 3, Technique: techSSH,
				Detail:   fmt.Sprintf("the interpreter %s is connected directly to SSH on %s", s.procName(), s.Remote.String()),
				Evidence: s.Comm + " → " + s.Remote.String(), Peer: s.peerAddr(), Port: 22,
			}))
		}
	}

	// 3) Wine / Proton Windows-on-Linux network activity.
	if isWine && s.PID > 0 {
		if listening && !localOnly {
			out = append(out, at(Finding{
				Class: "netscan.listen.wine-external", Score: 6, Technique: techNonStdPort,
				Detail:   fmt.Sprintf("Wine process %s is listening on non-loopback address %s", s.procName(), s.Local.String()),
				Evidence: s.Local.String(), Port: s.Local.Port,
			}))
		}
		if talking && !loopbackPeer {
			if what, ok := handlerPorts[s.Remote.Port]; ok {
				out = append(out, at(Finding{
					Class: "netscan.egress.wine-suspicious", Score: 6, Technique: techAppLayer,
					Detail:   fmt.Sprintf("Wine process %s is connected to %s (%s port)", s.procName(), s.Remote.String(), what),
					Evidence: s.Remote.String(), Peer: s.peerAddr(), Port: s.Remote.Port,
				}))
			} else if s.Remote.Port != 80 && s.Remote.Port != 443 && s.Remote.Port != 53 && s.Remote.Port != 8080 && s.Remote.Port != 8443 {
				out = append(out, at(Finding{
					Class: "netscan.egress.wine-suspicious", Score: 3, Technique: techAppLayer,
					Detail:   fmt.Sprintf("Wine process %s holds an external connection to non-web port %s", s.procName(), s.Remote.String()),
					Evidence: s.Remote.String(), Peer: s.peerAddr(), Port: s.Remote.Port,
				}))
			}
		}
	}

	// 4) Cloud Instance Metadata Service (IMDS) SSRF / credential theft.
	if talking && isIMDSAddress(s.Remote.IP) && !imdsAgentComms[s.Comm] {
		score := 3
		if nonSystem || isWine || procscan.IsInterpreter(s.Comm) || procscan.IsShellRelay(s.Comm) {
			score = 6
		}
		out = append(out, at(Finding{
			Class: "netscan.egress.imds-metadata", Score: score, Technique: techIMDS,
			Detail:   fmt.Sprintf("%s is contacting the cloud instance metadata service (%s)", s.procName(), s.Remote.String()),
			Evidence: s.Remote.String(), Peer: s.peerAddr(), Port: s.Remote.Port,
		}))
	}

	// 5) Tor & SOCKS proxy listeners and egress.
	if isTCP && talking && torPorts[s.Remote.Port] && commLower != "tor" && commLower != "tor-browser" {
		score := 4
		if nonSystem || isWine || procscan.IsInterpreter(s.Comm) || procscan.IsShellRelay(s.Comm) {
			score = 5
		}
		out = append(out, at(Finding{
			Class: "netscan.egress.tor-proxy", Score: score, Technique: techMultiHopProxy,
			Detail:   fmt.Sprintf("%s is connecting to Tor SOCKS/control port %s", s.procName(), s.Remote.String()),
			Evidence: s.Remote.String(), Peer: s.peerAddr(), Port: s.Remote.Port,
		}))
	}
	if isTCP && listening && socksPorts[s.Local.Port] && commLower != "tor" && s.PID > 0 {
		score := 4
		if !localOnly || nonSystem || procscan.IsTunnelTool(s.Comm) || procscan.IsShellRelay(s.Comm) {
			score = 6
		}
		out = append(out, at(Finding{
			Class: "netscan.listen.socks-proxy", Score: score, Technique: techProxy,
			Detail:   fmt.Sprintf("%s is listening on SOCKS/Tor proxy port %s", s.procName(), s.Local.String()),
			Evidence: s.Local.String(), Port: s.Local.Port,
		}))
	}

	return out
}

func isIMDSAddress(ip string) bool {
	return ip == "169.254.169.254" || strings.EqualFold(ip, "fd00:ec2::254")
}

// tunnelFindings detects dual-role pivot/proxy processes: a single process
// holding both a TCP listener and an external established TCP connection at the
// same time, excluding known legitimate daemons/browsers/servers.
func tunnelFindings(socks []Socket) []Finding {
	type role struct {
		listenAddr string
		listenPort int
		remoteAddr string
		remotePeer string
		exe, comm  string
		startTicks uint64
	}
	byPID := map[int]*role{}
	for s := range socketsByHolder(socks) {
		if s.PID == 0 || !strings.HasPrefix(s.Proto, "tcp") {
			continue
		}
		r := byPID[s.PID]
		if r == nil {
			r = &role{exe: s.Exe, comm: s.Comm, startTicks: s.startTicks}
			byPID[s.PID] = r
		}
		if s.listening() && r.listenAddr == "" {
			r.listenAddr = s.Local.String()
			r.listenPort = s.Local.Port
		}
		if s.State == stateEstablished && r.remoteAddr == "" {
			if ip := net.ParseIP(s.Remote.IP); ip != nil && !ip.IsLoopback() {
				r.remoteAddr = s.Remote.String()
				r.remotePeer = s.Remote.IP
			}
		}
	}

	pids := make([]int, 0, len(byPID))
	for pid := range byPID {
		pids = append(pids, pid)
	}
	sort.Ints(pids)

	var out []Finding
	for _, pid := range pids {
		r := byPID[pid]
		if r.listenAddr == "" || r.remoteAddr == "" {
			continue
		}
		if dualRoleBenignComms[r.comm] {
			continue
		}
		exe := TrimDeleted(r.exe)
		name := r.comm + " pid " + strconv.Itoa(pid)
		switch {
		case procscan.IsTunnelTool(r.comm) || procscan.IsShellRelay(r.comm):
			out = append(out, Finding{
				Class: "netscan.tunnel.pivot-proxy", Score: 7, Technique: techProtoTunnel,
				Detail:   fmt.Sprintf("%s holds both a listener (%s) and an external connection (%s): active tunnel/pivot proxy", name, r.listenAddr, r.remoteAddr),
				Evidence: r.listenAddr + " <-> " + r.remoteAddr,
				PID:      pid, Exe: exe, StartTicks: r.startTicks, ProcessExe: r.exe,
				Peer: r.remotePeer, Port: r.listenPort,
			})
		case exe != "" && !procscan.SystemPath(exe):
			out = append(out, Finding{
				Class: "netscan.tunnel.pivot-proxy", Score: 6, Technique: techProtoTunnel,
				Detail:   fmt.Sprintf("non-system binary %s holds both a listener (%s) and an external connection (%s)", name, r.listenAddr, r.remoteAddr),
				Evidence: r.listenAddr + " <-> " + r.remoteAddr,
				PID:      pid, Exe: exe, StartTicks: r.startTicks, ProcessExe: r.exe,
				Peer: r.remotePeer, Port: r.listenPort,
			})
		case strings.EqualFold(r.comm, "ssh") || strings.EqualFold(r.comm, "autossh"):
			out = append(out, Finding{
				Class: "netscan.tunnel.ssh-forward", Score: 4, Technique: techProtoTunnel,
				Detail:   fmt.Sprintf("%s is holding local listener %s alongside remote SSH session %s (SSH port/SOCKS forward)", name, r.listenAddr, r.remoteAddr),
				Evidence: r.listenAddr + " <-> " + r.remoteAddr,
				PID:      pid, Exe: exe, StartTicks: r.startTicks, ProcessExe: r.exe,
				Peer: r.remotePeer, Port: r.listenPort,
			})
		}
	}
	return out
}

// dnsFindings scores the DNS plane as seen from one socket.
//
// A process sending to port 53 is NOT a signal: glibc's resolver runs inside
// every program that looks up a name, so the whole host does it. The signal is a
// query sent somewhere the host was never configured to send one, which is what
// a tunnel to an operator-run nameserver looks like, and an encrypted-DNS
// connection from a program whose job is not DNS.
func dnsFindings(s Socket, ctx detectCtx, at func(Finding) Finding) []Finding {
	if s.State != stateEstablished && !(strings.HasPrefix(s.Proto, "udp") && s.Remote.Port != 0) {
		return nil
	}
	remote := net.ParseIP(s.Remote.IP)
	if remote == nil || remote.IsLoopback() {
		return nil
	}
	if resolverComms[s.Comm] {
		return nil // the resolver resolving is the system working
	}
	switch s.Remote.Port {
	case 53:
		if ctx.resolvers[s.Remote.IP] || len(ctx.resolvers) == 0 {
			return nil
		}
		return []Finding{at(Finding{
			Class: "netscan.dns.off-resolver", Score: 3, Technique: techDNSProto,
			Detail: fmt.Sprintf("%s is querying %s, which is not a nameserver this host is configured to use",
				s.procName(), s.Remote.String()),
			Evidence: "resolv.conf: " + strings.Join(sortedKeys(ctx.resolvers), ", "),
			Peer:     s.peerAddr(), Port: s.Remote.Port,
		})}
	case 853, 8853, 784:
		return []Finding{at(Finding{
			Class: "netscan.dns.encrypted-escape", Score: 3, Technique: techProtoTunnel,
			Detail: fmt.Sprintf("%s is speaking encrypted DNS to %s, past the host's own resolver",
				s.procName(), s.Remote.String()),
			Evidence: s.Remote.String(), Peer: s.peerAddr(), Port: s.Remote.Port,
		})}
	case 443:
		if dohResolverIPs[s.Remote.IP] && !browserComms[strings.ToLower(s.Comm)] {
			score := 4
			if procscan.IsInterpreterOrExe(s.Comm, s.Exe) || (s.Exe != "" && !procscan.SystemPath(TrimDeleted(s.Exe))) {
				score = 5
			}
			return []Finding{at(Finding{
				Class: "netscan.dns.doh-escape", Score: score, Technique: techProtoTunnel,
				Detail: fmt.Sprintf("%s is connecting over port 443 to public DoH resolver IP %s, bypassing host DNS",
					s.procName(), s.Remote.String()),
				Evidence: s.Remote.String(), Peer: s.peerAddr(), Port: 443,
			})}
		}
	}
	return nil
}

var exposedDatastorePorts = map[int]string{
	2375:  "unauthenticated Docker API",
	2379:  "etcd client API",
	6379:  "Redis",
	9200:  "Elasticsearch",
	11211: "Memcached",
	27017: "MongoDB",
}

var ordinaryWebOrAdminPort = map[int]bool{
	22: true, 53: true, 80: true, 443: true, 8080: true, 8443: true,
}

var dohResolverIPs = map[string]bool{
	"1.1.1.1": true, "1.0.0.1": true,
	"8.8.8.8": true, "8.8.4.4": true,
	"9.9.9.9": true, "149.112.112.112": true,
	"2606:4700:4700::1111": true, "2606:4700:4700::1001": true,
	"2001:4860:4860::8888": true, "2001:4860:4860::8844": true,
	"2620:fe::fe": true, "2620:fe::9": true,
}

var browserComms = map[string]bool{
	"firefox": true, "firefox-esr": true, "chromium": true, "chrome": true,
	"google-chrome": true, "brave": true, "vivaldi-bin": true, "msedge": true,
	"opera": true, "epiphany": true, "librewolf": true, "waterfox": true,
}

// sweepFindings looks for one process reaching many peers at once: connections
// still waiting for an answer are what separates enumeration from an
// application opening sockets, because a sweep's targets mostly do not reply.
func sweepFindings(socks []Socket) []Finding {
	type fan struct {
		pending, peers, sshPeers map[string]bool
		exe, comm                string
		startTicks               uint64
	}
	by := map[int]*fan{}
	for s := range socketsByHolder(socks) {
		if isCapture(s.Proto) || s.PID == 0 || s.Remote.IP == "" || s.Remote.Port == 0 {
			continue
		}
		if ip := net.ParseIP(s.Remote.IP); ip == nil || ip.IsLoopback() {
			continue
		}
		f := by[s.PID]
		if f == nil {
			f = &fan{pending: map[string]bool{}, peers: map[string]bool{}, sshPeers: map[string]bool{}, exe: s.Exe, comm: s.Comm, startTicks: s.startTicks}
			by[s.PID] = f
		}
		switch s.State {
		case stateSynSent:
			f.pending[s.Remote.IP] = true
			f.peers[s.Remote.IP] = true
			if s.Remote.Port == 22 && strings.HasPrefix(s.Proto, "tcp") {
				f.sshPeers[s.Remote.IP] = true
			}
		case stateEstablished:
			f.peers[s.Remote.IP] = true
			if s.Remote.Port == 22 && strings.HasPrefix(s.Proto, "tcp") {
				f.sshPeers[s.Remote.IP] = true
			}
		}
	}
	pids := make([]int, 0, len(by))
	for pid := range by {
		pids = append(pids, pid)
	}
	sort.Ints(pids)

	var out []Finding
	for _, pid := range pids {
		f := by[pid]
		name := f.comm + " pid " + strconv.Itoa(pid)
		exe := TrimDeleted(f.exe)
		system := exe == "" || procscan.SystemPath(exe)
		if len(f.sshPeers) >= sweepSSHPeers {
			out = append(out, Finding{
				Class: "netscan.sweep.ssh-bruteforce", Score: 7, Technique: techBruteForce + "," + techSSH,
				Detail: fmt.Sprintf("%s is opening SSH (port 22) connections to %s at once (SSH brute-force or lateral sweep)",
					name, plural(len(f.sshPeers), "peer", "peers")),
				Evidence: strings.Join(firstN(sortedKeys(f.sshPeers), 8), ", "),
				PID:      pid, Exe: exe, StartTicks: f.startTicks, ProcessExe: f.exe, Port: 22,
			})
		}
		switch {
		case len(f.pending) >= sweepPending:
			score := 6
			if !system {
				score = 7
			}
			out = append(out, Finding{
				Class: "netscan.sweep.pending", Score: score, Technique: techDiscovery,
				Detail: fmt.Sprintf("%s has connections in flight to %s at once, the shape of service discovery",
					name, plural(len(f.pending), "peer", "peers")),
				Evidence: strings.Join(firstN(sortedKeys(f.pending), 8), ", "),
				PID:      pid, Exe: exe, StartTicks: f.startTicks, ProcessExe: f.exe,
			})
		case len(f.peers) >= sweepPeers && !system:
			out = append(out, Finding{
				Class: "netscan.sweep.fanout", Score: 4, Technique: techDiscovery,
				Detail: fmt.Sprintf("%s, which no package installed, is talking to %s",
					name, plural(len(f.peers), "peer", "distinct peers")),
				Evidence: strings.Join(firstN(sortedKeys(f.peers), 8), ", "),
				PID:      pid, Exe: exe, StartTicks: f.startTicks, ProcessExe: f.exe,
			})
		}
	}
	return out
}

// procName renders the holder of a socket, or says plainly that it could not be
// read, which without root is most other users' processes.
func (s Socket) procName() string {
	if s.PID == 0 {
		return "an unattributed socket (its holder was not readable)"
	}
	return s.Comm + " pid " + strconv.Itoa(s.PID)
}

// peerAddr is the remote address without its port: what a blocker acts on.
func (s Socket) peerAddr() string {
	if ip := net.ParseIP(s.Remote.IP); ip == nil || ip.IsUnspecified() {
		return ""
	}
	return s.Remote.IP
}

func (s Socket) port() int {
	if s.listening() {
		return s.Local.Port
	}
	return s.Remote.Port
}

func firstN(s []string, n int) []string {
	if len(s) > n {
		return s[:n]
	}
	return s
}
