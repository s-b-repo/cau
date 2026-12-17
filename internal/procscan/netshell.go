package procscan

import (
	"encoding/hex"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
)

const techUnixShell = "T1059.004" // Command and Scripting Interpreter: Unix Shell

// interpreters are the programs a remote operator drives through a socket.
// Matched on comm, with the version suffix python and friends carry trimmed.
var interpreters = map[string]bool{
	"sh": true, "bash": true, "dash": true, "zsh": true, "ksh": true, "ash": true,
	"fish": true, "csh": true, "tcsh": true, "busybox": true,
	"python": true, "perl": true, "ruby": true, "php": true, "lua": true,
}

// relayTools carry a shell's bytes across the network when the shell itself
// holds no socket.
var relayTools = map[string]bool{
	"nc": true, "ncat": true, "netcat": true, "nc.openbsd": true, "nc.traditional": true,
	"socat": true, "telnet": true, "openssl": true, "curl": true, "rcat": true, "busybox": true,
}

// isInterpreterProc reports whether either the advertised comm or the
// underlying executable basename is an interpreter. Checking both defeats
// prctl(PR_SET_NAME) camouflage on reverse/bind/setuid shells.
func isInterpreterProc(comm, exe string) bool {
	if isInterpreter(comm) {
		return true
	}
	if exeBase := baseName(strings.TrimSuffix(exe, " (deleted)")); exeBase != "" && exeBase != comm {
		return isInterpreter(exeBase)
	}
	return false
}

// isRelayToolProc reports whether either comm or executable basename is a
// network relay tool (defeating prctl(PR_SET_NAME) camouflage on pipe relays).
func isRelayToolProc(comm, exe string) bool {
	if isRelayTool(comm) {
		return true
	}
	if exeBase := baseName(strings.TrimSuffix(exe, " (deleted)")); exeBase != "" && exeBase != comm {
		return isRelayTool(exeBase)
	}
	return false
}

func isRelayTool(comm string) bool { return relayTools[comm] || relayTools[windowsProgram(comm)] }

// windowsInterpreters run a script given on their command line. Windows
// reports names with the extension and in any case, so they are matched
// through windowsProgram. pwsh is also the PowerShell on Linux and macOS.
var windowsInterpreters = map[string]bool{
	"powershell": true, "pwsh": true, "powershell_ise": true, "cmd": true,
	"wscript": true, "cscript": true, "mshta": true, "pythonw": true, "node": true,
}

// windowsProgram is a Windows process name without its .exe and in lower
// case; a name without that extension is returned unchanged.
func windowsProgram(comm string) string {
	if len(comm) > 4 && strings.EqualFold(comm[len(comm)-4:], ".exe") {
		return strings.ToLower(comm[:len(comm)-4])
	}
	return comm
}

const maxFDsChecked = 1024

// holdsTCP reports whether a process owns an established TCP connection.
func holdsTCP(base string) bool {
	entries, err := os.ReadDir(filepath.Join(base, "fd"))
	if err != nil {
		return false
	}
	conns := tcpConnections(base)
	for i, e := range entries {
		if i >= maxFDsChecked {
			break
		}
		if ino := socketInode(filepath.Join(base, "fd", e.Name())); ino != "" {
			if _, ok := conns[ino]; ok {
				return true
			}
		}
	}
	return false
}

// markPipeRelays finds the `mkfifo | sh | nc` shape: an interpreter whose stdout
// is the stdin of a network tool holding a live connection, with its own stdin
// also a pipe. Both halves matter. `curl x | sh` feeds a shell from the network
// but its stdout stays a terminal, and `./report.sh | nc host` ships output but
// its stdin is not fed from anywhere.
func markPipeRelays(root string, procs []rawProc) {
	feeds := map[string]string{}
	for i := range procs {
		p := &procs[i]
		if !isRelayToolProc(p.comm, p.exeTarget) || !strings.HasPrefix(p.stdin, "pipe:[") {
			continue
		}
		if holdsTCP(filepath.Join(root, strconv.Itoa(p.pid))) {
			feeds[p.stdin] = p.comm + " pid " + strconv.Itoa(p.pid)
		}
	}
	if len(feeds) == 0 {
		return
	}
	for i := range procs {
		p := &procs[i]
		if isInterpreterProc(p.comm, p.exeTarget) && p.stdinFIFO {
			if tool, ok := feeds[p.stdout]; ok {
				p.pipeRelay = tool
			}
		}
	}
}

func isInterpreter(comm string) bool {
	if interpreters[comm] || interpreters[strings.TrimRight(comm, "0123456789.")] || windowsInterpreters[comm] {
		return true
	}
	if program := windowsProgram(comm); program != comm {
		return interpreters[program] || interpreters[strings.TrimRight(program, "0123456789.")] || windowsInterpreters[program]
	}
	return false
}

// stdioWiring resolves an interpreter's stdin and stdout against its own
// network namespace. It reads /proc/<pid>/fd/{0,1}, which needs the same uid or
// root, and reports the TCP peer both are wired to, or "" when they are not.
// That wiring is what a reverse or bind shell is, whatever its argv claims, so
// it survives a renamed or empty command line.
//
// Only a real TCP connection counts. Harnesses and IDEs routinely run shells
// over AF_UNIX socketpairs, which also read back as "socket:[n]" (measured on
// the development host), so the inode is resolved against the process's own
// network namespace rather than trusted from the link text.
//
// Both descriptors must name the SAME peer. A shell whose input comes from one
// connection and whose output goes to another is not the wiring above: it is a
// harness, a multiplexer, or a shell driven from one place and answered to
// another, and reporting one peer as if it were both is how an innocent process
// gets stopped. That case returns no peer plus the two endpoints, for a caller
// that reports the split as the context it is and never as a shell.
// netnsTCPCache memoizes /proc/<pid>/net/{tcp,tcp6} per network namespace
// within a single Scan(), avoiding re-reading up to 8 MiB of socket tables for
// every shell or interpreter sharing the host namespace.
type netnsTCPCache struct {
	mu   sync.Mutex
	byNS map[string]map[string]string
}

func newNetnsTCPCache() *netnsTCPCache {
	return &netnsTCPCache{byNS: map[string]map[string]string{}}
}

func (c *netnsTCPCache) lookup(base string) map[string]string {
	if c == nil {
		return tcpConnections(base)
	}
	ns, err := readlink(filepath.Join(base, "ns", "net"))
	if err != nil || ns == "" {
		return tcpConnections(base)
	}
	c.mu.Lock()
	conns, ok := c.byNS[ns]
	c.mu.Unlock()
	if ok {
		return conns
	}
	conns = tcpConnections(base)
	c.mu.Lock()
	if existing, ok := c.byNS[ns]; ok {
		c.mu.Unlock()
		return existing
	}
	c.byNS[ns] = conns
	c.mu.Unlock()
	return conns
}

func stdioWiring(base string) (peer, in, out string) {
	return stdioWiringCached(base, nil)
}

func stdioWiringCached(base string, cache *netnsTCPCache) (peer, in, out string) {
	inInode := socketInode(filepath.Join(base, "fd", "0"))
	outInode := socketInode(filepath.Join(base, "fd", "1"))
	if inInode == "" || outInode == "" {
		return "", "", ""
	}
	conns := cache.lookup(base)
	inPeer, inOK := conns[inInode]
	outPeer, outOK := conns[outInode]
	switch {
	case !inOK || !outOK:
		return "", "", ""
	case inPeer == outPeer:
		return inPeer, inPeer, outPeer
	default:
		return "", inPeer, outPeer
	}
}

func socketInode(link string) string {
	t, err := readlink(link)
	if err != nil {
		return ""
	}
	if s, ok := strings.CutPrefix(t, "socket:["); ok {
		return strings.TrimSuffix(s, "]")
	}
	return ""
}

// tcpConnections maps socket inode to remote endpoint for the ESTABLISHED
// connections visible from a process's network namespace.
func tcpConnections(base string) map[string]string {
	conns := map[string]string{}
	for _, name := range []string{"tcp", "tcp6"} {
		lines := strings.Split(readSmall(filepath.Join(base, "net", name), maxMapsBytes), "\n")
		if len(lines) < 2 {
			continue
		}
		for _, line := range lines[1:] {
			if inode, peer := parseTCPLine(line); inode != "" {
				conns[inode] = peer
			}
		}
	}
	return conns
}

// parseTCPLine reads one /proc/net/tcp row, returning its inode and remote
// endpoint when the connection is ESTABLISHED.
func parseTCPLine(line string) (inode, peer string) {
	const established = "01"
	f := strings.Fields(line)
	if len(f) < 10 || f[3] != established {
		return "", ""
	}
	return f[9], decodeEndpoint(f[2])
}

// decodeEndpoint renders the kernel's hex ADDR:PORT, whose address is a run of
// host-order (little-endian on the platforms this ships on) 32-bit words.
func decodeEndpoint(s string) string {
	addr, port, ok := strings.Cut(s, ":")
	if !ok {
		return s
	}
	raw, err := hex.DecodeString(addr)
	if err != nil || len(raw)%4 != 0 {
		return s
	}
	for i := 0; i+4 <= len(raw); i += 4 {
		raw[i], raw[i+1], raw[i+2], raw[i+3] = raw[i+3], raw[i+2], raw[i+1], raw[i]
	}
	p, err := strconv.ParseUint(port, 16, 16)
	if err != nil {
		return s
	}
	return net.JoinHostPort(net.IP(raw).String(), strconv.FormatUint(p, 10))
}
