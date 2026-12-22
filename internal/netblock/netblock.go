// Package netblock is cau's network response: it asks the kernel to drop
// traffic to and from an address, and it undoes that again.
//
// It is the one package here that changes the host's state, so it is written to
// be read by someone deciding whether to trust it:
//
//   - Nothing happens without an explicit opt-in. A Blocker built with DryRun
//     renders the exact commands and runs none of them, which is also how the
//     tests assert what it would do.
//   - Every block is reversible and, by default, expires. nftables holds the
//     timeout itself, so a block survives a crash of this program and is still
//     released on time; the iptables fallback carries the expiry in a rule
//     comment, which Expire reads back.
//   - An address the host needs is never blocked, however confirmed the
//     incident: loopback, the host's own addresses, the default gateways, the
//     configured resolvers, link-local and multicast. Protect holds the list,
//     LocalProtect builds it from the running host, and Check is a pure
//     function so the policy is testable without touching a firewall.
//   - The rules live in their own nftables table, or their own iptables chains.
//     Clear removes them entirely and leaves the host's own firewall as it was:
//     this package never edits a chain it did not create.
//
// What it cannot do is hide. A dropped packet is visible to the attacker on the
// other end, and a block is not containment: a peer with another address is
// back immediately. It buys the minutes an operator needs, and the engine says
// so rather than calling it protection.
package netblock

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/s-b-repo/cau/internal/nativecmd"
	"github.com/s-b-repo/cau/internal/netscan"
	"github.com/s-b-repo/cau/internal/safefs"
)

// Backend is the firewall this host has.
type Backend string

// Backends, in the order they are discovered.
const (
	// BackendNFT is nftables, which holds per-element timeouts in the kernel.
	BackendNFT Backend = "nftables"
	// BackendIPTables is the legacy tool, used when nft is absent.
	BackendIPTables Backend = "iptables"
	// BackendWFP owns temporary Windows filters through a dynamic session.
	BackendWFP Backend = "wfp"
	// BackendPF owns a dedicated macOS Packet Filter anchor via launchd.
	BackendPF Backend = "pf"
	// BackendNone means neither is installed: nothing can be blocked, and the
	// caller is told so instead of being told a block succeeded.
	BackendNone Backend = "none"
)

// DefaultTTL is how long a machine-made block lasts when the caller names no
// other lifetime. It is deliberately short: long enough for an operator to
// read the alert and decide, short enough that a wrong block on a production
// host heals itself.
const DefaultTTL = time.Hour

// Entry is one address the kernel is dropping.
type Entry struct {
	Addr    string    `json:"addr"`
	Expires time.Time `json:"expires,omitzero"`
	Reason  string    `json:"reason,omitempty"`
	// Severed records that established connections to this peer were destroyed
	// as well, which only works where the kernel supports it.
	Severed bool `json:"severed,omitempty"`
}

// Runner runs one command. It is injectable so every command this package would
// run can be asserted in a test without a firewall or root.
type Runner func(name string, args []string, stdin string) ([]byte, error)

// Options configure a Blocker.
type Options struct {
	// Table is the nftables table this package owns (default "cau").
	Table string
	// Chain is the prefix of the iptables chains this package owns (default
	// "CAU"), used as CAU-OUT and CAU-IN.
	Chain string
	// TTL is how long a block lasts. 0 means DefaultTTL; a negative TTL means
	// no expiry, which the caller has to ask for explicitly.
	TTL time.Duration
	// DryRun renders commands and runs nothing.
	DryRun bool
	// Backend forces a backend instead of discovering one.
	Backend Backend
	// Protect are addresses that are never blocked, on top of the ones Check
	// refuses on its own.
	Protect []string
	// ProcRoot and EtcRoot are the roots LocalProtect is recomputed from on
	// every Linux (nft/iptables) Block: a gateway learned at Open may not be
	// the gateway at Block time, so the never-block list is rebuilt per
	// Block (empty means the live /proc and /etc). WFP and PF already
	// re-derive their protected peers per block/session.
	ProcRoot string
	EtcRoot  string
	// Ledger is a file every action is appended to, so a block has a record of
	// who asked for it and why. An unwritable path is not an error: the block
	// still happens and the caller is told the record could not be kept.
	Ledger string
	// Sever destroys established connections to a blocked peer, which a drop
	// rule on its own does not do. Best-effort: it needs the ss tool and a
	// kernel built with socket destruction.
	Sever bool

	// Run and Look override command execution and lookup (for tests).
	Run  Runner
	Look func(name string) (string, error)

	// toolDirs overrides the trusted directories a bare tool name is
	// resolved in. Unexported: only this package's tests set it, to point
	// resolution at an empty directory and prove PATH is never searched.
	toolDirs []string
}

// Blocker holds traffic policy for this host.
type Blocker struct {
	opts    Options
	backend Backend
	// protectMu guards protect, which Block refreshes (Linux) while other
	// goroutines may block and read it.
	protectMu sync.Mutex
	protect   map[string]bool
	// customRun records that opts.Run was injected (tests, embedders): the
	// recorded command name stays bare for their benefit, while the default
	// executor always receives the resolved absolute path.
	customRun bool
	// Commands records every command, which is what DryRun returns and what a
	// report shows an operator. Blocks run concurrently, against each other and
	// against Expire, and this is the one thing they share in memory: iptables
	// takes the xtables lock with -w, and the kernel serialises nft transactions.
	mu       sync.Mutex
	commands []string
	leases   peerLeases
}

// Open discovers a backend and makes sure this package's own table or chains
// exist. With DryRun it touches nothing and records what it would have run.
func Open(o Options) (*Blocker, error) {
	if o.Table == "" {
		o.Table = "cau"
	}
	if o.Chain == "" {
		o.Chain = "CAU"
	}
	if o.TTL == 0 {
		o.TTL = DefaultTTL
	}
	customRun := o.Run != nil
	if o.Run == nil {
		o.Run = execRun
	}
	if o.Look == nil {
		// Default lookup searches only trusted directories, never the
		// caller's PATH (see nativecmd.ResolveInDirs).
		dirs := o.toolDirs
		if len(dirs) == 0 {
			dirs = nativecmd.TrustedDirs
		}
		o.Look = func(name string) (string, error) {
			return nativecmd.ResolveInDirs(name, dirs)
		}
	}
	b := &Blocker{opts: o, protect: map[string]bool{}, customRun: customRun}
	for _, p := range o.Protect {
		if ip := net.ParseIP(p); ip != nil {
			b.protect[ip.String()] = true
		}
	}
	b.backend = o.Backend
	if b.backend == "" {
		b.backend = b.discover()
	}
	switch b.backend {
	case BackendNFT:
		return b, b.nftEnsure()
	case BackendIPTables:
		return b, b.iptEnsure()
	case BackendWFP:
		if o.Sever || o.TTL <= 0 {
			return nil, errors.New("Windows Filtering Platform needs a positive block lifetime and does not support --sever")
		}
		if o.DryRun {
			return b, nil
		}
		if err := b.checkWindowsPeers(""); err != nil {
			return nil, err
		}
		session, err := openWFP()
		if err != nil {
			return nil, err
		}
		b.leases = newFilterLeases(session)
		return b, nil
	case BackendPF:
		if o.Sever || o.TTL <= 0 || o.TTL > pfMaxLifetime {
			return nil, errors.New("macOS PF requires a positive block lifetime of at most 24 hours and does not support --sever")
		}
		if o.DryRun {
			return b, nil
		}
		session, protected, err := openPF()
		if err != nil {
			return nil, err
		}
		b.leases = session
		for _, peer := range protected {
			b.protect[peer] = true
		}
		return b, nil
	}
	return b, fmt.Errorf("no firewall backend: neither nft nor iptables is installed, so nothing can be blocked")
}

func (b *Blocker) discover() Backend {
	if runtime.GOOS == "windows" {
		return BackendWFP
	}
	if runtime.GOOS == "darwin" {
		return BackendPF
	}
	if _, err := b.opts.Look("nft"); err == nil {
		return BackendNFT
	}
	if _, err := b.opts.Look("iptables"); err == nil {
		return BackendIPTables
	}
	return BackendNone
}

func (b *Blocker) checkWindowsPeers(target string) error {
	protected, err := windowsProtectedAddresses()
	if err != nil {
		return err
	}
	for _, peer := range protected {
		if target == peer {
			return fmt.Errorf("%w: %s is this host's own address, gateway or resolver", ErrProtected, target)
		}
		if target == "" {
			b.protect[peer] = true
		}
	}
	return nil
}

// Backend reports which firewall is in use.
func (b *Blocker) Backend() Backend { return b.backend }

// Commands are the commands this Blocker has run, or would have run under
// DryRun, in order.
func (b *Blocker) Commands() []string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return append([]string(nil), b.commands...)
}

// note records one command. Every append to b.commands goes through here, so
// the lock cannot be forgotten at a new call site — which is how the iptables
// backend ended up with three unguarded appends after the nftables one was
// fixed.
func (b *Blocker) note(line string) {
	b.mu.Lock()
	b.commands = append(b.commands, line)
	b.mu.Unlock()
}

// TTL is the lifetime this Blocker gives a new block.
func (b *Blocker) TTL() time.Duration {
	if b.opts.TTL < 0 {
		return 0
	}
	return b.opts.TTL
}

// ErrProtected is returned for an address the host needs.
var ErrProtected = errors.New("protected address")

// Check reports why an address must not be blocked by machine, or nil when it
// may be. It is a pure function: the response policy can be reviewed and tested
// without a firewall.
//
// The refusals are the addresses that, blocked, would take the host off the
// network or cut the operator off from it — which is exactly what an attacker
// would want a confirmed-looking incident to achieve.
func Check(addr string, protect map[string]bool) error {
	ip := net.ParseIP(strings.TrimSpace(addr))
	if ip == nil {
		return fmt.Errorf("%q is not an IP address", addr)
	}
	switch {
	case ip.IsLoopback():
		return fmt.Errorf("%w: %s is this host itself", ErrProtected, ip)
	case ip.IsUnspecified():
		return fmt.Errorf("%w: %s means every address", ErrProtected, ip)
	case ip.IsMulticast(), ip.IsInterfaceLocalMulticast():
		return fmt.Errorf("%w: %s is multicast, which carries the host's own service discovery", ErrProtected, ip)
	case ip.IsLinkLocalUnicast(), ip.IsLinkLocalMulticast():
		return fmt.Errorf("%w: %s is link-local, which carries address configuration", ErrProtected, ip)
	case protect[ip.String()]:
		return fmt.Errorf("%w: %s is this host's own address, its gateway or its resolver", ErrProtected, ip)
	}
	return nil
}

// Protected is the set of addresses this Blocker refuses, sorted.
func (b *Blocker) Protected() []string {
	b.protectMu.Lock()
	defer b.protectMu.Unlock()
	out := make([]string, 0, len(b.protect))
	for a := range b.protect {
		out = append(out, a)
	}
	sort.Strings(out)
	return out
}

// refreshProtectLinux rebuilds the never-block list from the live host
// (LocalProtect over the configured roots) plus the operator's explicit
// Protect list. Called on every Linux Block, so a gateway or resolver
// learned between Open and Block is protected by the time it matters.
func (b *Blocker) refreshProtectLinux() {
	fresh := map[string]bool{}
	for _, p := range LocalProtect(b.opts.ProcRoot, b.opts.EtcRoot) {
		fresh[p] = true
	}
	for _, p := range b.opts.Protect {
		if ip := net.ParseIP(p); ip != nil {
			fresh[ip.String()] = true
		}
	}
	b.protectMu.Lock()
	b.protect = fresh
	b.protectMu.Unlock()
}

func (b *Blocker) protectSnapshot() map[string]bool {
	b.protectMu.Lock()
	defer b.protectMu.Unlock()
	out := make(map[string]bool, len(b.protect))
	for k, v := range b.protect {
		out[k] = v
	}
	return out
}

// Block asks the kernel to drop traffic to and from an address. It returns a
// sentence describing what happened, for the incident report.
func Block(b *Blocker, addr, reason string) (string, error) { return b.Block(addr, reason) }

// CheckCIDR verifies that a CIDR prefix does not contain any protected host,
// loopback, gateway, resolver, link-local, or unspecified address (refusing
// wide nets like 0.0.0.0/0 or the host's own LAN prefix).
func CheckCIDR(cidr string, protect map[string]bool) (*net.IPNet, error) {
	ip, ipnet, err := net.ParseCIDR(strings.TrimSpace(cidr))
	if err != nil {
		return nil, fmt.Errorf("%q is not a valid CIDR prefix", cidr)
	}
	ones, bits := ipnet.Mask.Size()
	if ones == 0 {
		return nil, fmt.Errorf("%w: %s matches every address", ErrProtected, ipnet)
	}
	if bits == 32 && ones < 8 || bits == 128 && ones < 16 {
		return nil, fmt.Errorf("%w: %s is too broad to block safely", ErrProtected, ipnet)
	}
	if err := Check(ip.String(), protect); err != nil {
		return nil, err
	}
	for p := range protect {
		if pip := net.ParseIP(p); pip != nil && ipnet.Contains(pip) {
			return nil, fmt.Errorf("%w: prefix %s contains protected host/gateway/resolver %s", ErrProtected, ipnet, pip)
		}
	}
	return ipnet, nil
}

// Ensure reconciles the firewall table/chains so an external firewall reload
// or tamper flush does not silently disable network blocking. Returns true
// when the table/chain was recreated (missing before this call).
func (b *Blocker) Ensure() (recreated bool, err error) {
	switch b.backend {
	case BackendNFT:
		if !b.opts.DryRun {
			if _, qerr := b.query("nft", []string{"list", "table", "inet", b.opts.Table}); qerr != nil {
				recreated = true
			}
		}
		return recreated, b.nftEnsure()
	case BackendIPTables:
		return false, b.iptEnsure()
	default:
		return false, nil
	}
}

// Isolate engages reversible host network isolation on Linux using a dedicated
// `inet <table_isolate>` nftables table (or `<chain>-ISO` iptables chains).
// Loopback, established management connections, and every address/CIDR named in
// allow (plus the host's own DNS resolvers if allowResolvers is true) stay
// permitted; all other ingress, egress, and forwarded traffic is dropped.
// Passing allow == nil is refused unless force is true, preventing accidental
// remote lockout on headless servers.
func (b *Blocker) Isolate(allow []string, reason string) (string, error) {
	if b.backend != BackendNFT && b.backend != BackendIPTables {
		if b.backend == BackendPF || b.backend == BackendWFP {
			return "", fmt.Errorf("host isolation is Linux-only; %s supports per-peer session blocking only (not full host isolation)", b.backend)
		}
		return "", fmt.Errorf("host isolation requires nftables or iptables on Linux (backend=%s)", b.backend)
	}
	var allow4, allow6 []string
	for _, raw := range allow {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}
		if ip := net.ParseIP(s); ip != nil {
			if ip.To4() != nil {
				allow4 = append(allow4, ip.String())
			} else {
				allow6 = append(allow6, ip.String())
			}
			continue
		}
		if ip, ipnet, err := net.ParseCIDR(s); err == nil {
			if ip.To4() != nil {
				allow4 = append(allow4, ipnet.String())
			} else {
				allow6 = append(allow6, ipnet.String())
			}
			continue
		}
		return "", fmt.Errorf("invalid --allow address or CIDR %q", raw)
	}
	if len(allow4) == 0 && len(allow6) == 0 {
		return "", errors.New("host isolation requires at least one --allow IP or CIDR to prevent remote lockout")
	}
	switch b.backend {
	case BackendNFT:
		if err := b.nftIsolate(allow4, allow6); err != nil {
			return "", err
		}
	case BackendIPTables:
		if err := b.iptIsolate(allow4, allow6); err != nil {
			return "", err
		}
	}
	b.record(Entry{Addr: "HOST-ISOLATED", Reason: fmt.Sprintf("allow=[%s] %s", strings.Join(allow, ","), reason)})
	what := "host network isolated"
	if b.opts.DryRun {
		what = "would isolate host network"
	}
	if len(allow) > 0 {
		what += " (allowing " + strings.Join(allow, ", ") + " + loopback)"
	} else {
		what += " (loopback only)"
	}
	return what + " (" + string(b.backend) + ")", nil
}

// Unisolate lifts reversible host network isolation created by Isolate,
// leaving normal peer blocks and the host's own firewall untouched.
func (b *Blocker) Unisolate() error {
	switch b.backend {
	case BackendNFT:
		return b.nftUnisolate()
	case BackendIPTables:
		return b.iptUnisolate()
	default:
		if b.backend == BackendPF || b.backend == BackendWFP {
			return fmt.Errorf("host isolation is Linux-only; %s supports per-peer session blocking only (not full host isolation)", b.backend)
		}
		return fmt.Errorf("host isolation requires nftables or iptables on Linux (backend=%s)", b.backend)
	}
}

// Block asks the kernel to drop traffic to and from an address or CIDR prefix.
func (b *Blocker) Block(addr, reason string) (string, error) {
	trimmed := strings.TrimSpace(addr)
	// Linux paths recompute the protected set per Block (S2-15), as WFP
	// re-derives its peers and PF its session leases per block.
	if b.backend == BackendNFT || b.backend == BackendIPTables {
		b.refreshProtectLinux()
	}
	if strings.Contains(trimmed, "/") {
		return b.blockCIDR(trimmed, reason)
	}
	ip := net.ParseIP(trimmed)
	if err := Check(trimmed, b.protectSnapshot()); err != nil {
		return "", err
	}
	if b.backend == BackendNone {
		return "", fmt.Errorf("no firewall backend: %s was not blocked", ip)
	}
	var err error
	expires := b.expiry()
	switch b.backend {
	case BackendNFT:
		err = b.nftBlock(ip)
	case BackendIPTables:
		err = b.iptBlock(ip)
	case BackendWFP:
		if b.opts.DryRun {
			b.note("Windows Filtering Platform: add inbound and outbound transport filters for " + ip.String())
		} else {
			if err := b.checkWindowsPeers(ip.String()); err != nil {
				return "", err
			}
			entry, blockErr := b.leases.block(netip.AddrFrom16([16]byte(ip.To16())).Unmap(), reason, b.TTL())
			expires, err = entry.Expires, blockErr
		}
	case BackendPF:
		if b.opts.DryRun {
			b.note("macOS Packet Filter: lease inbound and outbound rules in " + pfAnchor + " for " + ip.String())
		} else {
			entry, blockErr := b.leases.block(netip.AddrFrom16([16]byte(ip.To16())).Unmap(), reason, b.TTL())
			expires, err = entry.Expires, blockErr
		}
	}
	if err != nil {
		return "", err
	}
	severed := false
	severNote := ""
	if b.opts.Sever {
		if serr := b.sever(ip); serr == nil {
			severed = true
		} else {
			severNote = serr.Error()
		}
	}
	b.record(Entry{Addr: ip.String(), Expires: expires, Reason: reason, Severed: severed})

	what := "dropping traffic to and from " + ip.String()
	if b.opts.DryRun {
		what = "would drop traffic to and from " + ip.String()
	}
	if ttl := b.TTL(); ttl > 0 {
		what += fmt.Sprintf(" for %s", ttl)
	} else {
		what += " until it is removed"
	}
	if severed {
		what += ", established connections destroyed"
	} else if severNote != "" && !strings.Contains(severNote, "not installed") {
		what += " (sever warning: " + severNote + ")"
	}
	return what + " (" + string(b.backend) + ")", nil
}

func (b *Blocker) blockCIDR(cidr, reason string) (string, error) {
	ipnet, err := CheckCIDR(cidr, b.protectSnapshot())
	if err != nil {
		return "", err
	}
	switch b.backend {
	case BackendNFT:
		if err := b.nftBlockCIDR(ipnet); err != nil {
			return "", err
		}
	case BackendIPTables:
		if err := b.iptBlockCIDR(ipnet); err != nil {
			return "", err
		}
	default:
		return "", fmt.Errorf("CIDR blocking requires nftables or iptables (backend=%s)", b.backend)
	}
	expires := b.expiry()
	b.record(Entry{Addr: ipnet.String(), Expires: expires, Reason: reason})
	what := "dropping traffic to and from " + ipnet.String()
	if b.opts.DryRun {
		what = "would drop traffic to and from " + ipnet.String()
	}
	return what + " (" + string(b.backend) + ")", nil
}

// Unblock releases an address before its timeout.
func (b *Blocker) Unblock(addr string) error {
	ip := net.ParseIP(strings.TrimSpace(addr))
	if ip == nil {
		return fmt.Errorf("%q is not an IP address", addr)
	}
	switch b.backend {
	case BackendNFT:
		return b.nftUnblock(ip)
	case BackendIPTables:
		return b.iptUnblock(ip)
	case BackendWFP:
		if b.opts.DryRun {
			b.note("Windows Filtering Platform: release peer filters for " + ip.String())
			return nil
		}
		return b.leases.remove(netip.AddrFrom16([16]byte(ip.To16())).Unmap())
	case BackendPF:
		if b.opts.DryRun {
			b.note("macOS Packet Filter: release the peer lease for " + ip.String())
			return nil
		}
		return b.leases.remove(netip.AddrFrom16([16]byte(ip.To16())).Unmap())
	}
	return fmt.Errorf("no firewall backend")
}

// List is every address the kernel is currently dropping.
func (b *Blocker) List() ([]Entry, error) {
	var entries []Entry
	var err error
	switch b.backend {
	case BackendNFT:
		entries, err = b.nftList()
	case BackendIPTables:
		entries, err = b.iptList()
	case BackendWFP, BackendPF:
		if b.opts.DryRun {
			return []Entry{}, nil
		}
		return b.leases.list()
	default:
		return nil, fmt.Errorf("no firewall backend")
	}
	if err != nil {
		return nil, err
	}
	reasons := b.ledgerReasons()
	for i := range entries {
		if entries[i].Reason == "" {
			entries[i].Reason = reasons[entries[i].Addr]
		}
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Addr < entries[j].Addr })
	return entries, nil
}

// Clear removes everything this package created, leaving the host's own
// firewall exactly as it was.
func (b *Blocker) Clear() error {
	switch b.backend {
	case BackendNFT:
		return b.nftClear()
	case BackendIPTables:
		return b.iptClear()
	case BackendWFP, BackendPF:
		if b.opts.DryRun && b.backend == BackendPF {
			b.note("macOS Packet Filter: clear the CAU-owned anchor " + pfAnchor)
		}
		return b.Close()
	}
	return fmt.Errorf("no firewall backend")
}

// Close releases all filters owned by a dynamic session. Linux firewall
// backends keep their existing independent firewalls and timeout behavior.
func (b *Blocker) Close() error {
	if b.leases == nil {
		return nil
	}
	return b.leases.close()
}

// Expire releases blocks whose lifetime has passed. nftables does this itself,
// so there it is a no-op; the iptables fallback needs a caller to come back,
// which the defend daemon does on its network tick.
func (b *Blocker) Expire() (int, error) {
	if b.leases != nil {
		return 0, b.leases.expiryError()
	}
	if b.backend != BackendIPTables {
		return 0, nil
	}
	return b.iptExpire()
}

func (b *Blocker) expiry() time.Time {
	if b.TTL() <= 0 {
		return time.Time{}
	}
	return time.Now().Add(b.TTL()).UTC()
}

// execName resolves a bare tool name to the absolute path that will be
// executed (trusted directories only, never the caller's PATH) and fails
// visibly when it cannot be resolved. With an injected Runner (tests) the
// bare name is handed through unchanged — fakes key their canned output on
// it — while the default executor always receives the resolved path.
func (b *Blocker) execName(name string) (string, error) {
	resolved := name
	if !filepath.IsAbs(name) {
		looked, err := b.opts.Look(name)
		if err != nil {
			return "", fmt.Errorf("%s: %w (not resolved in a trusted directory)", name, err)
		}
		resolved = looked
		if !filepath.IsAbs(resolved) {
			abs, aerr := filepath.Abs(resolved)
			if aerr != nil {
				return "", fmt.Errorf("%s: %w", name, aerr)
			}
			resolved = abs
		}
	}
	if b.customRun {
		return name, nil
	}
	return resolved, nil
}

// run records a command and runs it, unless this is a dry run.
func (b *Blocker) run(name string, args []string, stdin string) ([]byte, error) {
	line := name + " " + strings.Join(args, " ")
	if stdin != "" {
		line += " <<'" + strings.ReplaceAll(stdin, "\n", "; ") + "'"
	}
	b.note(line)
	if b.opts.DryRun {
		return nil, nil
	}
	execPath, err := b.execName(name)
	if err != nil {
		return nil, err
	}
	out, err := b.opts.Run(execPath, args, stdin)
	if err != nil {
		return out, fmt.Errorf("%s: %v: %s", name, err, strings.TrimSpace(string(out)))
	}
	return out, nil
}

// query runs a command whose output is read back. A dry run still has to read:
// listing is not a change, and refusing to read would make a dry run report
// something other than what a real one would do.
func (b *Blocker) query(name string, args []string) ([]byte, error) {
	execPath, err := b.execName(name)
	if err != nil {
		return nil, err
	}
	out, err := b.opts.Run(execPath, args, "")
	if err != nil {
		return out, fmt.Errorf("%s: %v: %s", name, err, strings.TrimSpace(string(out)))
	}
	return out, nil
}

// sever destroys established connections to a peer. A drop rule stops new
// packets; a TCP session already open keeps retransmitting inside the host until
// it times out, which for an interactive shell is long enough to matter. IPv6
// literals are bracketed for iproute2 `ss`, and connected UDP sockets are
// destroyed best-effort alongside TCP.
func (b *Blocker) sever(ip net.IP) error {
	if _, err := b.opts.Look("ss"); err != nil {
		return fmt.Errorf("ss is not installed")
	}
	dst := ip.String()
	if ip.To4() == nil {
		dst = "[" + dst + "]"
	}
	_, err := b.run("ss", []string{"-K", "dst", dst}, "")
	// Best-effort connected UDP socket destruction (some kernels lack UDP_DIAG_DESTROY).
	_, _ = b.run("ss", []string{"-K", "-u", "dst", dst}, "") // audit:ok best-effort UDP sever; TCP sever result is returned
	return err
}

// record appends one action to the ledger. A ledger that cannot be written is
// reported by the caller's own warning path, never by failing the block: losing
// the record is worse than nothing, losing the block is worse than that.
func (b *Blocker) record(e Entry) {
	if b.opts.Ledger == "" || b.opts.DryRun {
		return
	}
	// O_NOFOLLOW: a symlink planted at the ledger path must not receive the
	// append (or become a forged-entry channel). An open failure keeps the
	// long-standing contract above: the block stands, no record is kept.
	f, err := safefs.OpenFileNoFollow(b.opts.Ledger, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600) // audit:ok O_NOFOLLOW via safefs.OpenFileNoFollow; append reopens ledger
	if err != nil {
		return
	}
	exp := "never"
	if !e.Expires.IsZero() {
		exp = e.Expires.Format(time.RFC3339)
	}
	// The reason is incident text: strip every field/line separator it
	// carries so it cannot forge extra ledger lines or columns.
	reason := strings.NewReplacer("\r", " ", "\n", " ", "\t", " ").Replace(e.Reason)
	_, _ = fmt.Fprintf(f, "%s\t%s\texpires=%s\t%s\n", time.Now().UTC().Format(time.RFC3339), e.Addr, exp, reason) // audit:ok best-effort ledger append; block itself already stands
	_ = f.Close()
}

// maxLedgerBytes bounds the read of the ledger, which only supplies reasons: if
// it ever grew past this the blocks would stand and lose their explanations.
const maxLedgerBytes = 64 << 20

// ledgerReasons reads back why each address was blocked, latest first.
func (b *Blocker) ledgerReasons() map[string]string {
	out := map[string]string{}
	if b.opts.Ledger == "" {
		return out
	}
	data, err := safefs.ReadFile(b.opts.Ledger, maxLedgerBytes)
	if err != nil {
		return out
	}
	for _, line := range strings.Split(string(data), "\n") {
		f := strings.Split(line, "\t")
		if len(f) >= 4 && f[3] != "" {
			out[f[1]] = f[3]
		}
	}
	return out
}

func execRun(name string, args []string, stdin string) ([]byte, error) {
	// Execute the resolved absolute path with a fixed PATH, never the
	// caller's: a bare name is resolved in trusted directories here too,
	// so no call path can fall back to searching a writable PATH.
	if !filepath.IsAbs(name) {
		resolved, err := nativecmd.ResolveTrusted(name)
		if err != nil {
			return nil, err
		}
		name = resolved
	}
	// A response's alert waits for it, so a wedged firewall tool must not hold
	// that alert for ever.
	ctx, cancel := context.WithTimeout(context.Background(), execTimeout) // audit:ok no caller holds a context here, and this deadline is what bounds the call
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Env = nativecmd.FixedEnv()
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	return cmd.CombinedOutput()
}

const execTimeout = 30 * time.Second

// LocalProtect builds the never-block list from the running host: every address
// configured on an interface, every default gateway, and every configured
// resolver. procRoot and etcRoot are overridable for tests.
func LocalProtect(procRoot, etcRoot string) []string {
	if procRoot == "" {
		procRoot = "/proc"
	}
	if etcRoot == "" {
		etcRoot = "/etc"
	}
	seen := map[string]bool{}
	var out []string
	add := func(s string) {
		if ip := net.ParseIP(s); ip != nil && !seen[ip.String()] {
			seen[ip.String()] = true
			out = append(out, ip.String())
		}
	}
	if addrs, err := net.InterfaceAddrs(); err == nil {
		for _, a := range addrs {
			if ipnet, ok := a.(*net.IPNet); ok {
				add(ipnet.IP.String())
			}
		}
	}
	for _, g := range netscan.Gateways(procRoot) {
		add(g)
	}
	for _, r := range netscan.Resolvers(etcRoot) {
		add(r)
	}
	sort.Strings(out)
	return out
}

// DefaultLedger is where the record of machine-made blocks is kept when the
// state directory exists.
func DefaultLedger(stateDir string) string {
	if stateDir == "" {
		if runtime.GOOS == "darwin" {
			stateDir = "/private/var/log/cau"
		} else {
			stateDir = "/var/lib/cau"
		}
	}
	if st, err := os.Stat(stateDir); err != nil || !st.IsDir() {
		return ""
	}
	return filepath.Join(stateDir, "netblock.log")
}
