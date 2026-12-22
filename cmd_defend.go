package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/s-b-repo/cau/internal/forward"
	"github.com/s-b-repo/cau/internal/forward/collector"
	"github.com/s-b-repo/cau/internal/forward/wazuh"
	"github.com/s-b-repo/cau/internal/harden"
	"github.com/s-b-repo/cau/internal/ingest"
	"github.com/s-b-repo/cau/internal/netblock"
	"github.com/s-b-repo/cau/internal/netscan"
	"github.com/s-b-repo/cau/internal/pqicmp"
	"github.com/s-b-repo/cau/internal/procscan"
	"github.com/s-b-repo/cau/internal/provenance"
	"github.com/s-b-repo/cau/internal/report"
	"github.com/s-b-repo/cau/internal/sdnotify"
	"github.com/s-b-repo/cau/internal/targets"
	"github.com/s-b-repo/cau/internal/trust"
	"github.com/s-b-repo/cau/internal/watch"
)

func defendUsage(w io.Writer) {
	fmt.Fprint(w, `Usage: cau defend [flags]

Runs every detection layer at once, each on its own schedule, and joins what they
see into incidents, so a process, its file and the entry that restarts it are one
finding. No layer waits for another, so a slow one delays only itself.

  process      the live process table (cau ps), reading the real bytes of a
               deleted or memfd executable through /proc
  network      the network plane (cau net): every socket the kernel holds,
               attributed to the process and the file behind it, plus the
               resolver configuration and the neighbour table. Beaconing and
               gateway-MAC churn need more than one sample, so they only exist
               here and in 'cau net --interval'
  file         all fifteen detectors over new files, flagged executables and
               whatever persistence entries point at
  persistence  what will run after a reboot or login (cau persist)
  kernel       the cau-kernel exec guard's event log (--kernel-events or
               auto-discovered from /run/cau/kernel-events.jsonl)
  canary       planted decoys (--canary-manifest or auto-discovered from
               /var/lib/cau/canary.json): nothing legitimate touches one
  package      installed packages' maintainer scripts (cau installed), hourly
  selftest     the engine's own detection content, verified against the signed
               baseline every --selftest-interval (ATT&CK T1562.001)
  feed         the abuse-intel feed, re-read from disk every --feed-reload, and
               verified against the baseline each time. A 'cau feed update' on
               the host lands without a restart because it re-records the
               baseline as it writes; one that did not would be refused here as
               tampering, and the last trusted feed kept
  external     telemetry from somewhere else (--ingest): another cau host's
               incidents, an OCSF event from a firewall or an IDS, or a plain
               JSON line from a script. It joins this host's evidence on the
               peer address — the one identifier two machines agree on — so the
               same command-and-control address seen from two places is one
               incident. Remote evidence corroborates and never directs: a
               response is only ever planned for this host's own artefacts

New files are scanned as they land, through native notifications for watched paths
and persist. Flagged files are remembered, so a file dropped now joins the process
that runs it an hour later.

It defends by default: confirmed processes are frozen, confirmed files go to the
vault, and the kernel and firewall blocks arm themselves where the host can do
them. --report-only turns the whole response surface off and leaves it alerting
and forwarding, which is the mode to watch in for a while on a host you do not
know yet.

What makes that safe to leave on is not the default, it is what counts as
confirmed. Nothing here acts on one layer's opinion, and every default action is
reversible: 'stop' freezes a process with its memory intact for you to look at,
rather than killing it, and the vault restores. A CONFIRMED incident needs one
of:

  live state     a shell really on a socket or pipe relay, a set-uid shell, memfd
                 execution, a process with no file on disk holding a socket, a
                 kernel guard event, a canary rewritten or deleted
  two layers     independent layers agree on the same artefact
  known-bad      a hash or YARA hit, for a file

One layer's opinion alone is an alert for a human. In particular text in argv
never confirms anything: 'grep "/dev/tcp" notes.txt' reads like the attack. Only a
file the content scanner flagged is quarantined, never a cron table or PAM stack,
and never anything in a system path. PID 1, the responder and its ancestors are
never signalled. Only a peer the kernel reported a connection to is blocked,
never an address that merely appears in a file's text, and never one the host
itself needs.

Flags:
  --report-only         change nothing: alert and forward, never act
  --config <file>       agent configuration (default `+trust.DefaultConfigPathForOS()+`). The
                        only place a setting can be signed, so it is where the
                        SIEM address belongs. Precedence: built-in default, then
                        this file, then the command line.
  --siem <addr>         where to forward incidents: an IP, host, host:port or a
                        full URL. '10.0.0.5' means https://10.0.0.5:55000
  --once                run one cycle over the watch roots and exit
  --interval <d>        how often the process, persistence and canary layers
                        re-read the host, besides on a change (default 30s)
  --watch <dir>         watch this tree; repeatable (default: high-risk locations,
                        mounted external storage, Wine/Proton drop zones, and VM configs/shares)
  --no-watch            do not watch files in real time
  --no-external         do not auto-discover or watch mounted external/removable storage
  --no-wine             do not auto-discover or watch Wine/Proton prefix drop zones
  --no-vms              do not auto-discover or watch installed VM configs and shared folders
  --respond <action>    stop, kill or none for confirmed processes. An empty
                        value also means none: --respond '', --respond none and
                        --respond= are the same switch (default stop: frozen,
                        memory intact for forensics, reversible)
  --quarantine          move confirmed files into the vault (default on)
  --quarantine-store <dir>  vault directory
  --netblock            drop traffic to and from a confirmed incident's peers,
                        in cau's own nftables table or iptables chains (default
                        on; skipped with a clear line if there is no firewall)
  --block-ttl <d>       how long such a block lasts (default 1h; 0 means until
                        it is removed). Loopback, this host's own addresses, its
                        gateways and its resolvers are never blocked
  --sever               with --netblock: also destroy established connections to
                        a blocked peer (needs ss and kernel support)
  --netblock-dry-run    log the firewall commands and run none of them
  --ingest <path>       read telemetry from this file or directory; repeatable
  --ingest-max-age <d>  ignore ingested events older than this (default 24h;
                        0 keeps everything)
  --block-exe           ask the kernel to refuse confirmed files (default on;
                        skipped with a clear line if cau-kernel is absent)
  --kernel-bin <path>   the cau-kernel binary (default cau-kernel)
  --kernel-events <f>   cau-kernel guard event log
  --canary-manifest <f> canary manifest from 'cau canary plant'
  --package-interval <d> how often to audit packages (default 1h; 0 disables)
  --selftest-interval <d> how often to verify detection-content integrity
                        (default 15m; 0 disables)
  --selftest-manifest <f> baseline from 'cau selftest --record'
                        (default: integrity.json next to the signature DB)
  --selftest-pubkey <f> Ed25519 public key (hex) for the signed baseline
  --feed-reload <d>     how often to re-read the feed from disk
                        (default 10m; 0 disables)
  --rules <path>  --db <path>  --fuzzy-db <path>  --feed <path>   detection content
  --persist-root <dir>  filesystem the persistence layer audits (default /)
  --host-root <dir>  filesystem the host's own surfaces are read from — the
                     systemd generator directories, the bpffs root, the
                     package database (default /)
  --dpkg-info <dir>  --pacman-local <dir>   where the package layer reads the
                        installed-package databases from
  --format <fmt>        text or json lines (default text)
  --packet-interface <name>  Linux Ethernet interface, any (default), or off
  --packet-window <d>        packet collection time for --once (default 6s)
  --no-process  --no-persistence  --no-network  --no-selftest   disable a layer
  --proc-root <dir>  --etc-root <dir>   override /proc and /etc (testing)

Tamper resistance. The agent is left running, so what it does is decided by
files, which makes those files a target. Every one it reads is checked twice:
how it sits on disk (a symlink, a group- or world-writable file, or one owned by
somebody else is refused, because each is a way to change the contents after the
check), and against the signed baseline from 'cau selftest --record'. The
baseline covers the signature DB, the YARA rules, the fuzzy DB, the threat feed,
this configuration file and the agent binary, and it pins the SIEM address.

  feed      verified on every reload, not just on the selftest interval, since
            the reload is what an emptied feed would ride in on. A feed that
            fails is refused and the last good one stays live
  siem      pinned, so editing the config to point somewhere else neither
            silences the stream nor redirects it: the baselined address is used
            and the edit is raised as an incident
  others    any drift raises a CONFIRMED incident on its own (T1562.001)

A failed check never disables the agent. Refusing to run because one file
changed would hand an attacker a one-file off switch for the defence, so the
agent keeps the last trustworthy value and says so loudly instead.

SIEM forwarding (free, see docs/pricing.md). Each incident is posted as one OCSF
Detection Finding, in the same envelope as 'cau scan --format ocsf', so one rule
matches both. Delivery runs on its own goroutine: detection never waits on the
network, an unreachable manager costs a bounded queue whose oldest entry is
dropped to admit a newer one, and failures are retried with a backoff. The local
report stays the complete record either way.

  --wazuh-url <base>    Wazuh Manager API base (e.g. https://wazuh.host:55000)
  --wazuh-user <user>   API user
  --wazuh-password-env <var>  variable holding the password (default WAZUH_PASSWORD;
                        never passed on argv, which is world-readable in /proc)
  --wazuh-ca <file>     PEM CA bundle to trust for the manager's TLS certificate
  --wazuh-insecure      skip TLS verification (explicit opt-in)
  --wazuh-timeout <d>   per-request timeout (default 10s)
  --sink-url <url>      SIEM/log collector destination (udp://, tcp://, tls://, http(s)://)
  --sink-format <fmt>   wire format for --sink-url: ecs, cef, leef, gelf, syslog, syslog-ecs, syslog-cef, syslog-leef, otlp (default ecs)
  --sink-index <name>   OpenSearch/Elasticsearch _bulk index for --sink-url with --sink-format ecs
  --sink-auth-env <var> env var holding HTTP Authorization header for --sink-url
  --sink-ca <file>      PEM CA bundle for --sink-url TLS verification
  --sink-insecure       skip TLS verification / allow http:// for --sink-url
  --sink-timeout <d>    per-request timeout for --sink-url (default 10s)
  --forward-queue <n>   incidents buffered while the SIEM is down (default 4096)
  --pq-icmp-target <h>  comma-separated Management Dashboard target(s) (LAN IP, public IP, or Cloudflare Tunnel https:// URL)
  --pq-icmp-pubkey <f>  recipient dashboard hybrid ML-KEM-1024 + X25519 public key (.pub)
  --pq-icmp-channels <n> parallel channels for 4-packet QUIC-FEC striping (default 4)
  --pq-icmp-transport <t> carrier for PQ-ICMP: icmp, icmp6, udp, or https (Cloudflare Tunnel / remote HTTPS)
  --pq-icmp-token-env <v> env var holding optional dashboard Bearer token (default CAU_DASHBOARD_TOKEN)
  --cf-access-id-env <v>  env var holding Cloudflare Access Service Token ID (default CF_ACCESS_CLIENT_ID)
  --cf-access-secret-env <v> env var holding Cloudflare Access Service Token Secret (default CF_ACCESS_CLIENT_SECRET)

Exit codes (with --once): 0 nothing found, 1 incidents, 2 incomplete packet
collection, 3 run failed, 4 usage.
`)
}

type multiFlag []string

func (m *multiFlag) String() string     { return strings.Join(*m, ",") }
func (m *multiFlag) Set(v string) error { *m = append(*m, v); return nil }

// defendFlags holds the parsed CLI options for `cau defend`.
type defendFlags struct {
	watchDirs          multiFlag
	once               bool
	interval           time.Duration
	noWatch            bool
	noExternal         bool
	noWine             bool
	noVMs              bool
	respond            string
	quarantineFlag     bool
	reportOnly         bool
	configPath         string
	siem               string
	store              string
	blockExe           bool
	kernelBin          string
	kernelEvents       string
	canaryManifest     string
	packageInterval    time.Duration
	rulesFlag          string
	dbFlag             string
	fuzzyFlag          string
	feedPath           string
	feedInterval       time.Duration
	selftestManifest   string
	selftestInterval   time.Duration
	selftestPubKeyFile string
	format             string
	wazuhURL           string
	wazuhUser          string
	wazuhPasswordEnv   string
	wazuhCA            string
	wazuhInsecure      bool
	wazuhTimeout       time.Duration
	sinkURL            string
	sinkFormat         string
	sinkIndex          string
	sinkAuthEnv        string
	sinkCA             string
	sinkInsecure       bool
	sinkTimeout        time.Duration
	forwardQueue       int
	pqICMPTarget       string
	pqICMPPubKey       string
	pqICMPChannels     int
	pqICMPTransport    string
	pqICMPTokenEnv     string
	cfAccessIDEnv      string
	cfAccessSecretEnv  string
	netblockOn         bool
	blockTTL           time.Duration
	sever              bool
	netblockDry        bool
	ingestPaths        multiFlag
	ingestMaxAge       time.Duration
	noNetwork          bool
	packetInterface    string
	packetWindow       time.Duration
	etcRoot            string
	noProcess          bool
	noPersistence      bool
	noSelftest         bool
	procRoot           string
	persistRoot        string
	hostRoot           string
	dpkgInfo           string
	pacmanDir          string
	given              map[string]bool
}

func parseDefendFlags(args []string, stderr io.Writer) (*defendFlags, error) {
	f := &defendFlags{given: map[string]bool{}}
	fs := flag.NewFlagSet("defend", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { defendUsage(stderr) }
	fs.Var(&f.watchDirs, "watch", "watch this tree (repeatable)")
	fs.BoolVar(&f.once, "once", false, "run one cycle and exit")
	fs.DurationVar(&f.interval, "interval", 30*time.Second, "cycle period")
	fs.BoolVar(&f.noWatch, "no-watch", false, "do not watch files in real time")
	fs.BoolVar(&f.noExternal, "no-external", false, "do not auto-discover or watch mounted external/removable storage")
	fs.BoolVar(&f.noWine, "no-wine", false, "do not auto-discover or watch Wine/Proton prefix drop zones")
	fs.BoolVar(&f.noVMs, "no-vms", false, "do not auto-discover or watch installed VM configs and shared folders")
	fs.StringVar(&f.respond, "respond", string(procscan.ActionStop), "act on confirmed processes: stop, kill or none")
	fs.BoolVar(&f.quarantineFlag, "quarantine", true, "move confirmed files into the vault")
	fs.BoolVar(&f.reportOnly, "report-only", false, "change nothing: alert and forward, but never stop, quarantine or block")
	fs.StringVar(&f.configPath, "config", "", "agent configuration file (default "+trust.DefaultConfigPathForOS()+")")
	fs.StringVar(&f.siem, "siem", "", "SIEM address: an IP, host, host:port or full URL (overrides the config file)")
	fs.StringVar(&f.store, "quarantine-store", "", "vault directory")
	fs.BoolVar(&f.blockExe, "block-exe", true, "ask the kernel to refuse confirmed files (skipped when cau-kernel is absent)")
	fs.StringVar(&f.kernelBin, "kernel-bin", "cau-kernel", "the cau-kernel binary")
	fs.StringVar(&f.kernelEvents, "kernel-events", "", "cau-kernel guard event log")
	fs.StringVar(&f.canaryManifest, "canary-manifest", "", "canary manifest")
	fs.DurationVar(&f.packageInterval, "package-interval", time.Hour, "how often to audit packages; 0 disables")
	fs.StringVar(&f.rulesFlag, "rules", "", "YARA rule file or directory")
	fs.StringVar(&f.dbFlag, "db", "", "signature database")
	fs.StringVar(&f.fuzzyFlag, "fuzzy-db", "", "fuzzy signature database")
	fs.StringVar(&f.feedPath, "feed", "", "abuse-intel feed")
	fs.DurationVar(&f.feedInterval, "feed-reload", 10*time.Minute, "how often to re-read the feed from disk; 0 disables")
	fs.StringVar(&f.selftestManifest, "selftest-manifest", "", "selftest baseline manifest (default: integrity.json next to the signature DB)")
	fs.DurationVar(&f.selftestInterval, "selftest-interval", 15*time.Minute, "how often to verify detection-content integrity; 0 disables")
	fs.StringVar(&f.selftestPubKeyFile, "selftest-pubkey", "", "Ed25519 public key (hex) for the signed selftest manifest")
	fs.StringVar(&f.format, "format", "text", "text or json")
	fs.StringVar(&f.wazuhURL, "wazuh-url", "", "Wazuh Manager API base; forwards each incident as an OCSF Detection Finding")
	fs.StringVar(&f.wazuhUser, "wazuh-user", "", "Wazuh API user for --wazuh-url")
	fs.StringVar(&f.wazuhPasswordEnv, "wazuh-password-env", "WAZUH_PASSWORD", "environment variable holding the Wazuh API password (never on argv)")
	fs.StringVar(&f.wazuhCA, "wazuh-ca", "", "PEM CA bundle to trust the Wazuh manager's TLS certificate")
	fs.BoolVar(&f.wazuhInsecure, "wazuh-insecure", false, "skip Wazuh TLS verification (explicit opt-in; also allows http://)")
	fs.DurationVar(&f.wazuhTimeout, "wazuh-timeout", wazuh.DefaultTimeout, "per-request timeout for the forwarder")
	fs.StringVar(&f.sinkURL, "sink-url", "", "SIEM/log collector destination (udp://, tcp://, tls://, http(s)://)")
	fs.StringVar(&f.sinkFormat, "sink-format", "ecs", "wire format for --sink-url (ecs, cef, leef, gelf, syslog*, otlp)")
	fs.StringVar(&f.sinkIndex, "sink-index", "", "OpenSearch/Elasticsearch _bulk index for --sink-url with --sink-format ecs")
	fs.StringVar(&f.sinkAuthEnv, "sink-auth-env", "", "env var holding HTTP Authorization header for --sink-url")
	fs.StringVar(&f.sinkCA, "sink-ca", "", "PEM CA bundle for --sink-url TLS verification")
	fs.BoolVar(&f.sinkInsecure, "sink-insecure", false, "skip TLS verification / allow http:// for --sink-url")
	fs.DurationVar(&f.sinkTimeout, "sink-timeout", collector.DefaultTimeout, "per-request timeout for --sink-url")
	fs.IntVar(&f.forwardQueue, "forward-queue", forward.DefaultQueue, "incidents buffered while the SIEM is unreachable; the oldest is dropped when full")
	fs.StringVar(&f.pqICMPTarget, "pq-icmp-target", "", "comma-separated Management Dashboard target(s) (LAN IP, public IP, or Cloudflare Tunnel https:// URL)")
	fs.StringVar(&f.pqICMPPubKey, "pq-icmp-pubkey", "", "recipient dashboard hybrid ML-KEM-1024 + X25519 public key (.pub)")
	fs.IntVar(&f.pqICMPChannels, "pq-icmp-channels", pqicmp.DefaultChannels, "parallel channels for 4-packet QUIC-FEC striping (default 4, max 16)")
	fs.StringVar(&f.pqICMPTransport, "pq-icmp-transport", "icmp", "carrier for --pq-icmp-target: icmp, icmp6, udp, or https (Cloudflare Tunnel)")
	fs.StringVar(&f.pqICMPTokenEnv, "pq-icmp-token-env", "CAU_DASHBOARD_TOKEN", "env var holding optional dashboard Bearer token")
	fs.StringVar(&f.cfAccessIDEnv, "cf-access-id-env", "CF_ACCESS_CLIENT_ID", "env var holding Cloudflare Access Service Token ID")
	fs.StringVar(&f.cfAccessSecretEnv, "cf-access-secret-env", "CF_ACCESS_CLIENT_SECRET", "env var holding Cloudflare Access Service Token Secret")
	fs.BoolVar(&f.netblockOn, "netblock", true, "drop traffic to and from a confirmed incident's peers (skipped with no firewall)")
	fs.DurationVar(&f.blockTTL, "block-ttl", netblock.DefaultTTL, "how long a network block lasts; 0 means until it is removed")
	fs.BoolVar(&f.sever, "sever", false, "with --netblock: also destroy established connections to a blocked peer")
	fs.BoolVar(&f.netblockDry, "netblock-dry-run", false, "log the firewall commands and run none of them")
	fs.Var(&f.ingestPaths, "ingest", "read telemetry from this file or directory (repeatable)")
	fs.DurationVar(&f.ingestMaxAge, "ingest-max-age", 24*time.Hour, "ignore ingested events older than this; 0 keeps everything")
	fs.BoolVar(&f.noNetwork, "no-network", false, "disable the network layer")
	fs.StringVar(&f.packetInterface, "packet-interface", "", "Linux Ethernet interface, any (default), or off")
	fs.DurationVar(&f.packetWindow, "packet-window", netscan.DefaultPacketWindow, "packet collection time for --once")
	fs.StringVar(&f.etcRoot, "etc-root", "/etc", "override /etc (testing)")
	fs.BoolVar(&f.noProcess, "no-process", false, "disable the process layer")
	fs.BoolVar(&f.noPersistence, "no-persistence", false, "disable the persistence layer")
	fs.BoolVar(&f.noSelftest, "no-selftest", false, "disable the selftest layer")
	fs.StringVar(&f.procRoot, "proc-root", "/proc", "override /proc (testing)")
	fs.StringVar(&f.persistRoot, "persist-root", "/", "filesystem to audit for persistence")
	fs.StringVar(&f.hostRoot, "host-root", "/", "filesystem to read the host's own surfaces from (the systemd generator directory, the bpffs root, the package database)")
	fs.StringVar(&f.dpkgInfo, "dpkg-info", defaultDpkgInfo, "dpkg info directory")
	fs.StringVar(&f.pacmanDir, "pacman-local", defaultPacmanLocal, "pacman local database")
	if err := fs.Parse(interspersed(fs, args)); err != nil {
		return nil, err
	}
	// Which flags were typed, so the configuration file can sit between the
	// built-in defaults and an explicit command line without ever overriding
	// something the operator just asked for.
	fs.Visit(func(fl *flag.Flag) { f.given[fl.Name] = true })
	return f, nil
}

func cmdDefend(args []string, stdout, stderr io.Writer) int {
	stop := make(chan struct{})
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(sig)
	finished := make(chan struct{})
	defer close(finished)
	go func() {
		select {
		case <-sig:
			close(stop)
		case <-finished:
		}
	}()
	return runDefend(args, stdout, stderr, stop, nil)
}

func runDefend(args []string, stdout, stderr io.Writer, stop <-chan struct{}, ready func()) int {
	f, err := parseDefendFlags(args, stderr)
	if err != nil {
		return report.ExitUsage
	}

	var statusMu sync.Mutex
	status := func(format string, a ...interface{}) {
		statusMu.Lock()
		defer statusMu.Unlock()
		fmt.Fprintf(stderr, format+"\n", a...)
	}
	desktopHost := (runtime.GOOS == "windows" || runtime.GOOS == "darwin") && f.procRoot == "/proc"
	androidHost := runtime.GOOS == "android" && f.procRoot == "/proc"
	if desktopHost {
		status("[*] using native desktop process, startup and connection providers")
		if !f.given["dpkg-info"] && !f.given["pacman-local"] {
			f.packageInterval = 0
		}
	}
	if androidHost {
		status("[*] using Android process, startup, network and file-watch providers")
		if !f.given["dpkg-info"] && !f.given["pacman-local"] {
			f.packageInterval = 0
		}
	}

	cfg, cfgErr := trust.LoadConfig(f.configPath)
	var faults []startFault
	if cfgErr != nil {
		// A configuration file that exists but cannot be trusted is not believed
		// and not silently skipped: falling back to defaults without a word is
		// what an attacker who made it unsafe would be hoping for, and it would
		// look like a healthy start. Tamper is what stops it looking healthy.
		status("[TAMPER] running on built-in defaults: %s", report.TermSafe(cfgErr.Error()))
		faults = append(faults, startFault{tamperConfig, cfgErr.Error(),
			"the configuration cannot be trusted, so the agent is running on built-in defaults: " + cfgErr.Error()})
		cfg = trust.Config{}
	}
	if cfg.Path != "" {
		status("[*] configuration: %s", cfg.Path)
		for _, k := range cfg.Unknown {
			status("[WARN] %s: unknown setting %q, ignored", cfg.Path, k)
		}
		for _, w := range cfg.ExcludeWarnings {
			status("[WARN] %s: %s", cfg.Path, w)
		}
	}
	exclude := []string{}
	// A configuration whose digest drifted from the signed baseline must not
	// move the response posture: freeze the file's response-affecting keys
	// at their defaults/flags and raise the drift as tamper (the startFault
	// below is raised on the incident stream once the defender exists).
	// The baseline and key are resolved here exactly as they are for the
	// guard built later, so the check and the guard agree.
	earlyManifest := f.selftestManifest
	if earlyManifest == "" && !f.noSelftest {
		earlyManifest = discoverSelftestManifest(f.dbFlag)
	}
	if f.noSelftest {
		earlyManifest = ""
	}
	earlyPub, earlyKeyErr := defendPubkey(f.selftestPubKeyFile)
	drifted, driftReason := configDrifted(cfg, earlyManifest, earlyPub.key, earlyKeyErr)
	if drifted {
		status("[TAMPER] running on built-in defaults for response settings: %s", report.TermSafe(driftReason))
		faults = append(faults, startFault{tamperConfig, driftReason,
			"the agent configuration drifted from its signed baseline, so its response settings (respond, quarantine, block-exe, netblock, report-only, feed, quarantine-store, exclude) were not applied and the defaults are in force: " + driftReason})
	}
	applyConfigDefaults(cfg, f.given, &f.respond, &f.quarantineFlag, &f.blockExe, &f.netblockOn, &f.reportOnly, &f.feedPath, &f.store, &exclude, drifted)

	if f.format != "text" && f.format != "json" {
		return fail(stderr, report.ExitUsage, "--format must be text or json")
	}
	// Normalise case and surrounding whitespace once before validating and
	// before applyReportOnly, so --respond NONE and --respond "stop " both work
	// identically everywhere downstream.
	f.respond = strings.ToLower(strings.TrimSpace(f.respond))
	if action := procscan.Action(f.respond); action != "" && action != procscan.ActionStop &&
		action != procscan.ActionKill && f.respond != "none" {
		return fail(stderr, report.ExitUsage, "--respond must be stop, kill or none")
	}
	applyReportOnly(f.reportOnly, &f.respond, &f.quarantineFlag, &f.blockExe, &f.netblockOn)
	action := procscan.Action(f.respond)
	if desktopHost {
		f.blockExe = false
		f.netblockOn = f.netblockOn && (f.given["netblock"] || cfg.Netblock != nil)
		if f.once && f.netblockOn && !f.netblockDry {
			return fail(stderr, report.ExitUsage, "desktop network response requires a running defend service or interval scan")
		}
	}
	if f.interval <= 0 {
		return fail(stderr, report.ExitUsage, "--interval must be positive")
	}
	if f.packetWindow < 0 {
		return fail(stderr, report.ExitUsage, "--packet-window must not be negative")
	}
	if f.store == "" {
		f.store = defaultQuarantineDir()
	}
	if f.blockTTL < 0 {
		return fail(stderr, report.ExitUsage, "--block-ttl must not be negative")
	}
	if !f.reportOnly {
		if f.sever && !f.netblockOn {
			return fail(stderr, report.ExitUsage, "--sever needs network blocking, which --netblock=false turned off")
		}
		if f.netblockDry && !f.netblockOn {
			return fail(stderr, report.ExitUsage, "--netblock-dry-run needs network blocking, which --netblock=false turned off")
		}
	}

	if f.procRoot != "" && f.procRoot != "/proc" {
		if armed := armedActions(action, f.quarantineFlag, f.netblockOn, f.blockExe); armed != "" {
			status("[WARN] --proc-root is %s, not /proc, so process identity is read from a fixture while "+
				"signals still reach this kernel: %s will act on whatever really holds the PIDs that fixture names",
				f.procRoot, armed)
		}
	}

	engine, closeEngine, contentFaults, loadedContent := defendEngine(f.rulesFlag, f.dbFlag, f.fuzzyFlag, status)
	faults = append(faults, contentFaults...)
	var contentDriftNote string
	if drift := contentDrift(loadedContent); drift != "" {
		status("[WARN] %s", report.TermSafe(drift))
		contentDriftNote = drift
	}
	var engineInUse atomic.Bool // a scan abandoned at stop is still reading the rules
	defer func() {
		if !engineInUse.Load() {
			closeEngine()
		}
	}()

	roots := defendWatchRoots(f.watchDirs)
	effective, excludeWarnings, resolveErr := trust.ResolveExclusions(exclude)
	if resolveErr != nil {
		return fail(stderr, report.ExitUsage, "%s", resolveErr.Error())
	}
	// Only log warnings that trust.LoadConfig did not already surface.
	if cfg.Path == "" {
		for _, w := range excludeWarnings {
			status("[WARN] %s", w)
		}
	}
	for _, e := range effective {
		if removed := removeRoot(roots, e); len(removed) != len(roots) {
			roots = removed
		}
	}
	canaryPath := f.canaryManifest
	if canaryPath == "" {
		canaryPath = discoverCanaryManifest(status)
	}
	kernelPath := f.kernelEvents
	if kernelPath == "" {
		kernelPath = discoverKernelEvents(status)
	}
	stManifest := f.selftestManifest
	if stManifest == "" && !f.noSelftest {
		stManifest = discoverSelftestManifest(f.dbFlag)
	}
	if f.noSelftest {
		stManifest = ""
	}
	resolvedFeed := resolveFeedPath(f.feedPath)
	// Probe kernel exec-blocking capability BEFORE constructing defender so
	// d.blockExe accurately reflects whether blocking is armed.
	if f.blockExe && !kernelGuardAvailable(f.kernelBin) {
		status("[*] kernel exec-blocking unavailable (%s not found): the other responses still act", f.kernelBin)
		f.blockExe = false
	}
	if f.blockExe {
		if err := kernelGuardCanBlock(f.kernelBin); err != nil {
			status("[WARN] --block-exe: %v", err)
			f.blockExe = false
		}
	}
	selftestPub, keyErr := defendPubkey(f.selftestPubKeyFile)
	snapshotContext, cancelSnapshots := context.WithCancel(context.Background()) // audit:ok daemon context cancelled by its shutdown channel
	defer cancelSnapshots()
	go func() {
		select {
		case <-stop:
			cancelSnapshots()
		case <-snapshotContext.Done():
		}
	}()
	defaultScope := len(f.watchDirs) == 0
	watchExternal := !f.noWatch && ((!f.noExternal && defaultScope) || (f.given["no-external"] && !f.noExternal))
	watchWine := !f.noWatch && ((!f.noWine && defaultScope) || (f.given["no-wine"] && !f.noWine))
	watchVMs := !f.noWatch && ((!f.noVMs && defaultScope) || (f.given["no-vms"] && !f.noVMs))
	targetRoot := f.hostRoot
	if targetRoot == "/" && f.persistRoot != "" && f.persistRoot != "/" {
		targetRoot = f.persistRoot
	}
	d := &defender{
		engine: engine, procRoot: f.procRoot, persistRoot: f.persistRoot, hostRoot: f.hostRoot,
		provenance: provenance.NewOwnerOnly(f.hostRoot),
		feedPath:   resolvedFeed, feedInterval: f.feedInterval,
		process: !f.noProcess, persistence: !f.noPersistence, snapshotContext: snapshotContext, desktopHost: desktopHost,
		kernelEvents: kernelPath, canaryManifest: canaryPath,
		packageInterval:  f.packageInterval,
		selftestManifest: stManifest, selftestInterval: f.selftestInterval, selftestPubKey: selftestPub,
		selftestKeyFile: f.selftestPubKeyFile, selftestKeyErr: keyErr,
		dpkgInfo: f.dpkgInfo, pacmanDir: f.pacmanDir,
		action: action, quarantine: f.quarantineFlag, store: f.store, blockExe: f.blockExe, kernelBin: f.kernelBin,
		network: !f.noNetwork, etcRoot: f.etcRoot,
		roots: roots, exclude: effective, json: f.format == "json", out: stdout, warn: status,
		watchExternal: watchExternal, watchWine: watchWine, watchVMs: watchVMs,
		targetOpts: targets.Options{HostRoot: targetRoot},
	}
	if len(f.ingestPaths) > 0 {
		d.ingestPaths = []string(f.ingestPaths)
		d.feeder = ingest.NewReader(ingest.Options{MaxAge: f.ingestMaxAge})
		d.ingestMaxAge = f.ingestMaxAge
	}
	if f.netblockOn {
		b, err := netblock.Open(netblock.Options{
			TTL:      blockTTLValue(f.blockTTL),
			DryRun:   f.netblockDry,
			Protect:  netblock.LocalProtect(f.procRoot, f.etcRoot),
			ProcRoot: f.procRoot,
			EtcRoot:  f.etcRoot,
			Ledger:   netblock.DefaultLedger(""),
			Sever:    f.sever,
		})
		if err != nil {
			status("[WARN] --netblock: %v", err)
		} else {
			d.blocker = b
			defer func() {
				if err := b.Close(); err != nil {
					status("[WARN] network: %s", report.TermSafe(err.Error()))
				}
			}()
			status("[*] network blocking armed: %s, blocks last %s, never touching %s",
				b.Backend(), blockDuration(b), strings.Join(b.Protected(), " "))
		}
	}

	d.ready()

	guard, gerr := trust.NewGuard(stManifest, d.selftestPubKey.key)
	switch {
	case keyErr != nil:
		guard = trust.Distrusted(stManifest, nil, keyErr)
	case gerr != nil:
		guard = trust.Distrusted(stManifest, d.selftestPubKey.key, gerr)
	}
	d.guard = guard
	for _, fault := range faults {
		d.tamper(fault.class, fault.reason, fault.detail)
	}
	if contentDriftNote != "" {
		d.weakness(weakContentDrift, "digest", contentDriftNote)
	}
	switch {
	case guard.Fault() != nil:
		status("[TAMPER] the integrity baseline cannot be checked: %s", report.TermSafe(guard.Fault().Error()))
		d.distrust(guard.Fault())
	case !guard.Loaded():
		status("[*] no integrity baseline: content and configuration cannot be verified (record one with 'cau selftest --record')")
	case guard.Signed():
		status("[*] integrity baseline %s verified against the pinned key", guard.Path())
		keys := trust.SigningKeysNearby(filepath.Dir(guard.Path()), filepath.Dir(trust.DefaultConfigPathForOS()))
		if keys = withoutPath(keys, d.selftestPubKey.path); len(keys) > 0 {
			status("[WARN] what looks like a signing key is on this host (%s): an attacker who can rewrite the content can sign their own baseline over it, which makes the signature worth no more than a digest. Keep it elsewhere.",
				strings.Join(keys, " "))
			d.weakness(weakSigningKeyOnHost, strings.Join(keys, " "),
				"a signing key appears to be stored on the host it signs for ("+strings.Join(keys, " ")+"), so the baseline's signature can be forged locally")
		}
	default:
		status("[*] integrity baseline %s loaded, unsigned (pin a key with --selftest-pubkey to resist a rewrite of the baseline itself)", guard.Path())
	}

	d.feedLayer()

	siemAddr := d.resolveSIEM(f.siem, f.given["siem"], cfg, status)
	forwardOpts := defendForward{
		url: trust.SIEMURL(siemAddr), user: f.wazuhUser, passwordEnv: f.wazuhPasswordEnv,
		ca: f.wazuhCA, insecure: f.wazuhInsecure, timeout: f.wazuhTimeout, queue: f.forwardQueue,
	}
	if strings.TrimSpace(f.wazuhURL) != "" {
		forwardOpts.url = f.wazuhURL
	}
	if forwardOpts.user == "" {
		forwardOpts.user = cfg.SIEMUser
	}
	if forwardOpts.ca == "" {
		forwardOpts.ca = cfg.SIEMCA
	}
	if cfg.SIEMInsecure && !f.given["wazuh-insecure"] {
		forwardOpts.insecure = true
	}
	if cfg.SIEMPasswordEnv != "" && !f.given["wazuh-password-env"] {
		forwardOpts.passwordEnv = cfg.SIEMPasswordEnv
	}
	forwardOpts.certPins = d.resolveCertPins(cfg, status)
	closeSink, err := d.startForward(forwardOpts, status)
	if err != nil {
		if f.given["wazuh-url"] || f.given["siem"] {
			return fail(stderr, report.ExitUsage, "%v", err)
		}
		status("[TAMPER] incidents are only being reported locally: %s", report.TermSafe(err.Error()))
		d.tamper(tamperForward, err.Error(),
			"the configured SIEM forwarder cannot run, so incidents are only being reported locally: "+err.Error())
		closeSink = func() {}
	}
	defer closeSink()

	closeCollectorSink, err := d.startCollectorSink(defendCollectorSink{
		url:      f.sinkURL,
		format:   f.sinkFormat,
		index:    f.sinkIndex,
		authEnv:  f.sinkAuthEnv,
		ca:       f.sinkCA,
		insecure: f.sinkInsecure,
		timeout:  f.sinkTimeout,
		queue:    f.forwardQueue,
		certPins: forwardOpts.certPins,
	}, status)
	if err != nil {
		return fail(stderr, report.ExitUsage, "%v", err)
	}
	defer closeCollectorSink()

	closePQSink, err := d.startPQICMPForward(defendPQICMP{
		targets:     f.pqICMPTarget,
		pubKey:      f.pqICMPPubKey,
		channels:    f.pqICMPChannels,
		transport:   f.pqICMPTransport,
		tokenEnv:    f.pqICMPTokenEnv,
		cfIDEnv:     f.cfAccessIDEnv,
		cfSecretEnv: f.cfAccessSecretEnv,
		queue:       f.forwardQueue,
	}, status)
	if err != nil {
		return fail(stderr, report.ExitUsage, "%v", err)
	}
	defer closePQSink()

	if d.network {
		d.packet = netscan.OpenPacketSensor(snapshotContext, f.packetInterface, f.procRoot, f.etcRoot)
		defer d.packet.Close()
	}
	if f.once {
		d.packet.Wait(snapshotContext, f.packetWindow)
		d.sweepDue.Store(!f.noWatch)
		fresh := d.cycle()
		if len(fresh) > 0 || len(d.seen) > 0 {
			return report.ExitThreat
		}
		if d.packet != nil && d.packet.Status().State != "active" {
			return report.ExitScanFailed
		}
		return report.ExitOK
	}

	if d.blockExe {
		if note := kernelGuardAuditNote(d.kernelBin); note != "" {
			status("[WARN] %s", note)
			d.weakness("defend.weak.kernel-audit-only", "audit", note)
		}
	}
	if os.Getenv("GOMEMLIMIT") == "" {
		debug.SetMemoryLimit(defendMemoryLimit)
	}
	hardenRep := harden.Apply()
	status("[*] %s", hardenRep.Summary())
	if len(hardenRep.Concealment.EnvStripped) > 0 {
		vars := strings.Join(hardenRep.Concealment.EnvStripped, ",")
		d.tamper("defend.tamper.env-injection", vars,
			"loader injection variables ("+vars+") were present in cau defend's launch environment and stripped at startup")
	}
	if hardenRep.Concealment.TracerPID != 0 {
		d.tamper("defend.tamper.tracer-attached", fmt.Sprintf("pid=%d", hardenRep.Concealment.TracerPID),
			fmt.Sprintf("a debugger or ptrace tracer (PID %d) was attached to cau defend at startup", hardenRep.Concealment.TracerPID))
	}
	var w *watch.Watcher
	if !f.noWatch {
		d.sweepDue.Store(true)
		if w, err = watch.New(roots, 0); err != nil {
			status("[WARN] real-time watching unavailable, relying on the %s file sweep: %s", d.sweepEvery, report.TermSafe(err.Error()))
			w = nil
		} else {
			w.SetReportSymlinks(true)
			defer w.Close()
			status("[*] watching %d directory subscriptions", w.Dirs())
			if w.Dirs() == 0 {
				status("[WARN] no directories are attached to the real-time watcher")
			}
			if w.Truncated() {
				status("[WARN] real-time coverage is incomplete: the directory limit was reached, or a directory could not be read or watched, so the %s file sweep covers those gaps", d.sweepEvery)
			}
		}
	}
	startWatchdog(stop, status)
	if sdnotify.Enabled() {
		_ = sdnotify.Ready()
	}
	selftestState := "off"
	if d.selftestManifest != "" && d.selftestInterval > 0 {
		selftestState = d.selftestInterval.String() + " (" + d.selftestManifest + ")"
	}
	feedState := "off"
	if d.feedPath != "" && d.feedInterval > 0 {
		feedState = d.feedInterval.String() + " (" + d.feedPath + ")"
	}
	forwardState := "off"
	if d.sink != nil {
		forwardState = redactedURL(forwardOpts.url)
	}
	netState := "off"
	if d.network {
		netState = "on"
		if d.blocker != nil {
			netState = "on, blocking with " + string(d.blocker.Backend())
		}
	}
	ingestState := "off"
	if d.feeder != nil {
		ingestState = strings.Join(d.ingestPaths, ", ")
	}
	status("[*] network layer %s; external telemetry %s", netState, ingestState)
	status("[*] target monitors: external=%v wine=%v vms=%v", d.watchExternal, d.watchWine, d.watchVMs)
	stance := "DEFENDING"
	if f.reportOnly {
		stance = "REPORT-ONLY (changing nothing)"
	}
	status("[*] %s: %d scan workers, every layer on its own schedule, host re-read every %s and on any change",
		stance, d.workers, f.interval)
	status("[*] response: respond=%q quarantine=%v block-exe=%v netblock=%v | integrity=%s | selftest=%s feed-reload=%s forward=%s",
		f.respond, f.quarantineFlag, f.blockExe, d.blocker != nil, integrityState(d.guard), selftestState, feedState, forwardState)
	if ready != nil {
		ready()
	}
	d.run(w, f.interval, stop, status)
	engineInUse.Store(d.abandoned.Load())
	if sdnotify.Enabled() {
		_ = sdnotify.Stopping()
	}
	return report.ExitOK
}
