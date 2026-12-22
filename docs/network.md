# The network plane — NDR, cross-domain correlation and blocking

The file detectors answer "is this file malicious?" and `cau ps` answers "is
anything running that shouldn't be?". This document covers the third question:
**what is this host talking to, who on this host is doing the talking, and what
may be done about it.**

Three pieces, each usable on its own:

| Piece | Package | What it is |
|---|---|---|
| Sensor | `internal/netscan` | socket snapshots with process attribution and passive Linux packet metadata |
| Response | `internal/netblock` | reversible kernel drop rules through nftables or iptables on Linux, WFP on Windows, and PF on macOS |
| Cross-domain intake | `internal/ingest` | telemetry from other hosts and sensors, joined on the peer address |

`cau net` is the sensor and the response on the command line. `cau defend` runs
the sensor as one more layer beside the process, file, persistence, kernel,
canary and package layers, where the correlator joins all of them.

On Windows, `cau net --respond block --interval 30s` keeps an active
filtering session. `cau defend --netblock` enables the same backend.
CAU checks the host's adapter, gateway and DNS addresses before each change.
It owns a separate sublayer and adds the two filters for an address atomically.
Each filter pair has an expiry. A failure while releasing an expired pair
closes the session and releases all of its filters. Windows also cleans up a
dynamic session after the owning process exits.
[Windows Filtering Platform object management](https://learn.microsoft.com/en-us/windows/win32/fwp/object-management)

### macOS PF

In your site's active PF ruleset, place the following filter anchor before
any earlier quick rules that would accept traffic you want CAU to inspect.
Validate and load the ruleset through your existing firewall policy, with
PF enabled.

```pf
anchor "org.cau.peer-blocks" quick
```

Install the supplied firewall service from the CAU package directory and
start it through launchd.

```sh
sudo install -o root -g wheel -m 0644 \
  "/Library/Application Support/CAU/org.cau.peer-blocks.plist" \
  /Library/LaunchDaemons/org.cau.peer-blocks.plist
sudo launchctl bootstrap system /Library/LaunchDaemons/org.cau.peer-blocks.plist
sudo "/Library/Application Support/CAU/cau" net --respond block --interval 30s --block-ttl 15m
```

The root-only broker accepts one active session, including from
`cau defend --netblock` when response is enabled. It checks local interface,
gateway, and resolver addresses, and manages IPv4 and IPv6 rules in the
CAU anchor. Blocks expire after the configured lifetime, up to 24 hours,
and the broker clears the anchor when the session ends or the broker
restarts. Existing PF connection state may continue until it expires.
Stop the active CAU session before unloading the broker.

## The sensor

### Socket attribution and packet visibility

Linux socket snapshots join socket inodes to process descriptors through
`/proc`. The join supplies executable and process identity where the operator
has permission to read it. Packet metadata adds visibility into attempts that
never create a socket, including probes dropped by the host firewall.

`cau net` and `cau defend` enable packet collection by default on Linux. The
sensor opens the kernel’s `AF_PACKET` interface using `socket`, `setsockopt`
and `bind`. Linux supplies this through `CONFIG_PACKET`, as a built-in driver
or the in-tree `af_packet` module. Capture requires `CAP_NET_RAW` and uses a
locked classic BPF socket filter, a 192-byte limit per frame, and no
promiscuous mode. CAU analyzes endpoint and transport headers in memory and retains only
metadata. [Linux packet socket documentation](https://man7.org/linux/man-pages/man7/packet.7.html) · [Kernel packet driver configuration](https://github.com/torvalds/linux/blob/v6.12/net/packet/Kconfig) · [Linux socket filtering](https://docs.kernel.org/networking/filter.html)

Linux amd64 and arm64 use a restricted `io_uring` ring for readiness when the
kernel permits it. The ring allows only `POLL_ADD`. The packet path falls back
to epoll when the ring is unavailable and uses nonblocking receive calls on
either backend. Other Linux architectures use epoll directly. The JSON
`packet` field in `cau net` reports the backend, availability, and kernel,
tracking, and alert drops. `cau defend` reports changes in this status to its
service log. [Kernel io_uring ABI](https://github.com/torvalds/linux/blob/v6.12/include/uapi/linux/io_uring.h) · [Kernel io_uring settings](https://docs.kernel.org/admin-guide/sysctl/kernel.html#io-uring-disabled)

Use `--packet-interface eth0` to select one interface or
`--packet-interface off` for socket-only operation. The default `any`
observes supported Ethernet interfaces in the current network namespace. One-shot
commands collect for six seconds by default. Change this with
`--packet-window 20s`. Interval scans and the daemon collect continuously
and publish on their network cycle. A one-shot run with incomplete packet
coverage returns exit code 2 when it has no findings. The shipped Linux
defend unit includes the capability and socket family required for capture.
The packet sensor continues gathering observations in `cau defend --report-only`
mode. [Packet status fields](output-formats.md#network-scan-json) · [systemd capture setup](../packaging/systemd/README.md#packet-capture-in-cau-defendservice)

### Packet detections

| Class | Evidence |
|---|---|
| `netscan.packet.ack-scan` | Inbound ACK-only segments outside an observed TCP connection, after a short grace period or a matching outbound reset |
| `netscan.packet.stealth-scan` | Inbound FIN, NULL, or Xmas probes outside observed connections, or inbound TCP segments with conflicting control flags |
| `netscan.packet.syn-scan` | Inbound SYN attempts rejected, reset before handshake completion or left incomplete |
| `netscan.packet.udp-scan` | Outbound ICMP port-unreachable messages with a matching quoted UDP datagram |
| `netscan.packet.syn-flood` | At least 128 distinct incomplete handshakes to one service after the sensor observes matching SYN-ACKs |

Scan detectors count distinct ports on one target or distinct addresses at
one port per observed source and interface. The rolling window is five
minutes and the threshold is eight distinct targets. The SYN and ACK
detectors allow four seconds to see handshake or connection context.
Repeated probes to the same target count once toward scan fanout. Each
scan group and flood destination can raise an advisory once per five-minute
window. The scan aggregation follows the same failed-connection distinction as Zeek’s scan
policy. Matching TCP reset evidence follows the TCP specification.
[Zeek TCP scan policy](https://docs.zeek.org/en/v4.0.9/scripts/policy/misc/scan.zeek.html) · [RFC 9293 TCP](https://www.rfc-editor.org/rfc/rfc9293.html) · [MITRE ATT&CK Network Service Discovery](https://attack.mitre.org/techniques/T1046/) · [MITRE ATT&CK Direct Network Flood](https://attack.mitre.org/techniques/T1498/001/)

Packet findings are advisory. A captured source address can be spoofed, so
these observations carry no process identity and contribute no authority to
automated response or cross-host confirmation.

### What it reads

Per network namespace, not once per host: a process in a container has its own
socket table, and reading only the host's would report a container's backdoor as
unattributed or miss it. Namespaces are identified by the inode behind
`/proc/<pid>/ns/net`, so one read covers every process that shares one.

- `/proc/<pid>/net/{tcp,tcp6,udp,udp6}` — every socket, its state and both ends
- `/proc/<pid>/fd/*` — socket inodes, which attribute each row to its holder
- `/proc/<pid>/{comm,exe}` — the holder's name and the file behind it
- `/proc/net/arp`, `/proc/net/route`, `/proc/net/ipv6_route` — neighbours and gateways
- `/etc/resolv.conf`, `/etc/hosts` — where names are answered

Without root most other users' processes are unreadable. Those rows stay in the
report as unattributed sockets and are counted in `unreadable`, never guessed
at. The difference is larger than it looks: an unattributed socket has no
executable to group findings by, so several weak signals about one daemon never
meet and an unprivileged run comes out **quieter than it should be**. Measured
on a stock desktop, 40 of 48 sockets were attributed as root against 13 of 33
as an ordinary user, and the one real false positive this sensor has had was
invisible until it was read as root.

Reading every process's file descriptors sounds expensive and is not: a full
scan of a 336-process host took **79–111 ms** as root, which is a 0.3 % duty
cycle against the daemon's 30-second interval.

### Classes

| Class | Score | ATT&CK | What it is |
|---|---|---|---|
| `netscan.egress.fileless` | 9 **live** | T1620, T1071 | a process running from a memfd or a shared-memory path holds an outbound connection |
| `netscan.listen.fileless` | 9 **live** | T1620, T1571 | the same process, listening |
| `netscan.egress.intel` | 9 **known-bad** | T1071 | the peer is an address or CIDR in the abuse-intel feed |
| `netscan.resolver.intel` | 9 **known-bad** | T1071.004 | `resolv.conf` names a nameserver the feed knows |
| `netscan.hosts.intel` | 9 **known-bad** | T1071.004 | `/etc/hosts` sends a name to an address the feed knows |
| `netscan.capture.fileless` | 9 **live** | T1620, T1040 | a process running from a memfd or a shared-memory path holds a raw or packet socket |
| `netscan.exe.deleted` | 6 | T1620 | a process holds a socket after its executable was unlinked. CAU still scans the running executable and treats both sensors' observations of the unlink as one source of evidence |
| `netscan.capture.packet-socket` | 8 (4 for a packaged binary) | T1040 | an `AF_PACKET` socket bound to `ETH_P_ALL`: every frame the interface sees, credentials included |
| `netscan.listen.relay-tool` | 7 | T1059.004 | nc, ncat, socat, telnet or rcat is listening: the bind-shell shape |
| `netscan.listen.shared-port` | 7 | — | two listeners on one port in one network namespace that are not one program: the port-sharing bind-shell shape. A binary's own `SO_REUSEPORT` workers are excluded by the same-executable rule, systemd socket activation hands one socket to one service, and the grouping is per namespace. mDNS responders on 5353 are excluded as protocol-shared. Corroborates, never acts: an operator can deliberately run two `SO_REUSEPORT` services on one port |
| `netscan.sweep.pending` | 6–7 | T1046 | one process with connections in flight to 12+ distinct peers |
| `netscan.arp.gateway-churn` | 7 | T1557.002 | the default gateway's MAC changed between samples |
| `netscan.egress.watchlist` | 6 | T1071 | a connection to a peer another source already identified (see below) |
| `netscan.beacon.periodic` | 6 (3 for a packaged binary) | T1071.001 | repeated connections to one peer on a schedule |
| `netscan.hosts.sinkholed-defence` | 6 | T1562.001 | `/etc/hosts` points an update or security domain at a dead address |
| `netscan.resolver.unexpected` | 5 | *unmapped* | a nameserver that is neither local nor a documented public resolver |
| `netscan.arp.gateway-shared` | 5 | T1557.002 | one MAC answers for the gateway and for another address |
| `netscan.listen.handler-port` | 4 | T1571 | a listener on a known handler port (4444, 1337, 31337, …) |
| `netscan.egress.relay-tool` | 4 | T1059.004 | nc, ncat, socat or telnet connected out |
| `netscan.listen.interpreter` | 4 | T1059.004 | a shell or language runtime listening on a wildcard address |
| `netscan.sweep.fanout` | 4 | T1046 | a binary no package installed talking to 64+ peers |
| `netscan.egress.handler-port` | 3 | T1571 | connected to a known handler port |
| `netscan.listen.nonsystem` | 3 | T1571 | a binary no package installed listening on every address |
| `netscan.dns.off-resolver` | 3 | T1071.004 | a program querying a nameserver this host is not configured to use |
| `netscan.dns.encrypted-escape` | 3 | T1572 | DoT/DoQ from a program whose job is not DNS |
| `netscan.capture.raw-socket` | 6 (2 for a packaged binary) | T1095 | a raw IP socket: packets the kernel's own protocols do not account for, which is what an ICMP channel needs |
| `netscan.capture.packet-socket-filtered` | 1 (3 for a binary no package installed) | T1040 | an `AF_PACKET` socket bound to one ethertype, which is how a DHCP client and an ARP tool work |

`netscan.resolver.unexpected` is deliberately left unmapped: no ATT&CK
sub-technique covers tampering with a host's resolver configuration, and
mapping it to something adjacent would pad the coverage matrix.

`/proc/net/{raw,raw6,packet}` are read alongside the four IP tables, because a
socket that reads or writes the wire directly is not a conversation and the
conversation analytics would say nothing useful about it. `tcpdump` scores 4 for
a full-capture socket and a binary no package installed scores 8 — the program
is not the finding, where it came from is.

### Scoring discipline

The reporting threshold (default 5) is applied **per subject** — one process, or
one peer when the holder could not be read — and a subject that reaches it keeps
all of its signals. Two deliberate consequences:

- A developer's `python3 -m http.server` on `0.0.0.0:8000` scores 4 and is never
  reported. The same interpreter listening on 4444 scores 8 and is.
- A connection to a handler port scores 3 alone and is silent. From a binary no
  package installed it adds up and is reported.

The threshold adds up **per subject**, and what the subject is matters: the
process when it could be read, the peer when it could not, and otherwise the
socket itself. The last case is not a detail — without it, six harmless
single-ethertype packet sockets scoring 2 each share a class, add up to 12, and
all six are reported. That happened on the development host and is now
`netscan_test.go`'s business.

Only two classes assert **live state** — a process with no file on disk holding
a socket, listening or connected — and three assert an **exact
identification** (a feed match). Everything else needs a second layer before
`cau defend` will let a machine act on it. That is the same rule the rest of the
engine follows: a MAC that moved, a cadence, a netcat listener and a sweep all
have innocent explanations, so they are alerts for a human.

### The analytics that need time

`netscan.beacon.periodic` and `netscan.arp.gateway-churn` compare samples, so
they say nothing on a single `cau net` run. Give the sensor a `History` — which
`cau net --interval` and `cau defend` both do — and:

- **Beaconing**: each new local port for the same executable-and-peer pair is a
  new connection. Four or more of them whose intervals have a relative standard
  deviation of 25 % or less, with a mean between 5 s and 1 h, is a schedule. A
  binary a package installed scores 3 for this (update agents and time sync
  really do check in on a schedule); anything else scores 6.
- **Gateway churn**: the default gateway's hardware address changing under the
  host. Reported, never live: a router failover or a VRRP pair does this too.

Measured on a stock desktop, 10 samples at 20-second intervals over 3.3 minutes
of ordinary use produced **0** beaconing, gateway-churn and sweep findings. That
window could have produced a beacon — a 20-second poller makes 10 connections in
it, well past the 4 the analytic needs — so the result is not vacuous. It says
nothing about a slow beacon: a 60-second cadence makes only 3 connections in
3.3 minutes, below the minimum, so neither a true nor a false positive was
reachable for one. A longer run is the measurement that would cover that.

The record is in memory only, bounded (4096 peer pairs, a 2 h window), and lost
on restart — the analytics go quiet and rebuild rather than persisting state
that could be tampered with.

## Linux firewall response

`internal/netblock` asks the kernel to drop traffic to and from an address.

- **nftables** is the primary backend: cau's own `inet cau` table, with
  `blocked4`/`blocked6` sets carrying a per-element timeout the *kernel* holds,
  so a block survives a crash of the agent and is still released on time. The
  ruleset is written to be applied repeatedly — `add` is a no-op on an object
  that exists, and only the chains are flushed before their rules go back in, so
  a restart can never stack duplicate rules or release a live block. It is
  applied when the blocker opens, not when the first block is made, so arming
  the blocker creates an empty `inet cau` table up front and a block is then a
  set element rather than a rule change made under pressure. An operator who
  expects the firewall untouched until something happens should know that;
  `cau net blocks` shows what is in it and `cau net clear` removes it.
- **iptables** is the fallback: cau's own `CAU-OUT`/`CAU-IN` chains, jumped into
  from `OUTPUT` and `INPUT`. There are no element timeouts, so the expiry is
  written into each rule's own comment and `Expire()` reads it back — the
  kernel is still the record.
- The nftables table puts chains at the `output`, `input` **and `forward`**
  hooks, because a host that routes (a container host, a gateway) would
  otherwise block only its own traffic and let a container keep talking. The
  iptables fallback jumps only into `OUTPUT` and `INPUT`.
- `cau net clear` removes exactly what cau created. This package never reads or
  edits a chain it did not make.

### Never blocked

However confirmed an incident is:

- loopback, the unspecified address, multicast and link-local
- every address configured on an interface of this host
- every default gateway
- every nameserver in `resolv.conf`

`netblock.Check` is a pure function, so the policy is reviewable and tested
without a firewall. The reason it exists: blocking the gateway is precisely what
an attacker would want a confirmed-looking incident to achieve.

### Blocks expire

A machine-made block lasts one hour by default. `--block-ttl 0` makes it
permanent, which an operator has to ask for. A wrong block on a production host
heals itself.

### What it is not

A drop rule is visible to the peer, and a peer with a second address is back at
once. `--sever` (`ss -K`) destroys the sockets already open, because a dropped
TCP session otherwise keeps retransmitting inside the host for minutes. Together
they buy an operator time; neither is containment, and the engine does not call
it protection.

Every block is appended to `/var/lib/cau/netblock.log` with its reason, and
`cau net blocks` reads the reason back.

## Cross-domain: joining somebody else's evidence

`internal/ingest` reads JSON lines from files or directories and turns them into
signals the correlator can join. Three shapes:

1. **A cau incident**, bare (`cau defend --format json`) or inside the OCSF
   Detection Finding envelope the forwarder emits. Both carry the incident
   verbatim, so another cau host's evidence arrives with its classes, scores and
   techniques intact rather than flattened into a message string.
2. **An OCSF event from anything else.** Severity becomes a score (High → 7,
   Critical → 9), the ATT&CK objects become techniques, and the endpoint
   addresses become peers.
3. **A plain event**: `{"host","class","score","technique","detail","files",
   "pid","peers"}`, for a sensor or a script with no format of its own. Set
   `"advisory": true` to report a finding independently of correlation and
   response. CAU packet findings carry this marker.

### The join

The correlator links signals that share an artefact. A file path and a PID mean
nothing off the host that produced them, so **link keys are host-scoped**: two
machines each with a `/tmp/payload` and a PID 900 are two incidents, not one.

The **peer address is the one key that joins across hosts on purpose**. The same
command-and-control address seen from two machines is one incident, which is the
whole reason to take in telemetry from elsewhere.
Equivalent spellings of an IP address share one key, including an IPv4 address
and its IPv4-mapped IPv6 form.

### Two rules that keep it honest

- **Nothing from outside is ever local.** Every ingested signal carries the host
  it came from; an event that names none is attributed to the file it was read
  from, and failing that to `unknown-sensor`. An empty host means "this machine"
  to the correlator, so the package can never produce one.
- **Remote evidence corroborates, it does not direct.** `correlate.PlanFor`
  skips every signal with a host, so a peer saying "stop PID 42" cannot stop
  this host's PID 42, and a path on another machine is never quarantined here.
  What a remote signal *can* do is confirm an incident whose other half is
  local — and that is what makes the response correct rather than remote-
  controlled.

### The watchlist

A sub-threshold local observation is dropped by the sensor, which would make it
unavailable to the correlator — the quiet connection to a peer a firewall has
already identified is exactly the one worth having. So strong remote evidence
(definitive, live, or scoring 7+) puts its peers on the sensor's **watchlist**,
and a connection to a watchlisted address is reported whatever it would
otherwise have scored (`netscan.egress.watchlist`, 6).

In `cau defend` the ingest layer therefore runs before the local sensors in a
one-shot cycle, and wakes the network layer whenever it learns something new.

Two properties keep that from becoming a liability. A remote claim **expires**
at `--ingest-max-age` (24 hours by default), pruned both on ingest and whenever
the watchlist is read, because an identification is a statement about an address
at a moment and addresses are reassigned. And telemetry is opened through
`internal/safefs`, so a FIFO left in an ingest directory cannot hold the layer —
and with it shutdown, and `--once` — open for ever.

## Response policy, end to end

`correlate.PlanFor` decides what a confirmed incident permits:

| Action | Comes from | Guard |
|---|---|---|
| `Stop` | the process, kernel and network layers | on Linux the current process must match the start time and executable observed by the sensor. PID 1, the responder and its ancestors are protected |
| `Quarantine` | the file layer only | never a cron table or a PAM stack, never a system path |
| `Block` | the network layer only | each peer needs live or known-bad evidence, corroboration tied to that peer, or corroboration tied to the owning process or executable. `netblock.Check` protects host-critical addresses |

An unconfirmed incident permits nothing at all.

## Running it

`cau net dns` reads the host's resolver configuration and compares it with an
expected policy; it sends no DNS traffic. The manual `block` / `unblock` / `blocks` / `clear` surface and full host
isolation (`isolate` / `unisolate`) are Linux-only: on Windows and macOS the
desktop filters belong to a running session (per-peer blocking only), so a
standalone block or host-isolation request is refused rather than left behind
after the process exits.

```sh
sudo cau net --format json                      # one-shot packet and socket checks
sudo cau net --interval 30s                     # continuous Linux capture and socket samples
sudo cau net --packet-interface eth0 --packet-window 20s
cau net --packet-interface off                  # socket-only scan
cau net --feed /var/lib/cau/feed.txt            # match peers against the abuse-intel feed
cau net --format json                           # for a pipeline
sudo cau net --respond block --dry-run          # what it would block, and nothing else
sudo cau net --respond block --block-ttl 30m    # act on live and known-bad findings only
sudo cau net block 203.0.113.9 --reason "phishing kit C2"
cau net blocks                                  # what is blocked, why, and when it expires
sudo cau net unblock 203.0.113.9
sudo cau net clear                              # remove everything cau created
cau net dns --expect 192.0.2.1 --expect 2001:db8::53   # resolver policy, no DNS traffic sent

# every layer at once, with the network plane and another sensor's telemetry
sudo cau defend --respond stop --quarantine --netblock \
                --ingest /var/lib/cau/telemetry \
                --block-ttl 1h --sever
```

Exit codes are 0 for no findings, 1 for findings, 2 for incomplete one-shot
collection, 3 for a failed run, and 4 for invalid usage.

## Where the ATT&CK coverage matrix fits

`cau coverage` maps the **file-content** detectors, because that is the content a
rule change can regress. The runtime layers — the process table, persistence,
and now the network plane — are documented here and in
[detectors.md](detectors.md) instead, which is the same treatment `cau ps` and
`cau persist` get. Their techniques are in every report and in the OCSF and
SARIF output; they are not in the coverage baseline, so the gate measures what
it can actually gate.
