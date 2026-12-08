# Running as a Service (automated background scanning)

There are two ways to leave CAU running. **`cau defend` is the resident agent**, and
the one to use on a host you want defended: it watches files as they land, chains
every layer into incidents, and responds. `cau scan --interval` is a **scheduled**
scanner, for when you only want periodic reports.

## The resident agent

```sh
sudo cau defend                       # watch, correlate, respond
sudo cau defend --report-only         # the same, changing nothing: start here
sudo cau defend --siem 10.0.0.5       # stream every incident to a SIEM
```

Install it with the `cau-defend.service` unit, which ships in `packaging/systemd/`
and is installed by the packages or by `sudo make install-systemd`. Add
`sudo make install-config` for `/etc/cau/cau.conf` and
`sudo make install-logrotate` for the rotation policy for its log — both packages
include those two. A confirmed incident has its process frozen, its file moved to
the vault, and the kernel and firewall blocks armed where the host can do them.
What counts as confirmed is live host state, two independent layers agreeing, or
known-bad content, never one layer's opinion, and every default action is
reversible. `/etc/cau/cau.conf` holds the settings, and a flag on the command line
wins over the file. Set `report-only = true` there to watch a host first.

On Linux the shipped `cau-defend.service` enables passive packet capture
with `CAP_NET_RAW` and `AF_PACKET`. It also collects in report-only mode.
Use `journalctl -u cau-defend.service -g 'network packet sensor'` to check
the backend and coverage. If packet capture fails, the agent continues
checking sockets. [Network sensor setup](https://github.com/s-b-repo/cau/blob/main/docs/network.md#socket-attribution-and-packet-visibility)

Every layer runs as its own goroutine, so a slow part delays only itself: a small
script dropped on the host is confirmed in about 34 ms on an idle machine. A task that
panics is retried at once and raised, rather than taking the agent down.

## Built-in daemon

```sh
cau scan --dir / --interval 1h --quiet
```

Scans immediately, re-scans every interval, writes the report each cycle, and
exits cleanly (`0`) on `SIGINT`/`SIGTERM`. A finding never stops the daemon. This
runs anywhere — a container entrypoint, or wrapped as a service.

### Self-supervising: crash & hang recovery

The daemon is built to survive, because a long-lived security process is a
target:

- **A panic in one cycle is caught**, logged with its stack, counted, and the
  daemon continues — one hostile file or bug never kills the service.
- **A true hang or hard crash is recovered by the supervisor.** Under a
  `Type=notify` systemd unit with `WatchdogSec=`, the daemon pings a watchdog on
  its own cadence (independent of the scan interval); if the process hangs,
  deadlocks, is OOM-killed, or crashes, the pings stop and systemd restarts it.
  A crash-loop is capped by `StartLimitBurst` in `cau-daemon.service`;
  `cau-defend.service` never gives up, so no fault leaves the host without its
  EDR. Run by hand or in a plain
  container (no `NOTIFY_SOCKET`), these are silent no-ops and cycle-level
  recovery still applies — add `restart: always` at your orchestrator for the
  process level.

### Self-protection at startup

On Linux the daemon makes its own process **non-dumpable** and sets
**no-new-privs**, so its in-memory state (the pinned trust anchor, the loaded
signatures) cannot be read out via `ptrace`/`/proc/<pid>/mem` or a core dump,
and a coerced `exec` cannot escalate. It logs the running binary's SHA-256 at
startup so you can compare it against the signed release with `cau verify-self`.
See [Anti-Tamper](Anti-Tamper).

## systemd (Linux)

Units ship in [`packaging/systemd/`](https://github.com/s-b-repo/cau/tree/main/packaging/systemd).
Prefer the timer-driven one-shot:

```sh
sudo useradd --system --no-create-home --shell /usr/sbin/nologin cau
sudo install -D -m0644 packaging/systemd/cau-scan.service /etc/systemd/system/cau-scan.service
sudo install -D -m0644 packaging/systemd/cau-scan.timer   /etc/systemd/system/cau-scan.timer
sudoedit /etc/systemd/system/cau-scan.service     # set the path, options, --quarantine
sudo systemctl daemon-reload
sudo systemctl enable --now cau-scan.timer
```

The two scanning units (`cau-scan.service`, `cau-daemon.service`) run as the
unprivileged `cau` user, not root: full-filesystem scanning needs only
`CAP_DAC_READ_SEARCH`, granted narrowly, and systemd creates `/var/lib/cau` +
`/var/log/cau` for it. `cau-defend.service` runs as root, because responding means
signalling a confirmed process, moving its file into the vault and reading any
process's `/proc` entries. All three run `cau selftest` as an `ExecStartPre` so a
tampered-with detection set is caught before each scan, and all three apply a
locked-down sandbox — read-only system, a `@system-service` syscall filter, and
`ProtectProc=invisible` on the scanning units — see
[Anti-Tamper](Anti-Tamper). For an always-on process with crash/hang
auto-recovery instead of a timer, use `cau-daemon.service` (`Type=notify`,
`WatchdogSec=60s`, `Restart=always`).

`cau-defend.service` carries `CAP_BPF` + `CAP_SYS_ADMIN` and allows `bpf(2)`
through its syscall filter for one reason: on a host with the `cau-kernel` guard
installed, `--block-exe` drives `cau-kernel enforce status|block`, which opens
the pinned objects under `/sys/fs/bpf/cau-kernel` (mode 0700) and updates the
pinned inode blocklist — both capability-checked, and `bpf(2)` is not in
`@system-service`. Without those two lines the daemon quietly answers
`block-exe=false` (or the guard CLI dies on SIGSYS) and every confirmed file is
answered with quarantine alone while the guard sits armed and unused. If you run
the agent somewhere it must never touch the kernel guard, drop the guard
install and set `block-exe = false` in `/etc/cau/cau.conf` instead of removing
the capabilities: `enforce status` then reports the guard as absent, which is
the state the code already handles.

A host that must never act should carry `--report-only` on the `ExecStart` line of
`cau-defend.service` rather than relying on `report-only = true` in
`/etc/cau/cau.conf` alone: a cau.conf that is missing, refused or unparseable
leaves the agent on its built-in defaults, and those act.

**Important — set `quarantine-store` under `ProtectSystem=strict`:**
`cau-defend.service` runs as `root` with `ProtectSystem=strict` and
`ReadWritePaths=/var/lib/cau /var/log/cau`, which makes `/root` read-only.
Set `quarantine-store = /var/lib/cau/quarantine` in `/etc/cau/cau.conf` (and
re-run `sudo cau selftest --record`) so confirmed files are quarantined cleanly
into a writable vault directory rather than failing silently on `/root`.

### PQ-ICMP Zero-Trust Dashboard & Remote Agent Services (MIT)

Dedicated dashboard servers deployed via `sudo ./packaging/deploy/deploy-dashboard.sh`
(or `cau pq-icmp deploy`) run two hardened systemd units:
- `cau-dashboard.service` — runs `cau pq-icmp dashboard` as a dedicated `cau-dash` user.
- `cloudflared-cau.service` — runs the outbound Cloudflare Tunnel (`--mode cloudflare`, zero inbound firewall ports).

Remote endpoints onboarded via `sudo ./packaging/deploy/deploy-agent.sh --install-systemd`
run `cau-pq-agent.service` (`cau defend` forwarding via `--pq-icmp-target` and
`--pq-icmp-pubkey`). Windows endpoints use `deploy-agent.ps1 -InstallTask`
(`CAU-PQ-Agent` scheduled task as `SYSTEM`). See
[Complete Guide §6](Complete-Guide#6-pq-icmp-zero-trust-management-dashboard--remote-agents-free--mit).

### Commercial Fleet Console & Relay Services (`cau-console` & `cau-agent`)

In the sibling `cau-console` repository, `packaging/systemd/cau-console.service`
runs the multi-agent console on loopback (`127.0.0.1:8443`, behind a same-host
TLS reverse proxy) and `cau-agent.service` runs the pull-only endpoint relay.
Ensure `--state` and `ReadWritePaths` match the same state directory (e.g.
`/var/lib/cau-console`). See
[Complete Guide §7](Complete-Guide#7-commercial-fleet-console--relay-cau-console--cau-agent)
and `cau-console/docs/deployment.md`.

### Signed signature updates on a timer (opt-in)

`cau-update.service` + `cau-update.timer`, installed by the same target and never
enabled for you, run `cau verify-self` against the signed release `SHA256SUMS` and
then `cau update` for the signature database. Install `/etc/cau/release-pubkey.hex`,
set the release URL and the installed binary's release name with
`systemctl edit cau-update.service`, then `systemctl enable --now
cau-update.timer`. See
[Updates and Self-Verification](Updates-and-Self-Verification).

## Windows / macOS

The same `cau scan --interval <dur>` runs everywhere, and both desktop platforms
also have a first-party package that registers a **report-only** service: the
Windows MSI installs `CauDefend`, the macOS `.pkg` installs the `org.cau.defend`
launchd job. Otherwise:

- **Windows:** wrap the `--interval` daemon with [NSSM](https://nssm.cc/) or
  `sc.exe create`, or run a one-shot `cau scan` from Task Scheduler.
- **macOS:** a `launchd` plist with `StartInterval`, or the `--interval` daemon
  with `KeepAlive`.
