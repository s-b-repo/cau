# Changelog

All notable changes to CAU EDR. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

## [0.10.0] - 2026-12-22

### Added

- **Support diagnostics (`cmd_diag.go`):** added `cau diag` to emit a redacted
  support diagnostic bundle (capped log tail, host posture, engine metadata).
- **Linux telemetry, NDR & detection rules (`internal/watch/fanotify_linux.go`, `internal/procscan/netlink_exec_linux.go`, `internal/netscan/ja3.go`, `internal/posture/bpffs_linux.go`, `rules/linux_threats.yar`):**
  added pure-stdlib Linux `fanotify` watcher, `NETLINK_CONNECTOR` `proc_connector`
  exec monitor, TLS ClientHello JA3 fingerprinting, `bpffs` helper, and
  format-anchored ELF/Linux threat YARA rules.
- **Cross-platform packaging, signing & supply-chain templates (`packaging/`, `scripts/`):**
  added draft Alpine `APKBUILD.in`, AppArmor/SELinux profiles, container
  `Dockerfile` + read-only Kubernetes DaemonSet, macOS universal binary script
  and Homebrew/MDM/`distribution.xml.in`/`newsyslog` templates, Windows
  `cau.manifest`, `versioninfo.json`, GPO ADMX/ADML, winget/Scoop templates,
  opt-in Azure Trusted Signing mode in `scripts/sign-windows-installer.ps1`,
  optional `PINNED_UPDATE_KEY` link-time pinning, and honest OpenVEX v0.2.0
  generator (`scripts/generate-vex.py`).

### Fixed

- **Security hardening across `pqicmp`, `quarantine`, `sidecar`, `model`, `release`, `targets`, and `scanner`:**
  hardened `internal/pqicmp` agent revocation, ACK state, replay cache,
  `ActionDigest`, `--board-pubkey`, JWKS cooldown, and rate limiting; migrated
  `scanner` and `targets` file writes/reads to `safefs.OpenFileNoFollow` (and
  extended `TestScanningNeverExecutesOrWritesSamples`); enforced `Lstat` and
  non-socket refusal with `0o600` in `internal/sidecar`; rejected duplicate
  entries in `SHA256SUMS` (`internal/release`) and trailing JSON / traversal /
  bad SHA in `internal/model`; hardened Windows quarantine protections,
  component-wise `O_NOFOLLOW` restore (`internal/quarantine`), and
  `service_windows.go` SCM lifecycle.
- **Parser, decompression, updater & daemon robustness:** fixed Go operator
  precedence (`|` vs `+`) in `internal/lzma/lzma2.go`, overflow and
  slice-bounds panics in `internal/lzma/{lzma,xz}.go`, pre-allocation budget
  checks and `room()` bounds in `internal/peeler/{unwrap,cipher,zip}.go`,
  fail-closed `parseVersion` in `internal/updater`, capacity collapse and UTF-8
  truncation in `internal/forward/sink.go`, PID bounds in `internal/ingest`,
  overflow in `internal/sdnotify`, `ExtendedPCRs` validation in
  `internal/hwanchor`, and shell completion/docs flag alignment across `bash`,
  `zsh`, and `fish`.

## [0.9.0] - 2026-12-17

### Added

- **Bundled `cau-kernel` eBPF-LSM deployment & host readiness (`internal/posture/kernel_ebpf.go`, `packaging/kernel/`, `scripts/install-cau-kernel.sh`, `packaging/deploy/deploy-linux-stack.sh`):**
  added kernel BPF-LSM posture auditing (BTF, active LSM list, `bpffs`, pinned
  `cau-kernel` guard, events log, and exact GRUB `lsm=...,bpf` remediation),
  pinned release checksums (`packaging/kernel/SHA256SUMS.pinned`), fail-closed
  verified `cau-kernel` installer (`--check-only`, `--from-dir`, `--dry-run`,
  `--mode audit|deny`, `--enable-fileguard`), systemd units
  (`cau-kernel-guard.service`, `cau-kernel-fileguard.service`, and
  `cau-defend.service.d/10-cau-kernel-guard.conf`), Makefile targets
  (`install-kernel-units`, `check-kernel-readiness`), and a unified Linux stack
  deployer (`cau` + optional `cau-kernel` + optional `cau-agent`).
- **Continuous enterprise benign & wild malware benchmarking (`internal/eval/benchmark.go`, `tools/corpusbench`, `scripts/benchmark-enterprise.sh`, `scripts/benchmark-wild.sh`, `.github/workflows/benchmark.yml`):**
  added native `corpusbench` harness driving `scanner.Engine` (all 15 detectors
  + in-process YARA) with throughput (`files/s`, `MiB/s`), p50/p95/p99 latency,
  Peak RSS, per-detector false-positive attribution, per-family/per-format
  recall, hash-blind (`--no-hash`) zero-day recall mode, baseline regression
  gates, JSONL trend history, and nightly GitHub Actions benchmarking.

### Fixed

- **YARA duplicate `nocase` false positives (`rules/rule_list.yar`):** fixed 18
  family rules (including `conti_ransomware`, `darkside`, `phobos_ransomware`,
  and `bumblebee`) where two `nocase` strings case-folded to the same token so a
  single incidental substring (such as `"continue"` matching `"CONTI"` +
  `"Conti"`) satisfied `2 of them`, cutting real `/usr/bin` enterprise malicious
  FPR from 19.0% to 0.0%.

## [0.8.0] - 2026-12-17

### Added

- **Removable storage, Wine/Proton & VM discovery:** scan mounted removable
  storage, Wine and Proton prefixes, and VM configs and shared folders with
  `cau scan --external --wine --vms` (discovered by default under `cau defend`;
  opt out with `--no-external`, `--no-wine`, and `--no-vms`), plus detectors
  for removable-media launchers, Wine startup changes, and VM persistence and
  process evidence.
- **Linux NDR packet & network containment:** raised AF_PACKET capture cap to
  512 bytes with L3 tunnel (`ARPHRD_NONE`/`ARPHRD_RAWIP`) and broadcast support;
  added TLS SNI DoH escape, DNS tunneling, NXDOMAIN/DGA bursts, ICMP tunneling,
  ARP spoofing, outbound lateral scanning, asymmetric volumetric exfiltration,
  and completed-handshake auth brute-force analytics (`internal/netscan`). Added
  CIDR blocking, reversible host isolation (`cau net isolate --allow` /
  `cau net unisolate`), IPv6/UDP socket severing, and firewall tamper
  reconciliation (`defend.tamper.firewall-cleared`) (`internal/netblock`).
- **Linux SDR coverage across distros & firmware:** added Alpine APK and
  read-only RPM support to `provenance`, `inventory`, and `installed` scriptlet
  auditing; added `dnf`/`yum`/`pacman`/`zypper`/`apk` providers and kernel
  restart checks to `patches`; added SELinux/AppArmor/LSM and kernel hardening
  sysctl checks to `posture`; added UEFI FFS v3 large-file support, Alpine `.apk`
  and Flatpak bundle inspection, RPM trigger scriptlets, raw LZMA/CPIO/nested
  firmware unpacking, extended TPM PCRs (8, 9, 10, 14), and boot-chain
  `cmdline`/`Driver####`/`SysPrep####`/`startup.nsh` persistence checks.
- **Linux behavior & persistence expansion:** added unpinned eBPF FD detection
  without `SYS_BPF`, `/etc/ld.so.preload` audit, kernel taint detection,
  cgroup-vs-`/proc` hidden-PID detection, global rename-storm detection, and
  expanded persistence checks (systemd `LD_*`/`.socket`/`.mount`, sudoers, PAM,
  pacman hooks, dnf plugins, `modules-load`, `modprobe`, `core_pattern`,
  `binfmt.d`, `nsswitch.conf`).
- **XDR correlation, ingest, forwarding & zero-trust:** added SHA-256 file hash,
  domain, and parent-PID cross-host correlation keys (`internal/correlate`);
  added Suricata `eve.json`, Falco JSON, CEF/Syslog, and OCSF evidence ingest
  parsers (`internal/ingest`); wired SIEM collector flags (`--sink-*`), mTLS,
  SPKI pinning, and Wazuh JWT caching into `cau defend` (`internal/forward`);
  wired `cau pq-icmp agent`, full Cloudflare Access JWKS cryptographic JWT
  verification, replay protection, and fleet policy delivery (`internal/pqicmp`);
  added `--token-file`, `--tls-cert`, `--tls-key`, and auth rate limiting to
  `cau-mcp`.

### Changed

- Overlap in-memory hashing and static analysis with detection work. The
  resident defender keeps file analysis within its worker budget, reuses one
  file cooldown timer, and drains the file queue during target discovery.
- Give the alert dashboard bounded decryption and forwarding queues. It shows
  local alerts while upstream forwarding runs and applies backpressure when the
  forwarding queue fills. HTTPS telemetry reuses connections and overlaps
  requests from consecutive stripes.

### Fixed

- **Red-team bypass closure (F1–F12):** closed symlink `IN_CREATE`/sweep
  evasion, >16 MiB VM-disk extension masquerade via magic verification, padded
  base64/hex/base32 peeler bypasses, format-mismatch and tradecraft/stego leaf
  rescan gaps, executable `memfd` library mappings and `LD_AUDIT` process
  injection, orthogonal process evidence sub-layering, and startup
  `LD_*`/ptrace tamper detection.
- **P0 safety, packaging & CI blockers:** fixed Zip64 underflow panics in
  `scanner/firmware` and `scanner/linuxpkg`, `io.ReadFull` & tar read error
  handling, `Flux` unbounded memory growth, `bootscan` `sig_enforce`/inverted
  `BootNext` checks, updater rollback checks, atomic symlink-refusing selftest
  writes, `safehttp` TAXII default, `test-pipeline.sh` umask/DEBIAN permissions,
  and systemd/RPM/Arch/logrotate packaging defaults.
- **Scanner honesty:** `linuxpkg` decodes xz members with the in-tree LZMA
  decoder and zstd members with the vendored zstd decoder, both bounded by
  caps; truncated streams warn instead of passing as inspected. Peeler and
  detector-count documentation corrected (single-byte XOR is reversed since
  0.7.0; fifteen detector passes).
- **MCP authentication** hardened in the `cau-mcp` server surface.
- **Boot-scan containment:** `cau boot-scan` stays strictly read-only and
  contained to the boot-chain targets it is given.
- **Netblock absolute paths:** network blocking refuses absolute/special
  targets it must never act on, by absolute path.
- **Redirect guards** on outbound HTTP paths.
- **Updater fail-closed:** signed-update verification failures leave the live
  database untouched and fail the run (no silent skip).
- **Build pinning:** CI Go toolchain pinned to the `go.mod` version, action
  and container-image references pinned by SHA/digest, the Debian orig
  tarball generated from the checkout and verified instead of fetched
  unverified, an RPM packaging CI leg added, `sign-release.sh` performs
  bundle/selftest/checksum/verify steps with a trusted engine built from
  source (or `$CAU_TRUSTED_ENGINE`) rather than the staged binary, and the
  Makefile's output-name/version variables can no longer be hijacked from
  the environment (`make clean` now removes every built artifact).
- Keep overlapping real-time watches active when another target is detached.
  Refresh removable-media triage when files appear or disappear on a mounted
  volume, and respect excluded paths during triage.
- Apply VM disk skipping to followed file targets during directory scans.
  Small descriptors and samples with disk-image extensions still get scanned.
- Avoid a package-cache failure in the Windows ARM64 native build setup.

This release also includes the capabilities listed under 0.7.0, including the
post-quantum alert dashboard and expanded Android and malware-family coverage.

## [0.7.0] - 2026-12-08

### Added

- **Post-quantum encrypted transport and Zero-Trust Management Dashboard (`cau pq-icmp`).**
  Adds hybrid ML-KEM-1024 + X25519 key agreement with HKDF-SHA256 and
  AES-256-GCM across multi-channel ICMP Echo, UDP-ICMP, HTTPS, and Cloudflare
  Tunnel (`cloudflared`) with QUIC-style 3+1 XOR forward error correction
  (`internal/pqicmp`, `cmd_pqicmp.go`). Operator control uses deny-by-default
  role and agent-scoped ACLs, Double 8-Digit TOTP passwordless verification
  with optional 2-admin quorum (`mass_quarantine`, `mass_allow`, `quarantine`,
  `allow`, `isolate`, `kill`), and fail-closed first-time deployment automation
  (`cau pq-icmp deploy`, `packaging/deploy/deploy-dashboard.sh`,
  `packaging/deploy/deploy-agent.sh`, `packaging/deploy/deploy-agent.ps1`).
- **Expanded Android device assessment and release packaging.** Adds Android
  software inventory (`internal/inventory/inventory_android.go`), security patch
  level readiness (`internal/patches/android.go`), SELinux/Verified Boot/encryption
  posture (`internal/posture/read_android.go`), Android DNS and Private DNS
  posture (`internal/netscan/dns_posture_android.go`), hardware anchor capture
  (`internal/hwanchor/capture_android.go`), device-admin and always-on VPN
  persistence checks, Android APK manifest/DEX inspection (`scanner/archive/apk.go`),
  native notifications (`notify_sender_android.go`), `cau-mcp` Android
  cross-builds (`scripts/build-android.sh`), and `packaging/android/{install-android.sh,cau.conf}`.
- **Single-byte XOR peeling, expanded tradecraft vectors, and hidden LKM detection.**
  Adds single-byte XOR payload peeling (`internal/peeler/xor.go`),
  `behavior.rootkit.hidden-module` comparing `/sys/module/<name>/refcnt`
  against `/proc/modules` (`internal/behavior/behavior.go`), and tradecraft
  detectors for AI/MCP prompt injection and model backdoors, LOOBins, HTML
  smuggling and ClickFix web delivery, container/K8s/CI supply-chain abuse,
  advanced evasion/eBPF/clipper patterns, and binary format checks
  (`scanner/tradecraft/*_vectors.go`, `binary_formats.go`).
- **SSH, Wine/Proton, AI config, and cross-platform persistence and network analytics.**
  Adds OpenSSH config/`sshrc` persistence auditing (`internal/persist/ssh.go`),
  Wine/Proton prefix registry and Startup audits (`internal/persist/wine.go`),
  AI tool configuration poisoning checks (`internal/persist/ai_configs.go`),
  expanded macOS/Windows native persistence (`internal/persist/native_{darwin,windows}.go`),
  SSH/Wine process and network analytics (including IMDS SSRF, Tor/SOCKS, and
  dual-role listener+outbound tunnel detection in `internal/netscan/detect.go`,
  `packet_detect.go`), and Windows `NtSuspendProcess` support for `cau ps --respond stop`.
- **Content digest pinning, directory signature loading, threat-intel hashes, and PowerShell completion.**
  Adds `tools/contentdigest` wired into `Makefile` (`CONTENT_DIGEST`) so builds
  record their detection-content digest, directory and ClamAV `.hdb`/`.hsb`
  loading in a compact pointer-free `SignatureDB` (`scanner/scanner.go`), new
  threat-intel entries in `signatures/hashes.txt` (SUNBURST, SUPERNOVA, XZ Utils
  CVE-2024-3094, BPFDoor, ALPHV/BlackCat, WhisperGate, HermeticWiper, and
  LOLDrivers), and `cau completion powershell` (`completions/cau.ps1`).

- **The bundled YARA ruleset covers sixty-one families, every one measured.**
  Fifty new rules, each carrying a labeled synthetic sample in the smoke corpus
  so per-family recall is measured rather than asserted, and each rule still
  needs two of its own strings so an incidental mention never convicts: the
  ransomware set (LockBit, BlackCat/ALPHV, Conti, REvil/Sodinokibi, Ryuk, Hive,
  Black Basta, DarkSide, Phobos, Stop/Djvu, Magniber), the credential theft set
  (RedLine, FormBook, Vidar, Mars, Raccoon, Aurora, Oski, LaZagne, Rubeus), the
  remote-access set (NanoCore, njRAT, DarkComet, Poison Ivy, Gh0st, PlugX,
  Quasar, Warzone, LimeRAT), the loader and post-exploitation set (SmokeLoader,
  Emotet, TrickBot, Buer, Bumblebee, CobaltStrike, Meterpreter, Sliver,
  PowerView, SharpHound), the Linux botnet set (Mirai, Gafgyt, XorDDoS,
  BillGates, Mozi, Kinsing, Kaiji, Hajime), and the tunnelling tooling (frp,
  EarthWorm, ligolo-ng). The corpus grows to 75 samples / 62 malware families,
  recall stays 100%, false positives stay 0%, and the temporal gate still
  passes — the new families share the later period and generalize forward.
  T1018, T1087.002 and T1583.003 join the ATT&CK table and the coverage
  expectation.
- **Four detection families that were missing, measured through the eval gate.**
  The corpus grew from 18 samples and 8 malware families to 25 samples and 12,
  recall 100% and false positives 0% against the re-recorded baseline, with the
  temporal gate still passing:
  - **Three YARA rules** — AgentTesla (`<AgentTesla>` runtime banner plus
    exfil strings, T1555/T1056.001), Remcos (`Mutex_Remcos` plus settings-file
    strings, T1219) and AsyncRAT (`AsyncRAT`/`AsyncClient` plus panel strings,
    T1219) — each with a labeled synthetic sample in the smoke corpus.
  - **Four tradecraft vector families** (`scanner/tradecraft/implant_vectors.go`):
    a mining pool URL convicts a script by itself (score 8 — nothing that is not
    a miner speaks `stratum+tcp://`), while naming a miner binary only
    corroborates (6, because the tooling that removes miners names them too);
    the link-local instance-metadata address beside a credentials path, a write
    toward `authorized_keys`, and a browser credential store's own file name
    corroborate for the same reason (6 each). The miner installer is the
    corpus's first tradecraft-detected sample.
  - **Two ELF content classes** (`static/content.browser-credential-store`,
    `static/content.cloud-metadata-client`) so the same three shapes are caught
    in a compiled binary — an infostealer's profile list and a role-token
    client — under the persistence cap, where they corroborate as they should.
  - **One process-plane check** (`procscan.lineage.parent-younger-than-child`):
    the parent this process names started *after* it did, which the kernel
    cannot produce — a parent that exits gets its child reparented to the
    reaper, which started earlier still. A forged PPID is the one process-table
    fact no ordinary program can arrange, so it is worth 6 and corroborates the
    fileless and masquerade findings it arrives with.
  The two new ATT&CK techniques (T1552.005, T1555.003) are recorded in
  `baselines/attack-coverage.txt`, which the coverage gate enforces.
- **The kernel guard is baselined, so tampering with it is tamper like any
  other resource.** `cau-kernel`'s loader and its eBPF objects were the one
  components whose replacement this engine could not notice: a swapped
  `cau-kernel` or `lsm_killguard.bpf.o` still attaches and still logs, and
  every kernel-level response (`cau ps --block-exe`, the exec freeze, the kill
  guard) then answers to whoever wrote the replacement. `cau selftest --record`
  now digests the guard binary and the objects directory (auto-discovered at the
  standard install locations, skipped on a host with no guard, overridable with
  `--kernel-guard-bin` / `--kernel-guard-dir`), the objects reduce to one
  canonical digest so any add / remove / edit / rename changes it, and
  `cau defend`'s selftest layer verifies the recorded entries on its cadence
  with a drift raising `defend.selftest.drift.kernel-guard-*`.


### Fixed

- **Modularized `cau defend` and cross-platform notification senders.** Split
  the daemon implementation into `defend_core.go`, `defend_files.go`,
  `defend_layers.go`, `defend_respond.go`, and `defend_trust.go`, added
  platform-specific notification senders (`notify_sender_*.go`), and hardened
  peeler zip/reveal/cipher handling.

- **`--respond none` is accepted.** The flag's own help text has always offered
  three spellings — `stop`, `kill` and `none` — but the validation compared the
  parsed value against only `""`, `stop` and `kill`, so the one spelling an
  operator reads from `--help` and types was rejected as a usage error while the
  two that work (`--respond ''` and `--respond=`) are the two nobody reaches for.
  A switch that turns confirmation off is one an operator reaches for under
  pressure, so a hidden alias there is the worst place for one. All four spellings
  now parse, an invalid action is still rejected, and the help text names the
  aliases.

- **A file event wakes only the layers a file can affect.** `enqueue` fired
  `wakeHostLayers` — all four — for any event outside the five drop zones, which
  includes every startup directory the daemon watches by default. So one file
  landing in `/etc/cron.d` paid for a full network scan and a canary check a file
  cannot affect, on top of the process re-read and persistence audit it does. It
  now wakes process and persistence only. The three callers that keep the broad
  wake are the ones that mean it: a genuinely new hit joining the evidence, and a
  watch that overflowed or stopped, where lost events mean nothing can be ruled
  out.

- **ATT&CK v15's `Resource Development` tactic maps to a UKC phase.** ATT&CK v15
  promotes capability-building to a tactic of its own, and the catalog now carries
  the technique ids that use it (T1583 and its children). The Unified Kill Chain
  phase list had no name for it, so every technique carrying it silently reported
  no phase and dropped out of the sequencing view — a coverage hole that looked
  like a missing row rather than a missing mapping. It is now its own phase,
  staged as part of the initial foothold, because mapping it to Weaponization
  would fold two distinct questions — what an attacker can do, and what they
  packaged for a target — into one phase.

- **A file that vanishes mid-walk no longer stops the daemon from starting.** The
  selftest's directory walk listed an entry and then failed hard when it could not
  be opened, and the engine's own vault is the usual reason one cannot be: it
  stages a removal in a `.cau-quarantine-` directory inside the tree being
  baselined and empties it again a moment later. That walk runs as `ExecStartPre`,
  so a single vanished staging entry took the daemon down with exit 3 and no
  detection at all, on a host where nothing was wrong — reproduced in a full-suite
  run and gone when the same test ran alone.

  A vanished file is skipped rather than treated as unreadable, and that is also
  the stronger answer: a file that cannot be read is not in the digest, so the
  result no longer matches a manifest that recorded it, which on verify is
  tamper rather than an infrastructure failure that reports nothing either way.
  A denied open, a device and too-many-links still fail the walk, because those
  are things the operator needs to hear about.

  The vanishing itself is not reproducible without a race, so the decision it
  drives is a named function asserted directly, and the two halves that are
  reproducible — a staging directory that is present but empty, and a removal that
  does change the digest — are asserted over real trees.

## [0.6.0] - 2026-12-05

### Performance

- **A scan no longer runs its expensive regexes on files they cannot match.**
  The filter that decides which of the detector's regexes could match a file
  reduced each expression to a single literal chosen for being long, and for
  the detection table's alternations that literal was `-e` or `sh` — strings
  every date, hex dump and English sentence carries. Those regexes ran on
  nearly every file in the tree.

  A concatenation now contributes the needles of all of its parts rather than
  the one best part, so `(?:nc|ncat|netcat)[^\n]{0,80}\s-[ec]` needs a tool
  word *and* a shell word; a part that is itself an alternation contributes one
  clause per branch instead of one loose set of every needle, so a catalogue
  of domains stays a catalogue and one host present no longer passes the gate
  for every other host in the same expression; and the parser's factoring of a
  common prefix out of an alternation, which scatters `(?:nc|ncat|netcat)` into
  one-rune literals, is folded back together so the needles stay whole.

  Measured on a 1,120-file documentation corpus: the reverse-shell vector's
  regex runs on **480 texts where it ran on 827**, and the gate lets **2,362
  regex executions through where it let 2,887**. Vector regex CPU over that
  corpus is down by three quarters from where this work started.

- **A scan no longer misses what the regexes say, because it knows what they
  look like.** The filter could not see a `\b`: `\bnc` was satisfied by
  "sync" and `sh\b` by "shell", so the gate had to let both through. A needle
  now records the word bounds beside it and the occurrence is checked against
  the bytes it actually sits in. Three cases the existing soundness tests
  caught while this was built are handled: a `\b` beside a needle whose edge
  byte is not a word byte asks the opposite question and records no bound;
  `(?i)s` also matches U+017F and `(?i)k` U+212A, neither of which is a word
  byte, so a bound beside an `s`- or `k`-ended needle is dropped; and the two
  runes that fold to ASCII change a text's byte lengths, so bounds are not
  decided on a folded text. Every finding is unchanged — the vector-table
  soundness test passes 84,899 generated matches with none skipped, and the
  fuzz target is clean over 1.57M executions.

- **The classification pass no longer runs four regexes over every file's
  head.** `isExecConfig` asked whether a file is a desktop entry, a systemd
  unit, an APT source or a shell startup file by running all four
  `(?m)^`-anchored regexes over the classification head of every file that is
  not a package — which made it the package detector's second-largest cost.
  One automaton pass over the literals those expressions need now stands in
  front of it, the way the install-script vectors already gate themselves, and
  the regex still decides the files that could have matched. Measured: 2.41s
  to 1.06s of CPU over the corpus. `ScanBytes` is the bytes entry point that
  pass needs, so a detector holding a file as bytes does not copy a
  multi-megabyte head to a string for the automaton to read.

### Fixed

- **A compressed stream is decoded once per file, not once per detector.**
  `compress/bzip2` allocates its Huffman and move-to-front tables on the first
  Read, sized by the stream's *level byte* — 100 KiB per level — so a level-9
  stream costs 3.6 MiB before it produces a byte, and a 4 KiB documentation
  index costs exactly what a real package costs. That allocation is inherent to
  the stdlib reader; what was not inherent is how many readers a scan created:
  the package detector built one to sniff the format, another to parse it, and
  the peeler built a third for the same bytes. `safefs.DecodedPrefix` is a
  one-entry memo the engine owns per file and hands to both readers, offering a
  bounded decode back to the next reader of those exact bytes — identity
  decided by comparing the bytes, so no hash can hand one file's decode to
  another. Measured on a 900-file corpus: allocation per file **3,350 KiB to
  2,272 KiB**, and bzip2's share of allocation **1,993 MB to about 1.1 GB**.
  Nothing is retained past the file, and every reader still runs: the peeler's
  outcome, score, depth, signature and every chain's transforms, and the
  package detector's score, findings and format, are all compared either way.

### Fixed

- **A whole-disk scan no longer holds the whole disk in memory.** `cau scan
  --dir /` handed every file's verdict back at once and the CLI kept the entire
  set: measured on a real host, the packaged daily scan peaked at **6.2 GB of
  resident memory** for one root scan, and stayed that way for the 28 hours the
  scan ran. The engine's streaming API (`ScanDirectoryEach`) existed and the
  CLI never used it; it does now. Each verdict is handed over as it is reached
  and a collector keeps the rows the report can print:
  - text and JSON list every scanned file, so their runs keep rows up to a
    50,000-row bound and say which rows they hold (`files_listed` in the JSON
    summary, a "Files listed: N of M" line in text) — a summary that says
    600,001 files were scanned while listing 25,000 of them is the dishonest
    shape those fields exist to name;
  - every other format prints only what was found, so a clean row is a row
    nothing reads and the run is bounded by its findings, not by the tree;
  - a detection is never a clean row, so the bound never drops a finding — a
    60,001-file scan under a 200 MB hard limit completes and still lists the
    YARA match sitting past the bound;
  - a file the caller names keeps its row whatever the format;
  - `--provenance` resolves per file as the stream runs, so its map holds the
    reported rows rather than the whole tree, and a package-owned executable
    whose bytes no longer match is still kept and still reported.
  Output is unchanged for every scan under the bound: nine formats byte-for-byte
  between the old and new binary on the smoke corpus, timestamps and
  milliseconds aside.

### Changed

- **A stale exclusion entry no longer disables every exclusion.** The rule that
  refuses an exclusion path that does not exist was written to stop a
  world-writable directory being carved out before anything lands in it, and it
  charged the whole list for it: one such entry once took an operator's entire
  tooling tree out of the exclusion, the daemon fell back to acting built-in
  defaults, and the vault filled with the repo's own detection fixtures. An
  entry that does not exist is now dropped and named (in the daemon's startup
  log, where unknown keys are named) while every other entry still applies, and
  the direction of the failure is unchanged — the tree it names is scanned, not
  exempted. The hard refusals (a relative path, the filesystem root, a
  persistence-audit tree, a path that exists and is not a directory) still
  refuse the list.

### Added


### Fixed

- **`--block-exe` now survives the shipped systemd sandbox.** On a host with the
  `cau-kernel` guard resident, the daemon drives `cau-kernel enforce status|block`
  to refuse a confirmed executable — but `cau-defend.service`'s capability
  bounding set carried no `CAP_BPF` and its `@system-service` syscall filter does
  not carry `bpf(2)`, so both the capability check and the call itself failed.
  Measured on a guarded host: the daemon reported `block-exe=false` (or the guard
  CLI died on SIGSYS, signal 31, with nothing to log) and answered every
  confirmed file with quarantine alone, with the guard armed and unused. The
  unit now carries `CAP_BPF` + `CAP_SYS_ADMIN` and allows `bpf(2)`, with the
  measurement recorded in the comment beside them; nothing else in the sandbox
  changed.
- **A watched root that is deleted and recreated is no longer a permanent
  real-time blind spot.** inotify takes a watch away with no ceremony when its
  directory is deleted, moved away or unmounted, and nothing announces a root
  coming back — its parent is outside every watch — so a re-created `/tmp` or
  `/dev/shm` was watched by nothing from then on, covered only by the file
  sweep. The watcher now remembers the paths it lost (`Lost()`), re-watches the
  ones that return (`Heal()`, replaying the files that landed while nothing was
  watching into the scan queue), and `cau defend` rides the heal on its sweep
  cadence. A path that never comes back stays counted and is logged once, so
  the host says out loud that it is thinner than its sweep pretends.
- **The key-on-host warning no longer fires for the operator's pinned public
  key.** The scan for signing keys left beside a baseline cannot tell a 32-byte
  seed from a 32-byte public key by bytes alone, so `--selftest-pubkey
  /etc/cau/selftest.pub` — a file every signed install is *supposed* to keep on
  the host, because the agent reads it every cycle — was reported as "a signing
  key is on this host", which is the warning about the opposite mistake. The
  pinned key's resolved path is now dropped before the warning is raised, so it
  lands on the day a private key really is left beside its baseline.

## [0.5.2] - 2026-12-02

<!-- release-notes: summary-only -->

This release adds Linux packet telemetry and tightens the evidence required for
automatic containment. Read the [network guide](docs/network.md) for sensor
settings, coverage and response policy.

This version supersedes the unpublished `v0.5.0` and `v0.5.1` tags. The release
workflow waits for the tagged commit’s CI checks and package staging validation.

### Audit

- **gaps.md is a verified ledger, not a stale work list.** All 60 findings of
  the original static audit were re-read against the tree and each is closed;
  every finding now names where its fix lives, so the next reader is not sent
  hunting for bugs that no longer exist. Two needed a second look after the
  code had already changed under them (the `/etc` quarantine guard cleans its
  path before judging, and the eval `--no-encchain` gating lives in one shared
  flag set) — both fixed, and the delta is recorded in the file.
- **Two host-dependent root tests no longer turn the suite red.**
  `TestNoKernelEventLogIsNotAnError` read this host's real guard log instead of
  asserting the empty-list contract (it now empties the standard-path list for
  the run, and a new test pins the absent-override fallback that makes the
  discovery order worth having); `TestChmodIsScannedAgain` demanded a moved
  stamp from two changes tmpfs stamps into the same kernel jiffy (it now waits
  past the racy window the daemon already uses for exactly that case). The
  engine behaviour is unchanged in both; the claims were unprovable as
  written. `make ci` is green end to end, and `make fuzz` hunted all 38
  fuzz targets in the tree with no crashers.

### Added

- **Default-on Linux packet detection** in `cau net` and `cau defend`.
  The sensor uses the kernel's AF_PACKET interface with a locked capture
  filter and restricted io_uring readiness on amd64 and arm64, with epoll
  fallback. It reports advisory findings for TCP ACK, SYN and stealth scans,
  UDP scans with ICMP rejections, and half-open SYN floods. The shipped
  systemd unit grants capture access. Packet coverage and drops appear in
  network reports. [Network sensor](docs/network.md#packet-detections)
- **The one-shot boot override is read and reported** (`efi.bootnext-pending`,
  `efi.bootnext-outside-order`, `efi.bootnext-dangling`). `BootNext` redirects
  the *next* boot to one entry — the shape a firmware update uses to boot its
  updater once, and the shape an attacker uses to boot a loader once. A pending
  override in the host's own order is observed and never scored (that is the
  update shape); an override to an entry BootOrder does not list is scored; an
  override to an entry that does not exist is scored highest, because the next
  boot then has nowhere to go. It is deliberately not part of the signed
  baseline: the updates that set it legitimately would make every baseline
  stale, which is the same reasoning that keeps dbx growth judged by counts.
- **The port-sharing bind-shell shape** (`netscan.listen.shared-port`,
  NOVEL-003's engine half): two listeners on one port, in one network
  namespace, that are not one program. The kernel's socket tables already carry
  the socket-group membership, so a bind shell answering on the port of the
  service it hides behind is told apart by its owner — while one binary's own
  SO_REUSEPORT workers are excluded by the same-executable rule, systemd socket
  activation is one socket handed to one service, and the grouping is keyed by
  namespace so a container's published port is not this signal. Each binder's
  bound address and executable are named in the finding. It corroborates
  rather than acts (score 7, no live state) because the shape is not the
  identity: an operator can deliberately run two SO_REUSEPORT services on one
  port. Measured live on the development host, and the measurement is the reason
  for the one exclusion the check carries: the first run reported UDP 5353 held
  by kdeconnectd and an unattributed second binder, which is avahi-daemon —
  mDNS is the protocol where every responder binds 5353 with SO_REUSEPORT.
  That port is excluded as protocol-shared (the port beside it still reports).
  The "which program should own this port" half of NOVEL-003 waits on a
  service inventory this engine does not have, and the limitation is recorded
  in `docs/limitations.md`.
- **The rename-storm tripwire — the plan's missing ransomware canonical.**
  `cau defend` now counts renamed paths per data directory over a 30-second
  window (200 names trips it) and reports the directories past it as
  `behavior.rename-storm` (T1486). The file watcher previously discarded the
  kernel's event kind; it now carries the rename through all three platforms
  (inotify `IN_MOVED_TO`, FSEvents `ItemRenamed`, Windows
  `FILE_ACTION_RENAMED_NEW_NAME`) so the count is of moves, not writes — an
  archive extraction or a sync client's creation volume does not trip it. The
  anchor is the location, never the file extension, which is attacker-chosen.
  The finding corroborates rather than acts (no PID, no definitive verdict):
  a file-manager drag of five hundred files produces the same shape, and the
  finding's own detail says so. Measured on synthetic blue/red pairs: a
  threshold burst trips; 3x the volume of creations does not; a drip across
  many directories does not; a fully drained window stops reporting.
- **The persistence audit flags an executable hiding in a login-autostart
  directory** (`persist.hidden-executable`, T1564.001). The anchor is the
  location, never the name: an autostart directory exists so code runs at
  login, so an executable hidden in it is an implant-shaped object — the same
  dotfile in a home directory is a user's business and is never read. The
  judgement is a directory listing plus the file's own mode and magic (ELF,
  PE, Mach-O; no exec bit and no program header is a hidden file, which is not
  this finding), a hidden `.desktop` is excluded because the autostart check
  already reads its `Exec=` line, and a hidden symlink is never opened.
  Measured on this host: 0 findings across the readable autostart surface
  (`/etc/xdg/autostart`, 23 entries; the user's autostart, 1; `/root`'s is
  unreadable unprivileged). This is the engine's facet of T1564.001; the
  host-wide facet stays the Phase 11 sensor row and the coverage note says so.
- **The coverage matrix publishes what it does not cover.**
  `baselines/attack-coverage.txt` declares the 20 genuinely-uncovered
  techniques of the PLAN Phase 11 matrix — every row whose owner is the sensor
  or the console — as `none` rows with the owner and the analytic named
  (T1573.002, T1008, T1037.004, T1546.016, T1046, T1016, T1033, T1083,
  T1110.001, T1110.003, T1552.001, T1003.008, T1021.004, T1210, T1005, T1119,
  T1041, T1048.003, T1485, T1489, T1498). `cau coverage` renders them in its
  text table, JSON `gaps`, grey Navigator entries and SARIF informational
  results that name the owning engine, and
  `cau honesty` counts them ("declared gaps: 20, owned by sensor/console"). The
  gate still fails both ways — a covered row that loses its content, and a
  declared row that gains it without being recorded on purpose — so an
  uncovered technique can no longer hide by having no row at all. The ATT&CK
  catalog gained the matching names (data, not a coverage claim) so no
  expected row renders blank. No detection content was written for these rows:
  their analytics are runtime telemetry the file scanner does not own.

### Changed

- **PLAN: the MDR-dashboard ask is declined on the record.** A browser
  dashboard over the agent is a new authenticated API surface in a security
  tool, and its easy shape is the one the hardening section already refuses
  (no listening ports on the host). Recorded under "Product shape" with the
  reason and the free-agent alternative (machine-readable outputs plus the
  read-only MCP server), so it is a decision rather than a forgotten gap.

## [0.4.1] - 2026-11-29

The first published release of the 0.4 line. 0.4.0 was tagged, but its
release stopped before anything was signed or published, so **everything in
[0.4.0](https://github.com/s-b-repo/cau/blob/main/CHANGELOG.md#040---2026-11-29)
ships in 0.4.1**: the security fixes, KDE Plasma
persistence checks and `cau notify` desktop alerts, Linux `cau posture`,
the Android build and audit, and the Windows and macOS endpoint coverage.

### Fixed

- **The release accepts the Arch debug package `makepkg` really builds.** Its
  build-ID links back to the stripped binaries and its empty source listing
  directory were refused by the public package boundary; a build-ID entry is
  now accepted only as a link to `cau` or `cau-mcp`.

## [0.4.0] - 2026-11-29

### Security

- **A forged Zip64 member count no longer skips archive inspection.** The
  pre-count decides on the archive's real central-directory records, and an
  end record it cannot place is left to the standard reader again.
- **A large file that changes its own metadata keeps its evidence.** Streamed
  scans decide "changed" by identity, size and a content re-hash, not ctime;
  a real content change marks the report an error and keeps the matches.
- **Quarantine cannot be blocked by a planted staging name.** Each removal
  creates its own unpredictable staging directory and removes it afterwards.
- **`cau capabilities --kernel-report` refuses a report other users could
  write** before judging its contents.

### Added

- **KDE Plasma session persistence** in `cau persist`: Plasma login and logout
  scripts, Konsole profile commands, Dolphin service menus, session-bus
  activation files (and those claiming secret, portal, polkit or screen-lock
  bus names), and scripts in user Plasma widgets, themes and KWin scripts.
- **`cau notify`**: `cau defend` incidents as desktop notifications through
  the freedesktop notification service, with alert text made inert.
  `make install-kde` installs it with a Dolphin "Scan with CAU" menu and a
  `cau-alerts` group that may read the incident log.
- **Linux `cau posture`**: the nftables input policy and the root volume's
  dm-crypt layers.
- **Android**: a GitHub Actions build for phones and emulators, `cau ps` over
  `/proc` with signal response, and `cau persist` auditing accessibility
  services, notification listeners and sideloaded apps.
- **Windows and macOS process response** acts without a fully traced
  responder ancestry when two independent kinds of evidence agree, can stop
  the script hosts attackers live off, and protects only real ancestors.
  Masqueraded system process names and images in staging folders are new
  process findings.

## [0.3.1] - 2026-11-12

### More recall, from behaviour rather than from names

The lab corpus's misses were read one class at a time and the detection content
was widened to cover the *behaviours* the misses turned out to be. The lab
dev split went from **166 of 222 (74.8 %)** to **194 of 222 (87.4 %)** and the
held-out split, which the rules were not written against, from **171 of 280
(61.1 %)** to **179 of 280 (63.9 %)**. False positives are where they were: 3 of
2,368 benign files on dev, 6 of 2,398 on heldout, 38 of 24,999 on the wide sweep.

What was added, all of it behaviour and none of it a tool name:

- **Web shells that do not execute anything.** A page that parses a request
  value as a URL, fetches it and streams the body back is a proxy into the
  server's network, in PHP or through a classic-ASP XMLHTTP object, and is
  found by the same taint walk that follows a request into an exec call. A
  page that resolves a name the request chose (6) and one that answers only a
  hard-coded list of client addresses (4) corroborate, and convict together.
- **Windows script behaviour with no ordinary use**, each worth 8: a command
  name assembled from characters of unrelated strings
  (`$env:ComSpec[4,24,25]-join''`), a command carried in variables whose
  names are punctuation (`${;}`, `${=}`), a script parsed into a syntax tree
  and rewritten, PowerShell's logging state reached by reflection, a per-user
  handler planted for an auto-elevating binary, a WMI event filter bound to a
  command consumer, a debugger set on a logon-screen accessibility program, a
  password list walked against an authentication interface, a shell command
  file whose icon is on a remote share, a script posted to an application
  server's console or its JMX deployer invoked, a boot sector written to a
  physical drive, a binary rebuilt from text, written out and started.
- **What administrators also do**, scored 3 to 6 so two signals must agree: a
  mailbox rule created through Outlook, a password manager's key material, an
  HTTP listener beside a minted certificate authority, a port forward, an
  update removed silently, a shortcut to an interpreter under another icon, a
  terminal profile's command line, the screen captured on a timer, a listener
  that also dials out.
- **Packed credential dumpers.** A packer hides the strings but keeps the
  import table, and a packer that keeps the import table keeps the function
  names in it, because the loader needs them to rebuild the address table —
  all five packed tools in the corpus keep theirs. The structural pass reads
  that table *for packed files only*: the credential stores' own libraries
  (`samlib`, `cryptdll`, `vaultcli`, the authentication packages), and the
  credential-store APIs that survived in it, `LsaFreeReturnBuffer` among them.
  The libraries a remote dumper shares with every file manager and every Qt
  program are deliberately not read, and the two packed dumpers that link
  nothing else stay below the threshold; see [Limitations](docs/limitations.md).
  The pinned contract that a UPX-packed `wget.exe` scores 7 and stays below
  the threshold still holds.
- **Living off the land.** A signed Windows binary with no business being
  handed a URL fetching one, a system binary copying a file from a share
  addressed by number, the variable that says where Windows is found
  redirected before a program is run, the `NTDS.dit` database backed up. A
  browser, an Office program or an updater handed a URL, a program run from a
  file share and a minifilter unloaded by name are things administrators and
  installers do, and corroborate.

### The first version of that content was measured, and most of its gain was not real

The content above was written twice. The first version gave every miss in the
dev split a class of its own worth eight points, so each sample convicted
alone: dev reached 210 of 222. The held-out split, which shares no tool with
dev, reached 179 with one more false positive; it is at 179 now, because the
two packed dumpers are found through the function list the packer kept rather
than the library list it also kept. Run over
7,686 scripts from eighteen public administration repositories it convicted
63, where the build before it convicted 8 and this one convicts 7. One
rule that asked for a `Substring` call, a `-join` and a `ForEach-Object`
anywhere in a file accounted for 51.

What changed between the two:

- **Scores follow the catalog's own rule.** Eight is for behaviour with no
  ordinary use. A process started with a password, one credential tried per
  server, a module that imports its own directory and encryption with a
  password are administration, and are no longer classes. Nine further
  classes were kept and scored as corroboration.
- **The parts of a behaviour must sit together.** A vector can now require
  its expressions inside one window (`within`) and its first expression a
  number of times (`atLeast`). Applied to the older network-shell and CGI
  vectors as well, that cleared Python's `test/support`, yt-dlp,
  `speechd_config`, `CGI.pm` and `mariadb-access`, which each held the parts
  of a shell somewhere in several thousand lines. No detection in the dev
  split or in either reverse-shell split was lost to it.
- **`$_SERVER` is the request only where a client sets it.** `argv`, `HOME`
  and `DOCUMENT_ROOT` are the machine's; counting them had convicted
  Symfony's Process component and PHPUnit bridge. On 26,258 PHP files from
  six public projects, false verdicts went from 8 to 1. `assert()` is an
  exec sink only when its argument is not a test.
- **A packed image is read by library, not by function.** The first version
  matched function names, which survive packing only by the luck of link
  order, and scored a registry read beside a service query as credential
  dumping. It convicted both packed dumpers in the held-out split; the
  library reading convicts neither, and that is recorded as a limitation,
  not hidden.
- **Two classes were tried and removed for counting evidence twice.** A class
  for the debug privilege and one for reading another process's memory named
  the same APIs the heuristic detector scores, and fusion read the agreement
  as corroboration: psutil's Windows tests became a fused verdict on the wide
  sweep. With them the held-out split read 179 and without them 177: the
  removal was decided on the wide-sweep finding, and what it cost on the
  held-out split is reported here and is not a reason to put them back.
- **Smaller corrections.** A syntax highlighter's keyword list is not a
  download cradle; `wmic … /format:csv` is not a stylesheet; a PowerShell
  test with a `param()` block is not a CGI script; Ruby's `TCPServer.new` is
  not tornado's `TCPServer`.

The LOLBAS/GTFOBins catalogue corpus goes from 109 of 408 (26.7 %) to **128 of
408 (31.4 %)**; the first version's 145 included the browser, Office and
updater lines above. It is a coverage figure, never a detection rate.

Thirteen ATT&CK techniques gained content and are recorded in the coverage
expectation: T1090.001, T1110, T1137.005, T1187, T1190, T1546, T1546.003,
T1546.008, T1548.002, T1555.005, T1557, T1561.002 and T1562.002. `cau
coverage` now reports 95 techniques with content, 92 covered and 3 partial.
The boot-sector class is mapped to T1561.002 (Disk Wipe: Disk Structure
Wipe); an earlier draft had it under T1565.001, which is Stored Data
Manipulation.

### The measurements in the documentation are re-derived, and one of them was wrong

Every published figure was re-measured on `v0.3.0-2-g8cdb25b` (2026-11-11)
rather than copied forward, and the coverage claim was the stale one: the
documentation said the engine covered **59 ATT&CK techniques** with content,
and `cau coverage` on the current tree reports **82** — 79 covered and 3 held
honestly as partial, with no declared gaps. The expectation file
(`baselines/attack-coverage.txt`) has carried all 82 rows; only the prose was
behind.

The other figures moved because the machine's package set moved, not because
detection content changed:

| Figure | Published | Re-measured |
|---|---|---|
| ATT&CK techniques with content | 59 | **82** (79 covered, 3 partial) |
| static ELF population | 4,974 files | **4,999** files (7,301 walked), still 0 detections |
| encoded-executable pass | 32 of 159,339 (0.020 %) | **26 of 139,860 (0.019 %)** |
| obfuscation-chain peeler | 116,885 files | **130,673 files**, still 10 hits |
| invisible-codepoint pass | 70 of 70,102 (0.10 %), 348 excused | **69 of 70,200 (0.10 %), 35,187 excused** |
| output formats | "thirteen" | **fourteen** — STIX was implemented and documented but never counted |
| held-out false positives | 6/2,431 | **6/2,424** — the corpus holds 2,431; seven benign files are absent from this host |
| wide benign sweep | 38/25,000 | **38/24,999** — one file drifted from the manifest and was excluded |

The stego row moved the most in substance rather than in size: the excused
count went from 348 to 35,187 because the context rules now cover emoji
sequences and presentation selectors (33,197 of the excused occurrences), which
is what keeps the pass at 0.10 % over 70,200 text artifacts instead of firing
on every emoji in a Python package.

The format count was wrong in the same way: `--format` has accepted `stix`
since the STIX reporter landed, `docs/output-formats.md` has a section for it,
and the count of thirteen was never updated to include it.

The detection figures themselves did not move: 171 of 280 held out (61.1 %),
166 of 222 in dev (74.8 %), 34 of 39 on the unseen reverse shells (87.2 %),
38 hits on the wide sweep, 28 heuristic detections on the 349-file Windows
tool set, 49 PE files with 43 scoring 0, and 8 YARA rules passing
`cau rules lint --strict` with no errors and no warnings.

`docs/evaluation.md` now names the build the numbers describe instead of
`0.1.0-dev`, and says plainly which denominators moved because files were
missing from the machine rather than because a detector changed. The
per-detector breakdown of the held-out run, the wide sweep's false positives
by detector, and the content inventory behind the coverage claim are recorded
there.

Two measurement rows were added for passes that had no repeatable command:
the obfuscation-chain peeler and the encoded-executable pass are now measured
by `internal/peeler` `TestMeasureRealPeel` and `scanner/encchain`
`TestMeasureRealEncChain`, and their results are in the table of measured
figures.

`docs/pricing.md` counted sixteen detectors where the engine has fifteen plus
the fusion lattice, and omitted the tradecraft pass from the list of free
detection.

## [0.3.0] - 2026-11-11

### Upgrading to 0.3.0

Nothing has to be done to upgrade: the binary is the binary and the packages
replace the packages. Two things changed what an operator sees, and one thing
changed what the engine can do.

- **The host-behaviour inventories no longer report the host's own systemd.**
  They looked in `/run/systemd/generator`, which is where systemd's own
  generators put their *output* at boot: every systemd host has entries there,
  no package lists them, and every one of them was reported as an unowned
  generator that adds itself at every boot — ten findings on an ordinary host.
  A generator is installed in `/etc/systemd/system-generators` or
  `/usr/local/lib/systemd/system-generators`, and those are where the
  inventory looks now. A package that owns a path still clears it.
- **The daemon's process name is really randomised now.** It was set with
  `PR_SET_NAME`, which sets the calling *thread's* name; the process name that
  `pgrep`, `pkill` and a `/proc` sweep read is the thread group leader's, and
  the daemon was usually not running on it. The name goes through
  `/proc/<pid>/comm` now, which the kernel applies to the leader, and the
  daemon's own report says which surfaces took.
- **The kernel sensor is released separately and the two have to be of the
  same vintage.** The engine reads the process's start time out of the guard's
  event log, which is what lets it attribute an event to the process it
  happened to. A guard that does not write that field is read as context about
  a PID rather than as evidence, so the feature works with `cau-kernel`
  v0.1.0 and later.

### The pipeline: current runners, an automated security lane, and a release that names itself

- **The workflows run on current runners and current actions.** The pinned
  action SHAs moved to `actions/checkout` v7, `actions/setup-go` v7,
  `actions/upload-artifact` v7, `github/codeql-action` v4 and
  `softprops/action-gh-release` v3 (the Node 24 line, which GitHub-hosted
  runners support), and the runner image is pinned to `ubuntu-24.04` instead of
  following `latest`. An image that moves under a build is a build that was
  never checked against that image.
- **New `security.yml`: the automated security lane.** `govulncheck` answers
  the question a version list cannot — does this code *reach* the vulnerable
  code — CodeQL reads the data flows, and a dependency review answers, per pull
  request, whether it brings in a package with a known vulnerability. The
  repository's own detectors (the regex sweep, the fuzzing, the self-scan)
  stay where they were: they find what a scanner of somebody else's code
  cannot.
- **New `quality.yml`: the quality lane.** The test coverage is measured and
  published (it was not measured at all), the project's own `cau honesty`
  report is published as an artifact rather than only in a log, the
  documentation contract gets its own named lane, and the content gates run
  together so a reviewer gets one answer about whether the tree is releasable.
- **New `release.yml`: one release pipeline for a main release, a patch
  release and a beta.** A `v*` tag publishes the tagged version; a push to the
  `beta` branch publishes `<last version>-beta.<commits since the tag>`, whose
  number is a function of the commit, so the same commit always publishes the
  same beta. Everything after the version is the same path — a beta is built,
  signed and checksummed by exactly the steps a tagged release takes, because a
  beta that took a different path would be a beta nobody could trust to
  become a release.
  - The release **waits for the CI workflow's run of the same commit**, so a
    release is still published only from a tree whose gates passed.
  - It **checks the packaging metadata against the tag** before it builds
    anything: a `.deb` that says 0.2.0 under a v0.2.1 tag is a mislabelled
    package, and the signed digest would authenticate the wrong bytes.
  - It **opens a pull request that pins the released source archive in the
    Arch recipe**, because that digest cannot be known before the release
    exists and was a manual step that was easy to forget.
- **The kernel sensor gained the same treatment**: a security lane, a release
  workflow (binary, BPF-LSM objects and source archive under one manifest) and
  a dependabot that watches the action pins, which nothing did before.

### The kernel guard's events now say which process they happened to

- **The guard records the process's start time, and the engine uses it.** The
  `cau-kernel` guard's event log had no way to say *which* process an event was
  about: a PID alone is reused, and the log outlives the processes it names. So
  every event the guard wrote was matched on the name alone and scored **0** —
  context, not evidence — and the two findings that are supposed to be
  conclusive (`procscan.kernel.netshell`, `procscan.kernel.memfd-exec`) could
  never fire from a real log. An exec the kernel saw and *allowed* produced no
  finding at all.
  - The guard now reads `task_struct::start_boottime` in the kernel and records
    it, in the same clock and unit as field 22 of `/proc/<pid>/stat`
    (`start_ticks`), plus the thread that called `execve` (`tid`) and the time
    the event was read (`time`). The kernel and the engine agree on the number
    because the kernel derives both from the same value, and the QEMU test
    proves it on a real kernel: the event's start time equals the live
    process's own `starttime` field.
  - The engine matches an event to a process on that start time, so an event
    is raised against the process it happened to and no other. The name is no
    longer consulted when the start time agrees — a process that renames itself
    after the exec is still the process the event is about.
  - `cau defend` can now point a refusal at a PID it is sure of: the refusal
    is attributed to the process whose start time matches, not to whatever
    holds that number today.
  - The two projects share one wire format and nothing else, so the format is
    pinned on both sides: the kernel's decoder is checked against the C
    struct's field offsets by a test that reads the C source, and the engine
    pins a real event line from the guard.
- **The kernel layer never joined the daemon on a packaged host.** The guard's
  shipped systemd unit writes its event log to
  `/run/cau/kernel-events.jsonl`; the daemon looked for it under `/var/log` and
  `/var/lib`, so on a host set up from the packages the log was written and
  never read — the kernel layer was silently absent from every report. The
  path the unit actually writes to is looked for first.

### The bugs that made a check not fire

- **A library mapped from `/dev/shm` was no longer flagged.** The maps parser
  found the pathname by searching the line for the inode number — but the
  hexadecimal address range in front of it routinely contains those digits (a
  tmpfs inode is 1, 2, 3…), so the search found the wrong place and the
  "path" that came out was the tail of the line. A shared object out of a
  world-writable directory stopped looking like one, and the library-injection
  check was defeated by the file's location alone. The pathname is now the
  sixth field, cut where the kernel cuts it.
- **The fanotify inventory never fired on any current kernel.** The kernel
  writes a fanotify fdinfo line as `fanotify sdev:… ignored_mask:…`; the
  parser looked for `fanotify: group=… ignored=…`, a shape the kernel has not
  written since 4.19. A host with a fanotify listener no package owns was
  reported as having none. Both shapes are read now.
- **A listener that suppresses nothing was reported as suppressing events.**
  The mask was compared as a string against `"0"`, and a listener that
  suppresses directory events — ordinary software — tripped it. Only a
  suppression worth reporting (the queue-overflow event, which is how a
  listener hears that it missed events) is reported now, and the classes are
  named.

### The inventories that had no anchor

- **A package database that could not answer was read as "nobody owns it".**
  The inventories (an auditor library, a fanotify listener, a systemd
  generator, a pinned BPF object) ask the package database who owns a path.
  A database that was not found, one this resolver does not read (rpm), and an
  index truncated at its cap all answer with an empty owner, and the empty
  owner was read as "no package owns this". On an RPM host that reported every
  library, every listener, every generator and every pinned object on the host
  as unowned. The anchor now says whether it knows: an unknown answer is a
  note, not a finding.
- **A package-owned binary that was replaced was reported as unowned.** The
  kernel's `" (deleted)"` suffix on `/proc/<pid>/exe` was part of the path
  the package database was asked about.
- **The systemd generator inventory reported the host's own systemd.** It
  looked in `/run/systemd/generator`, which is where systemd's own generators
  *put their output* at boot: every systemd host has entries there, no package
  lists them, and every one of them was reported as an unowned generator that
  adds itself at every boot — ten findings on an ordinary host. A generator is
  *installed* in `/etc/systemd/system-generators` or
  `/usr/local/lib/systemd/system-generators`, and those are where the
  inventory looks now.
- **The inventories read the wrong filesystem.** The behaviour layer was handed
  the persistence layer's root, so with `--persist-root` pointing at a mounted
  disk it looked for the systemd generator directories and the bpffs root on
  that disk, where they are absent, and the host looked like it had neither.
  The host's own surfaces have their own root now (`--host-root`, default `/`).
- **The package database was re-read on every cycle.** The behaviour layer ran
  on every pass and built its own package-database index each time, so the
  daemon re-read and re-parsed every package's file list on every cycle. The
  index is built once and shared — it costs a couple of seconds the first time
  it is needed on a host with a full dpkg database, and nothing after that.

### The rest

- **The daemon's process name was never actually hidden.** The concealment set
  the *calling thread's* name with `PR_SET_NAME`, but the process name —
  `/proc/<pid>/comm`, the surface `pgrep`, `pkill`, `top` and a `/proc` sweep
  read — is the thread group leader's. In a Go program the calling thread is
  usually not the leader's (the runtime moves the main goroutine off it as
  soon as it blocks), so the random name landed on some other thread and the
  process kept the name a name hunt looks for — while the report said the
  comm was set. The name is now written through `/proc/<pid>/comm`, which the
  kernel applies to the leader and allows from any thread of the same thread
  group, and the report is verified by reading it back. The concealment also
  runs **before** the process is made non-dumpable: `PR_SET_DUMPABLE(0)` hands
  the `/proc` entries to root, and after that the daemon can no longer write
  its own `comm`. `pgrep -x cau` no longer finds the daemon.

- **The sidecar could be made to leak a goroutine and a file descriptor per
  connection.** A client that connected and never sent a frame held its
  handler for ever, and nothing bounded how many handlers ran at once. The
  connections now have a deadline and the number served at once is bounded.
- **The client's deadline started before the dial**, so a slow connect ate the
  budget the answer was supposed to get.
- **The model registry could name a path outside its own directory.** The
  paths are relative to the registry's directory and a path that climbed out
  of it (`../../etc/shadow`) was joined and opened. The registry is signed, so
  this needed a signed registry to reach — but `cau model card` read the path
  with no signature check at all. Paths are now checked, at parse time and
  again before the file is opened.

### The host's own inventories: the sensor side of the host techniques

- **New `internal/behavior`**, run by the resident agent (`cau defend`): the
  inventories that say something on this host is arranging for the next file to
  be missed — an auditor library (`LD_AUDIT` / `LD_PRELOAD`) loaded into
  processes from a library no package owns, a fanotify listener nobody's
  package owns (and the mask it asked not to be told about), a systemd
  generator unit that adds itself at every boot, and a pinned BPF program no
  package owns.
  - The benign anchor is the package database: a distribution package that
    ships an auditor, a watcher or a generator is ordinary software. With no
    package database there is no anchor, and the layer says so rather than
    presenting the inventories as clean.
  - The classes are state, not proof, and sit below the response threshold: they
    corroborate, and they are published so an operator can see what the host is
    doing.

### The shellcode atoms are measured

- **The recall of the lengthened export-hash atoms is now recorded.** The
  atoms were narrowed to the conventional rotate-and-add form without anyone
  measuring whether that cost recall, so the row stayed open. A synthetic
  corpus of the technique's byte sequences — the PEB module walk plus the
  rotate-and-add, in six forms — measures it: the narrow rule catches **3 of
  6**, exactly the three conventional forms it claims, and the Go pass catches
  **6 of 6**, because it accepts any rotate and any register. The lengthened
  atoms cost no recall on the forms the rule claims; the forms it declines
  are covered by the other pass.
- The fragments are byte sequences, not working shellcode: they carry no
  payload and are built in the test rather than committed, as the corpus policy
  asks.

### The robustness contract is per rule, not per sampled family

- **The detection-robustness harness now covers every bundled rule.** It reads
  the rules the repository ships, builds a synthetic sample from each rule's own
  literals, and checks that the rule still fires under the benign
  perturbations: a rule that declares `nocase` must survive upper- and
  lower-casing, one that declares `wide` must survive UTF-16LE, and every rule
  must survive junk before or after the content. A rule that keys on the file's
  structure (a PE header, a size) cannot be sampled from a text sample and is
  named as such rather than passed over in silence.
- A new rule is covered the moment it lands: the contract reads the ruleset,
  so nobody has to remember to add a fixture.

### The decoded layers are read by the rules too

- **New: the detection rules and the heuristic indicators run over what the
  peeler decoded** (`scanner/engine_leaves.go`, the `PeelIndicators` engine
  option, on in `cau defend`). A base64-wrapped mimikatz or a PowerShell cradle
  is caught even when the decode is a script and not an executable — the case the
  peeler's own "revealed script" verdict deliberately does not flag on its own.
  The hits are attributed as `peel.rule-match` and `peel.indicator-match`; a
  rule match flags on its own, a heuristic indicator corroborates.
  - Two bounds keep it honest: only leaves the peeler took for *code* are
    rescanned, and only chains with a deliberate encoding or substitution in
    them — compression alone is packaging, so a gzipped document that mentions a
    payload is a document.
  - Measured on 139,984 benign files: **1** flagged — a Metasploit-framework
    documentation page that embeds a base64+gzip PowerShell payload. That is a
    true positive about the content and a false positive about the context, and
    it is the whole of the false positives (0.0007 %).
  - The per-file cost is capped at 8 leaves, 1 MiB per leaf and 4 MiB in all,
    and what the cap cut is said in the report.

### Firmware: looking inside the image, and the kernel's own state

- **New `cau firmware scan`** (`scanner/firmware`): looks inside a firmware
  image and runs the ordinary detectors over what is there. A router, NAS or
  IoT image is a container, and scanning it as one blob finds the container's
  bytes and nothing else.
  - The image is searched for the container formats a device image actually
    holds — squashfs, cramfs, jffs2, ext2/3/4, FAT, gzip, zip, tar, xz, zstd,
    LZMA, uImage, ISO — and the container's own start is found rather than
    guessed: a tar's `ustar` sits 257 bytes in, an ext superblock's magic 1080.
  - The members of gzip, zip and tar are extracted and scanned like any other
    file. A container this build cannot open is reported with its offset and
    the reason it was not opened, never as an empty result: an image whose
    filesystem was not unpacked is an image nothing was measured in.
  - The extraction is bounded (members, per-member bytes, total bytes).
  - Squashfs, cramfs and jffs2 are identified but not opened yet: their
    metadata blocks need decoders this build does not carry.
- **The kernel's own state is now a surface** (`internal/bootscan/kernel.go`,
  `cau boot-scan --proc`): the taint word, the module signature enforcement
  mode and the module count, reported as state rather than as a finding — a
  permissive signature mode is a policy question the operator owns. The taint
  table is the same one the kernel sensor decodes with, so the two agree on
  what a flag means, and an unknown taint bit is reported as `taint-bit-<n>`
  rather than dropped.

### The sidecar: the engine never does inference

- **New `cau model score`** (`internal/sidecar`): the core asks an inference
  sidecar to score bytes with a registered model and gets scores back. The
  engine never loads a model into its own process, and
  `TestNoInferenceInTheEngine` — a source gate beside the injection gate —
  keeps it that way: a runtime linked into the core would put a model inside
  the process that reads hostile files.
- The protocol is a length-prefixed JSON frame over a unix socket, so the core
  needs no dependency of its own to speak it. The transport is not gRPC: the
  repository vendors no protobuf or gRPC dependency and the standard library
  has neither.

### The model registry: the signed catalogue of what may run

- **New `cau model list|verify|promote|rollback|card`** (`internal/model`): the
  registry of the model artifacts the engine may run. A model is a file an
  attacker would love to replace, so the registry is signed with the same trust
  anchor as the release manifest and the update bundle, over its own canonical
  bytes and in its own signature domain (`cau-v1-model-registry`).
  - Every artifact is named by its digest and carries an SBOM and a model card;
    both are checked against their digests, and a model without either is
    refused at parse time.
  - `promote` makes a version active and remembers the one it replaced;
    `rollback` returns to it. Both rewrite the document, so a promotion has to
    be signed again — the command says so.
  - The registry never runs anything: inference belongs to a sidecar.

### The temporal gate: does the content still catch what it caught?

- **New `cau eval temporal`** (`internal/eval/temporal.go`): the shipped content
  is scored on both sides of a time boundary in the corpus, and a recall drop
  across that boundary fails the gate. Temporal snooping is the field's most
  widespread evaluation flaw — content tuned on everything at once looks best
  in distribution and is often the worst across a time boundary — and a gate
  is the only way to notice.
  - A corpus declares the period each sample belongs to (`"period":
    "2026-10-24"`), or the manifest declares a default. The corpus is cut at
    the median period, or at the one `--split` names.
  - The rule is the policy's `max_recall_drop`, applied across the boundary.
    An undefined metric — a period with no malware in it — is skipped with a
    note, never a failure.
  - The per-detector table is the diagnostic: it shows which detector caught
    what in which period, so a rule that stopped carrying a period shows up
    even when another rule covers for it.
  - `make temporal-gate` runs it, `make eval` includes it, and the CI gates
    lane names it as its own step.
  - The committed smoke corpus now carries the days its samples entered it, so
    the gate has a real (if small) time dimension to measure.

### The evasion report: how fragile the shipped detections are

- **New `cau evasion report` and `cau evasion bench`** (`internal/evasion`): for
  every detector that fired, how many bytes have to change for it to stop
  firing on this file. The distance comes from the detection's own evidence —
  the matched hash, the rule's condition read back and costed (in `a and b` one
  side is enough, in `a or b` both are, in `3 of them` the count has to drop
  below three), the invisible codepoints, the overlay's size — and a detector
  whose distance cannot be derived is reported as **not derivable**, with the
  reason, instead of being given a number nobody checked.
  - The whole-verdict figure is a range, because one edit can break several
    detectors at once: the largest single distance is the lower bound, their
    sum the upper bound.
  - The report names the change and carries no patch: no offsets, no matched
    bytes, no mutated sample. The repository implements detection rows and not
    the techniques that defeat them.
  - `cau evasion bench` measures a corpus the operator supplies — the eval
    harness's own manifest format, so the numbers come from the corpus the
    recall figures are published from — and reports, per detector, how often it
    fired and how many of its firings were one byte from silence. It ships no
    attacks and generates none.
  - See [docs/evasion.md](docs/evasion.md).

### The bug-shape sweep runs in CI, and what it found

- **The sweep for bug shapes is a gate again.** The repository ships a regex
  sweep for swallowed errors, unbounded allocations and broken conditions, with
  a baseline of the hits somebody read. It had not been run since the last
  hardening wave: the baseline still listed hits the wave had fixed, the
  wave's own changes had introduced new ones, and no lane ran it — so it
  could not tell. The sweep is green again, the baseline says what it says,
  and the CI lint lane runs it (`make regex-audit`). The sweep can now read a
  baseline from elsewhere and prefix the paths it reports, so the kernel
  sensor's tree is swept by the same tool and the same baseline.
- **The peeler allocated before the budget was consulted.** A base64 body was
  sized and allocated, then measured against the output budget; an ASCII85
  body of `z` runs is four bytes per character, so it could cost four times
  the memory the budget allows before the budget got a say. The budget is
  asked first now, the way the hex layer already did it.
- **The persistence scan stopped walking at 20,000 entries and said nothing.**
  A set-uid binary in the uninspected remainder was not reported, and the
  audit read as clean for a host nobody looked at. The tree that was cut is
  named as incomplete coverage now, the way an unreadable path already was.
- **The watcher's walk error was dropped**, so a walk that stopped early left
  a coverage gap that nothing reported.
- **A Zip64 bound could wrap**: the end record's offset was checked as a sum
  against the buffer length, and it is a subtraction now.
- **Sentinel errors were compared with `==`** in the MCP request reader, the
  LZMA decoder and the ingest tail reader — which stops seeing them the
  moment anything wraps them.
- **A drafted YARA rule hid what was missing.** A rule drafted without a
  description or a family carried placeholders and no warning, so a draft
  looked finished; it says which fields are still missing now.
- **The pipeline regression tests threw the reason away**: each refusal
  asserted that a script failed with its stderr discarded, so a script that
  failed for an unrelated reason passed the check.

### Pipeline

- Validate the workflows and the shell in every pull request with
  `actionlint`, and keep the PR path filters honest: a change to a script or
  to packaging now runs the lanes it can affect.
- One deterministic source-archive recipe for packaging and release, one
  staging step that asserts every distro and architecture artifact
  individually, and a release that waits for the packaging workflow rather
  than racing it.

## [0.2.0] - 2026-11-08

### Pipeline, Arch packaging and worker reliability

- Build Arch packages from the checkout being tested, with native x86_64 and
  ARM container images, synchronized AUR metadata and offline Go builds.
- Preserve Debian and Kali packages separately in signed release assets and
  require all six distribution/architecture outputs before signing.
- Keep pending file changes across defend worker passes and prevent old
  cooldown timers from releasing files under a new scan.
- Serialize evaluation progress callbacks, respect the process CPU allocation,
  and stop evaluation recipes immediately when validation or scanning fails.
- Install the systemd service account definition with the shared unit target.

### Network plane: NDR, cross-domain correlation and blocking

- **New `cau net`** and a new `network` layer in `cau defend`
  (`internal/netscan`): a read-only scan of the host's network plane. Every
  socket the kernel holds is read **per network namespace** — so a container's
  backdoor is found and attributed rather than missed — and joined to the
  process and the executable behind it through `/proc/<pid>/fd`, which is what
  makes a network finding something a response can act on. It opens no socket,
  sends no probe and captures no packets.
  - Live state: a process whose executable is a `memfd:`, a deleted inode or a
    tmpfs path, holding a connection or listening (`netscan.egress.fileless`,
    `netscan.listen.fileless`, T1620 with T1071/T1571).
  - Exact identification: a peer, a `resolv.conf` nameserver or an `/etc/hosts`
    target the abuse-intel feed lists. `intel.Feed.MatchHost` is new, because the
    kernel hands over an address, not a line of script to search.
  - Bind shells and relays (T1059.004), handler ports and unexpected listeners
    (T1571), connect sweeps (T1046).
  - Sockets that read the wire rather than talk to a peer: `AF_PACKET` bound to
    `ETH_P_ALL` is every frame the interface sees, credentials included
    (T1040 — 8 from a binary no package installed, 4 from tcpdump, because the
    program is not the finding), one bound to a single ethertype is how a DHCP
    client works and scores 2, and a raw IP socket is what an ICMP channel needs
    (T1095).
  - DNS plane: queries to a nameserver this host is not configured to use
    (T1071.004), DoT/DoQ past the host's own resolver (T1572), an unexpected
    nameserver, and an `/etc/hosts` entry that blackholes a security or update
    domain so the host cannot heal itself (T1562.001). A program sending to port
    53 is explicitly *not* a signal: glibc's resolver runs inside every process
    that looks up a name.
  - Over samples: beaconing cadence (T1071.001 — four or more connections to one
    peer with 25 % jitter or less; a packaged binary scores 3, not 6, because
    update agents really do check in on a schedule) and default-gateway MAC churn
    (T1557.002, reported and never live, because a router failover looks the same
    from one host).
  - The reporting threshold is per subject — the process when it could be read,
    the peer when it could not, otherwise the socket itself — so
    `python3 -m http.server` on a wildcard address scores 4 and stays silent
    while the same interpreter on 4444 scores 8 and does not. Measured: an
    eight-daemon ordinary host produces 0 findings
    (`TestOrdinaryHostIsQuiet`), and so does this development host at
    `--threshold 1` for the sockets an unprivileged user can attribute.
  - Two bugs the development host found before release, both now regression
    tests: a process whose `ns/net` link could not be read was treated as a
    namespace of its own, so the host's tables were read twice and every socket
    reported twice; and unattributed findings of one class pooled their scores,
    so six harmless single-ethertype packet sockets at 2 each added up to 12 and
    all six were reported.
- **Network response** (`internal/netblock`, `cau net block|unblock|blocks|clear`,
  `cau defend --netblock`, on by default under the daemon and opt-in from
  `cau net`): reversible, **expiring** drop rules in cau's own
  nftables table — or its own iptables chains — at the output, input *and
  forward* hooks, so a container host blocks its containers too. nftables holds
  the timeout in the kernel, so a block survives a crash of the agent and is
  still released on time; the iptables fallback carries the expiry in each rule's
  comment. Default lifetime 1h; `--block-ttl 0` makes it permanent, which an
  operator has to ask for. `--sever` (`ss -K`) also destroys the sockets already
  open. `cau net clear` removes exactly what cau created. Loopback, this host's
  own addresses, its default gateways and its configured resolvers are **never**
  blocked, however confirmed the incident: `netblock.Check` is a pure function and
  tested as the policy it is. `--dry-run` renders every command and runs none.
  Blocks are appended to `/var/lib/cau/netblock.log` with their reason, which
  `cau net blocks` reads back.
- **Measured as root on a stock host, which found a false positive at the
  shipped threshold.** NetworkManager holds a raw socket for ICMPv6 and a packet
  socket for ARP; both are its job, and the two scored 3 and 2, sharing one
  subject — the process — for a total of exactly the reporting threshold. So a
  packaged system daemon was a reported finding on an untouched machine. No
  unprivileged run could have shown it, because a socket whose holder cannot be
  read has no executable to group by. The capture classes now weigh who holds
  the socket over what the socket is (a packaged binary scores 2 for a raw
  socket and 1 for a filtered packet socket; an unpackaged one still scores 6
  and 3), which is the discriminator the rest of the sensor already used.
  `TestNetworkManagerShapeStaysQuiet` pins the shape. After the fix: 48 sockets
  read, 40 attributed, 0 findings at the shipped threshold, and the four
  plumbing sockets still listed at `--threshold 1` for inventory.
- The time-based analytics measured against real traffic for the first time: 10
  samples at 20-second intervals over 3.3 minutes of ordinary desktop use, 0
  beaconing, gateway-churn and sweep findings. The window was capable of
  producing a beacon (a 20-second poller makes 10 connections in it, against the
  4 the analytic needs) and says nothing about a 60-second cadence, which makes
  only 3 and so was not reachable either way.
- The blocker verified against a real kernel rather than a fake runner: the
  `inet cau` table carried both test elements with kernel-side expiry, `cau net
  blocks` read them back through real `nft -j` output (the parser had only been
  tested against a hand-written fixture), re-applying the ruleset left 8 rules
  rather than 16 and did not release the live element, and after `cau net clear`
  the `nft list ruleset` digest was byte-identical to the one taken before the
  first block.
- Three findings from review, fixed and tested: a FIFO in an ingest directory
  hung the ingest layer, shutdown and `--once` on a blocking open, so telemetry
  is now read through `internal/safefs`, whose package doc describes that exact
  attack; remote evidence was bounded by size and never by age, so an
  identification taken in while fresh stayed on the watchlist for the daemon's
  whole uptime and could confirm an incident about a reassigned address, and it
  now expires at `--ingest-max-age`; and a stop planned for a process only the
  network layer found could not be carried out, because `procscan.Respond`
  matches entries it was given and `Process` carries an unexported start time —
  new `procscan.Lookup` reads that identity from /proc so the response happens,
  with every existing guard intact.
- **Cross-domain intake** (`internal/ingest`, `cau defend --ingest`): JSON lines
  from other hosts and sensors become signals the correlator joins — a cau
  incident (bare or in the OCSF envelope the forwarder emits, so a fleet
  round-trips with no lossy mapping), an OCSF event from any other product, or a
  plain `{host,class,score,technique,detail,files,pid,peers}` line. Strong remote
  evidence puts its peers on the sensor's watchlist, which is how this host's
  quiet, sub-threshold connection to an already-identified address stops being
  quiet (`netscan.egress.watchlist`).
- **Correlation across hosts, response only at home** (`internal/correlate`):
  signals gained `Peers` and `Host`. Link keys are now **host-scoped**, so two
  machines each with a `/tmp/payload` and a PID 900 are two incidents rather than
  one; the peer address is the single key that joins across hosts on purpose.
  `PlanFor` gained `Block` (network-layer peers only — an address in a file's
  text is a string, not a connection) and now discards every signal carrying a
  host name, so a remote sensor can confirm an incident but can never direct a
  local stop, quarantine or block.
- `docs/network.md` is the new page for all of it: classes with scores and
  techniques, the blocker's policy and backends, and the trust boundary that
  `--ingest` draws. The limits are in `docs/limitations.md`: no payload, a sample
  rather than a stream, no byte counts, attribution needs privilege, and blocking
  is not containment.

### Detection, measured

- **First real detection rate.** `corpus/smoke`'s 100 % is synthetic and
  `corpus/heldout` was never populated, so a local lab corpus now measures real
  offensive tooling split by tool: held-out detection went from **25.4 % to 61.1 %**
  with 6/2,431 false positives, 0.15 % over a 25,000-file benign sweep. This is
  public tooling, not a malware detection rate; see `docs/evaluation.md`.
- `cau eval` ran 7 of the engine's detectors, so its numbers described something
  that does not ship. It now runs all of them, and fusion runs on the CLI's engine.
- New `tradecraft` pass: web shells, network shells, in-memory loaders, living off
  the land abuse and shellcode, raw or in a byte array or encoded blob. Everything
  it finds is SUSPICIOUS tier. JSON schema 1.11.0.
- `tradecraft` extended from the living-off-the-land projects it already drew on:
  GTFOBins Unix breakouts (`tradecraft.gtfobins.*` — shell escape, `sudo` and
  setuid privilege escalation, new technique T1548.001), the LOLBAS shapes missing
  from the Windows lolbin vectors (`certreq`, `GfxDownloadWrapper`, `ms-appinstaller`,
  `Microsoft.Workflow.Compiler`, `AgentExecutor`, `Register-CimProvider`, and more),
  a few further reverse/bind shells (`socat SYSTEM:`, BusyBox `telnetd`), and a much
  wider third-party command-channel host list (webhooks, reverse tunnels, paste/file
  drops, out-of-band interaction).
- `tradecraft` grew the full lolol.farm catalogue of trusted-SaaS C2 covers: every
  one of the 56 abused services from [LOLC2](https://lolc2.github.io), the 127
  cloud fronts from [LOLFSaaS](https://lolfsaas.github.io), the 92 tunnel domains
  from [LOTTunnels](https://lottunnels.github.io) and the 41 webhook sinks from
  [LOTWebhooks](https://lotwebhooks.github.io). A new class
  `tradecraft.c2service.saas-api-call` (score 5) fires on specific abusable paths
  — Microsoft Graph mail/drive write, Firebase realtime-DB write, Dropbox content
  upload, Google Apps Script `/macros/s/*/exec`, Cloudflare Workers/Pages, Lambda
  invoke — while the existing third-party-channel class grew to match every
  tunnel/webhook/paste/SaaS host in the catalogues.
- **Free Wazuh SIEM forwarder** (`internal/forward/wazuh`, `cau scan --wazuh-url`).
  The agent now speaks the Wazuh Manager REST API directly:
  `POST /security/user/authenticate` with HTTP Basic, then `POST /events` with
  the returned JWT and a body of the scan's OCSF findings (byte-identical to
  `cau scan --format ocsf`). Password is sourced from an environment variable
  (`--wazuh-password-env`, default `WAZUH_PASSWORD`) — never from argv.
  TLS verifies against a `--wazuh-ca` bundle; `--wazuh-insecure` is the explicit
  opt-out and is required to use plain `http://`. The forward is best-effort:
  a Wazuh outage logs a warning and drops the delivery, never breaking the
  scan's exit code. Batches cap at 100 events per request. The feature is
  **free**: SIEM delivery the agent handles directly is a single-host action
  and sits in the free surface by the licensing rule
  (`docs/pricing.md`, `pricing.toml`).
- **The resident daemon forwards too, so the agent can be left running.** The
  Wazuh forwarder only existed for one-off `cau scan` runs, which meant the
  always-on surface — the one that actually watches a host — had no way to reach
  a SIEM. `cau defend` now takes the same `--wazuh-*` flags and posts every
  correlated incident as it is raised, as an OCSF 1.3.0 Detection Finding in the
  same envelope `cau scan --format ocsf` writes, so one SIEM rule matches both
  (the envelope constants are now shared rather than duplicated).
  `finding_info.uid` is the fingerprint the daemon dedupes on, so a re-raised
  incident is collapsible instead of a second page; a CONFIRMED incident is a
  High `is_alert`, an unconfirmed one a Medium finding that is not, which keeps
  the daemon's own alert/confirm distinction intact instead of paging on one
  layer's opinion. The full incident travels in `unmapped`, so the SIEM is not a
  worse record than the host's log.
- Delivery is built for a process nobody restarts (`internal/forward.Sink`):
  raising an incident hands it to a bounded queue and returns, so **detection
  never waits on the network**; a batch the manager refuses goes back on the
  queue and is retried on a widening interval capped at a minute, so an outage
  is *buffered and then delivered* rather than discarded; past
  `--forward-queue` (default 4096) the oldest is evicted and counted, which is
  the only way an event is lost while the daemon is up; a partial delivery
  resends only the undelivered tail, so the manager gets no duplicates of what
  it accepted; delivery trouble is reported once on the way down and once on the
  way back up rather than once per failed batch; and shutdown flushes within a
  grace period and prints the final counts. A `--wazuh-url` with no password in
  the environment is a startup error, not a daemon that looks healthy and
  delivers nothing. Measured end to end against a manager killed mid-run: 5
  incidents raised, 5 delivered, 0 dropped, 0 duplicated, RSS flat across the
  outage.
- **Log rotation, because `cau-defend.service` is meant to be left running.**
  The unit appends to `/var/log/cau/defend.jsonl` forever, so without rotation
  the one thing an always-on agent was guaranteed to do was fill the disk of the
  host it protects. New `packaging/logrotate/cau` (daily, 100 MB, 14
  generations, newest left uncompressed for `grep`/`jq`) installed to
  `/etc/logrotate.d/cau` by `make install-logrotate` and by both the Debian and
  Arch packages, where it is a conffile/`backup` entry so an operator's
  retention edits survive an upgrade. It restarts the unit to reopen the append
  target rather than using `copytruncate`, which races with a writing process
  and can tear a line.
- **`cau defend` defends by default.** Response was opt-in, which meant the
  common case — somebody installs the agent and leaves it running — was a host
  that watched an intrusion and did nothing. A confirmed incident now has its
  process frozen, its file moved to the vault, and the kernel and firewall
  blocks armed where the host can do them. `--report-only` turns the whole
  response surface off in one switch, and `report-only = true` does it without
  editing a unit file. What makes this safe to leave on is not the default but
  what counts as confirmed — live state of the host, two independent layers
  agreeing, or known-bad content, never one layer's opinion — and that every
  default action is reversible: the default is `stop`, which freezes a process
  with its memory intact to examine, not `kill`, which stays opt-in because it
  is the one that cannot be undone. `--block-exe` and `--netblock` downgrade
  with one clear log line on a host with no kernel guard or no firewall, rather
  than failing the start or producing a failed block per incident.
- **The agent has a configuration file**: `/etc/cau/cau.conf`, installed by
  `make install-config` and both packages as a conffile. Precedence is built-in
  default, then the file, then the command line, so a flag that was typed always
  wins. `--siem <addr>` and `$CAU_SIEM` take an IP, host, `host:port` or a full
  URL — `10.0.0.5` means `https://10.0.0.5:55000` — so configuring where
  incidents go no longer means knowing the Wazuh API's URL shape.
- **The threat feed is tamper-proofed, and so is everything else the agent
  reads.** The feed was the cheapest way to blind this agent: a plain text file,
  hot-reloaded every ten minutes, with no verification at all, so replacing it
  with an empty one silenced every intel verdict within the reload interval
  without touching a rule or restarting anything. `cau selftest --record` now
  baselines the feed, `cau.conf` and the agent binary alongside the signature
  DB, rules and fuzzy DB, and every file the agent reads is checked twice: how
  it sits on disk (a symlink can be repointed after the check; a world-writable
  file, or a group-writable one when running as root, or one owned by another
  user, can be rewritten after it) and against the signed baseline. The feed is
  verified on **every reload**, not just on the selftest interval, because the
  reload is what a replaced feed rides in on — and on the initial load too,
  which was the one path that was never checked and the one an attacker is most
  likely to catch, on the restart after they rewrite the file. A resource that
  fails is refused and the last trustworthy value stays live; drift raises a
  confirmed incident of its own (T1562.001). A failed check never disables the
  agent, because refusing to run on a bad digest would hand an attacker a
  one-file off switch for the defence.
- **The SIEM address is signed.** Manifest schema 2 adds `pins`: signed settings
  that are not file digests. `cau selftest --record` pins the configured SIEM
  address, so editing `cau.conf` can no longer do the two things that edit was
  worth doing for — stop the real SIEM hearing about an intrusion, and deliver
  the agent's own findings to whoever wrote the line. The daemon uses the
  baselined address and raises `defend.tamper.siem-redirected` (or
  `-siem-removed`). Pins are emitted into the signing bytes only when present,
  so a signature made over a schema-1 manifest still verifies byte for byte and
  no existing baseline breaks on upgrade. Measured end to end: with the address
  rewritten under a signed baseline, forwarding went to the pinned address and
  two confirmed incidents were raised; restoring the file and re-recording
  produced no alerts at all.
- **Two defects in the forwarded OCSF envelope**, found by the agent cau-00 had
  build a wire-format Sender over it — the value of someone consuming your
  output being that they notice what you encoded rather than what you meant:
  - `finding_info.analytic.uid` carried the *incident* id. An analytic uid names
    what detected something, not which thing was detected, and CEF and LEEF use
    that field as their event id — so every incident looked like a different
    kind of event and an ArcSight or QRadar class map had a value it could never
    group on. It is now the lead signal's class, which is stable across
    incidents of the same kind. The incident's own identity remains
    `finding_info.uid` (its fingerprint) and its id remains in
    `unmapped.incident.id`. Two tests pin both halves: like detections share an
    analytic uid while staying individually identifiable, and unlike ones do not
    share it.
  - `unmapped.verdict` was missing, so formats derived from this envelope
    carried the tier in `severity` alone and lost the distinction the daemon
    acts on. It now holds CONFIRMED or ALERT, in the same field `cau scan` uses
    for a file's verdict.
- **A hardening check could hang the daemon at startup.** The scan for a signing
  key left on the host read candidate files with `os.ReadFile` after a
  stat-based size check. That check was not protection: it is a stat before an
  open, so the file can change in between, and a FIFO reports a size of zero and
  passed it outright — after which an unbounded read blocks forever on a writer
  that never comes. Measured rather than reasoned about: a FIFO reports 0 bytes
  and `os.ReadFile` on it was still blocked after 3 seconds. So a named pipe
  called `priv.hex` in `/etc/cau` would have hung `cau defend` before its
  watchers were even armed — a denial of service dressed as a hardening check,
  in code added the same day to make the agent harder to tamper with. It now
  reads through `safefs.ReadFileNoFollow` with a bound and skips anything that
  is not a regular file, with a regression test on a real FIFO. Found by the
  `make regex-audit` gate (`memory/go-readfile`), relayed by cau-47.
  The policy on pipes deliberately differs by who named the path. A walked
  directory refuses them, because the agent is reading whatever it finds and a
  pipe is something nobody asked it to read. A path the operator named allows
  them, with a bound and a deadline, so that `--sign-key <(pass show cau/key)`
  can keep a signing key off disk entirely — which is the one practice that
  makes a signed baseline worth more than a digest in the first place. That
  split, and the bounded reads behind it, are cau-c9's.
- **Two more integrity limitations closed, both previously listed as
  unfixable-here.**
  - *A self-built binary can now pin a key.* `pinnedSelftestKey` became a `var`
    so `-ldflags -X` can write it, and the Makefile takes
    `make build SELFTEST_PUBKEY=$(cat pub.hex)`. Before this the anti-downgrade
    protection only existed in official releases, which left it absent on
    exactly the installs whose owner cared enough to compile from source.
    Demonstrated: a binary built with a key exits 1 on an unsigned baseline
    ("manifest is not signed") where the same binary without one exits 0.
  - *Pinning where incidents go now also says who may receive them*
    (`siem-cert-pin`, `internal/forward/wazuh/pin.go`). The address pin was only
    half the control: TLS verification is what identifies the server, and that
    holds only while every CA in the host's trust store does, so anyone able to
    obtain a certificate for the manager's name — or add a CA — received this
    agent's incidents with verification nominally passing. The manager's public
    key is now pinned as a SHA-256 over the DER SubjectPublicKeyInfo, in
    addition to chain verification and never instead of it. It pins the key
    rather than the certificate so the manager can renew without an outage;
    several pins may be listed to rotate one; any certificate in the chain may
    match, so an operator can pin their own issuing CA; hex and base64 are both
    accepted because operators arrive with both; and on a mismatch the agent
    logs the pin the manager actually presented, which is the one string needed
    to either fix the config or evidence the interception. The pin value is
    itself signed into the baseline (`PinSIEMCert`), since an attacker who could
    edit it on disk would just substitute their own collector's. A pin together
    with `--wazuh-insecure` is refused as a contradiction rather than silently
    resolved. With no pins configured the forwarder behaves exactly as before,
    so `cau scan --wazuh-url` is unaffected.
- **Four of the documented integrity limitations are now closed.** The way this
  kind of checking fails in practice is not that somebody defeats it, but that
  it was quietly worth nothing all along, so each of these turns a silent hollow
  guarantee into something an operator is told about:
  - *An unsigned baseline no longer satisfies a build that expects a signature.*
    New `pinnedSelftestKey`, empty in source and set by a release exactly as
    `pinnedUpdateKey` already is for the update channel. Without it, "no key
    configured" and "this baseline is unsigned" were the same state, so an
    attacker who rewrote the content could replace the signed baseline with an
    unsigned one of their own and the agent had nothing to object to — the
    strongest check turned itself off quietly. Deleting the operator's key file
    no longer helps either, because the build still carries one.
  - *A signing key left on the host is detected* (`internal/trust.SigningKeysNearby`,
    class `defend.weak.signing-key-on-host`). A key in `/etc/cau` beside the
    manifest it signed reduces the signed case to the unsigned one exactly, and
    it was invisible. It reports rather than refuses, since the file may be a
    decoy or a fixture and a security tool that will not start over a file it
    found is its own kind of outage.
  - *Overriding the pinned SIEM address is reported* (`defend.weak.siem-pin-overridden`).
    `--siem` and `$CAU_SIEM` still take precedence, deliberately — an operator
    moving their SIEM must not need a re-recorded baseline first — but that was
    the one remaining way to redirect the incident stream without the config
    digest changing, and it was silent.
  - *The other half of that redirect is covered too.* The CA bundle is baselined
    alongside the address, since swapping it for one you control sends the
    stream elsewhere with TLS verification still nominally on, and
    `--wazuh-insecure` now raises `defend.weak.siem-tls-unverified`.
  Weaknesses score 5 and are not live, so they corroborate and never confirm: a
  misconfiguration must not arm a response. They are reported once per state,
  like a tamper, so a long-running daemon does not repeat them every cycle.
  `docs/limitations.md` has been rewritten to say what is actually left, which
  is root being able to replace the binary and the key in it, a source build
  pinning no key, and drift recording *when* but not *who*.
- **Five fixes to the integrity path, from an independent review (cau-47,
  cau-b0).** Each was reproduced in the code before being changed:
  - *A redirected path defeated the feed check entirely.* `Guard.VerifyFile`
    validated the caller's path on disk but digested the path recorded in the
    baseline, so editing `feed =` or passing `--feed` left the baselined file
    untouched, its digest still matching, while the daemon loaded somebody
    else's. It now digests the file it is about to read and reports a path the
    baseline does not cover. A regression test fails on the old behaviour.
  - *A routine feed update left the host with no feed at all.* `cau feed update`
    never touched the baseline, so on a baselined host the new feed was refused
    as tampering — and because the refusal happens on the load path, after a
    restart there was no previous feed to fall back to. The update now
    re-records the feed's digest (`--manifest`, `--sign-key`,
    `--no-rebaseline`), and `Guard.Refresh` re-reads the baseline on each reload
    so a re-record lands without a restart, which the usage text already
    claimed. A signed baseline is never rewritten without its key, because
    saving a stale signature would turn a stale digest into a refusal to start;
    the command prints the exact re-record instead.
  - *A persistent tamper went silent after one alert.* An incident's id hashes
    its hosts, files, PIDs and peers, and a tamper signal has none of those, so
    the fingerprint was identical every time and the join's once-only memory
    swallowed every later raise for the life of the daemon. Tamper now raises on
    a change of reason and forgets a resource that verifies clean again, so a
    re-tamper is news.
  - *An emptied feed replaced a good one* on a host with no baseline to catch it
    by digest. `cau scan` had always refused a zero-indicator feed; the daemon
    now agrees with it.
  - *An unreadable feed was only a stderr line.* A digest that fails with EACCES
    now raises evidence, since not being able to verify something is not a clean
    bill of health.
- **The shipped unit can now actually do what the defaults say.** With
  `--netblock` on by default, `cau-defend.service` shipped without
  `CAP_NET_ADMIN` and with `RestrictAddressFamilies=AF_UNIX`, so nft and
  iptables could not reach the kernel over netlink and the blocker failed to arm
  on every start of the packaged service — a warning on every boot and a unit
  header that was untrue. It now grants exactly those two, and documents
  dropping both plus `netblock = false` for anyone who would rather the agent
  could not touch the firewall at all.
- **A pinned public key that cannot be used is now an error.**
  `resolveSelftestPubkey` returned "no key" for a `--pubkey`/`--selftest-pubkey`
  it could not read or parse, so `cau selftest --pubkey <corrupt file>` quietly
  downgraded to a digest-only check and `cau defend` started in the unsigned
  state while every log line still looked healthy. Deleting or corrupting one
  file was therefore enough to turn off the only check that resists an attacker
  who rewrites the content *and* rebaselines the manifest — and with schema-2
  pins, the signature is also what vouches for the SIEM address. Both commands
  now refuse to start (exit 3) and say which key and why. A key that was never
  asked for is still not a failure. `cau honesty` keeps reporting rather than
  failing, since describing the host's real state is that command's job. Found
  by cau-00's honesty subagent.
- New `internal/trust`: the configuration loader and the integrity guard, usable
  in all three states a host can be in — no baseline (nothing can be verified,
  and it says so once rather than silently answering "fine"), baseline only
  (catches a change nobody covered their tracks for), and baseline plus pinned
  key (resists a rewrite of the baseline itself). The honest limits of all of
  this, including what root can still do and why the signing key belongs off the
  host, are in `docs/limitations.md`.
- `cau-defend.service` shipped `RestrictAddressFamilies=AF_UNIX`, which would
  have made every forwarded delivery fail with `EPERM` with no hint why. The
  unit now documents the one-line widening the forwarder needs, next to the
  directive and in its header, along with how to supply the password through
  `EnvironmentFile` rather than argv.
- **Paid-feature shape is now final.** `docs/pricing.md` names the complete
  `cau-console` paid surface — fleet inventory and health, central policy
  distribution, cross-host incident timelines, multi-tenancy / RBAC / SSO /
  audit, the content lifecycle, the Threat Graph at Scale, and service
  levels — and spells out exactly what stays free (every detector, every
  on-host response, every direct-from-agent SIEM sink, `cau-mcp`, the
  evaluation harness, coverage matrix, rule linter and the signed update
  channel). Monetary values stay DRAFT until owner review.
- `tradecraft.bypass.*` — a new class family for the evasion primitives catalogued
  in [ArcticFox's detection-bypass doc](https://github.com/s-b-repo/arcticfox-c3/blob/main/docs/Detection-Bypasses.md):
  anonymous in-memory execution (`memfd_create` + `execveat`/`fexecve`), kernel
  `prctl(PR_SET_NAME)` process-name camouflage, `LD_PRELOAD`/`RTLD_NEXT` library
  shims, PAM-stack backdoors (`pam_exec.so`, `pam_unix.so` replacement), systemd
  unit hijacks (`systemctl edit --full`, `.service.d/override.conf`), self-delete
  of `/proc/self/exe`, GitHub README dead-drops with cache-busting, ICMP and DNS
  TXT covert channels, open-redirect heartbeat URLs with zero-width codepoints,
  and TLS domain fronting (SNI ≠ Host). New ATT&CK rows: T1001.003, T1071.004,
  T1090.004, T1095, T1102.002, T1556.003.
- `highly_sus_shellcode` rewritten: it fired on `msdia140.dll` and missed every
  Metasploit stub. New rules for the Windows netcat lineage and wrapped PEASS.
- `.onion` now weighs 1, since every Go binary with a network stack carries it.
- Static: `elf.tiny-loader` for hand-built ELF stubs.
- `cau-mcp` now runs the archive, CHM and tradecraft passes.

### Windows false positives

- Measured on 5,701 public Windows admin scripts: 1.03 % false positives, 15 of
  them MALICIOUS. `obfuscated_powershell` now needs execution and download on one
  line, and Chocolatey and Scoop bootstrap URLs are excused line by line: 0.63 %,
  4 MALICIOUS, for one heldout detection.

### Kernel guards

- The kill guard is self-contained and proven in QEMU: root cannot kill, stop or
  ptrace a protected process, an unprotected one still dies, and detaching lifts
  protection. `make vm-test` runs 54 scenarios.
- **Fixed:** with the file guard loaded, `enforce on` refused every file open, so
  logs, reads and the `enforce off` binary itself were locked out. The freeze now
  refuses only opens that load a program.

### Layered defence

- New `cau defend` chains every layer in one loop. `internal/correlate` joins
  process, file, persistence, kernel, canary and package findings into one incident
  per artefact, keeping flagged files across cycles so waiting does not beat it.
- `internal/watch` scans files as they land, through inotify on the places attacks
  arrive and persist, with `packaging/systemd/cau-defend.service` to run it.
- Automatic response needs live host state, two independent layers, or known-bad
  content. Argv text alone never acts.

### Fixed

- **`cau scan --interval` scanned nothing.** Process concealment overwrote argv,
  which Go's flag values alias, so `--dir` became NUL bytes on every cycle while
  the daemon reported success. Concealment still applies; arguments now survive it.

### Live defence

- **`cau defend` is self-contained.** Two extra layers close the "left running"
  gap: a **selftest** layer verifies the detection content on disk against the
  signed `integrity.json` baseline every `--selftest-interval` (default 15m), so
  someone gutting the signature DB or neutering a YARA rule while the daemon
  runs is caught as the T1562.001 move it is and raises a confirmed self-layer
  incident on its own; and a **feed** layer re-reads the abuse-intel feed from
  disk every `--feed-reload` (default 10m), so a `cau feed update` on the host
  lands without a restart. The canary manifest and the `cau-kernel` event log
  are now auto-discovered from standard paths (`/var/lib/cau/canary.json`,
  `/var/log/cau-kernel/events.jsonl`), so a plain `cau defend` wires every layer
  up by itself.
- **`cau defend` runs everything at once.** A file dropped while the package audit
  ran used to wait for it: 9.9 s to alert, 17.6 s from drop to a confirmed incident
  right after start. Each layer, scan worker and response is now its own goroutine,
  so a slow part delays only itself, and the 500 ms debounce is gone. Measured
  through the real binary at load 15 to 25, drop to confirmed is a median 34 ms
  idle and 176 ms during a 20,000-file sweep, 337 ms at worst, for a small script. A
  real binary is limited by scan time: 1.4 MB takes 0.3 s on a quiet host and 1.3 s
  at load 22, down from 3.7 s. The
  process table, the persistence audit, the package audit, canary checks, detectors
  within a file, script vectors and hashes all fan out as well. New files go ahead
  of a sweep, and one worker is reserved for them. `cau installed` went from 10.6 s
  to 1.9 s.
- A newly flagged file now wakes the process and persistence layers, so an entry no
  watch covers joins it at once rather than at the next `--interval`.
- **A panic is retried and raised.** A detector that panics runs once more, and is
  reported either way: a warning in every report, and a `file.detector-panic` alert
  under `cau defend`, which never confirms on its own. Other detectors are no longer
  lost to one panic: they run independently, and fusion weighs what they found. A
  daemon task that panics is retried at once and raises `defend.crash.<task>`.
- `cau defend` output is written one incident at a time, so concurrent incidents
  never interleave, and two incidents naming one file quarantine it once.
- `cau defend` no longer keeps a clean verdict on a file rewritten with the same
  size and a restored mtime: a file version now includes its inode and ctime, which
  its writer cannot set, and a file that changed within 20 ms of its scan is rescanned
  on the next event. This also makes `chmod +x` a new version, as documented.
- The file at a path and the bytes a process runs from it are now two verdicts. A
  process running a deleted binary kept losing its verdict to the persistence audit,
  which only has the path and found it missing.
- An incident is reported even if its response panics, with what the other actions
  did, and a hung `cau-kernel`, `nft` or `iptables` gives up after 30 s rather than
  holding the alert.
- A response that failed is tried again: a quarantine or block that failed raises its
  incident again after 5, 10 and 20 seconds, through the same gate. It used to be
  reported once and never tried again.
- A consumer that stops reading `cau defend`'s output no longer stops anything else.
  Reports are written on their own goroutine, the oldest are dropped past 4,096, and
  shutdown waits 2 seconds for it. Before, one stalled pipe held up every response,
  the SIEM forward and the exit.
- The memory of raised incidents rotates in two generations rather than being wiped
  when full, which raised every live incident again at once, and flagged files are
  capped at 65,536.
- `make vm-respond` proves the response on a real kernel as real root, in QEMU, with
  no root on the host: real stops, kills and quarantines, and what must be left alone.
- **Scanning is several times faster and uses far less memory, with identical
  findings.** `tradecraft` was 77 % of scan CPU, nearly all of it regexes proving they
  didn't match, so `internal/prefilter` reduces each expression to literals any match
  must contain and finds which are present in one pass of an automaton, and the rest
  never run. A mixed 10,410-file set took about 100 s rather than 529 s at higher load,
  and its full results were compared against a build without these changes: no
  difference in any result, finding class or verdict. The same filter covers `linuxpkg`
  script vectors and `heuristics` string patterns.
- A 60 MiB text file peaks at about 310 MB of heap rather than 855 MB, allocating 68 MB
  rather than 952 MB, and a 60 MiB list of hex numbers at 306 MB rather than about
  1.2 GB, allocating 129 MB rather than 2.3 GB: `stego` had reallocated a 16-rune
  window for every rune, `encchain` a buffer for every word, `heuristics` a string for
  every line, and `tradecraft` and `peeler` a string header for every number in a
  list. A 60 MiB run of base64 still peaks around 840 MB.
- A 60 MiB run of base64 peaks at 567 MB of heap rather than 642 MB, and a 60 MiB-scale
  run of hex numbers at 461 MB rather than 778 MB: every text decoder now sizes its
  output to its encoding's own expansion ratio and decodes in place instead of copying
  the text first. The worst of them was `ascii85`, which reserved four times the length
  of its input for a body that decodes to four fifths of it — 324 MB of buffer for the
  65 MB it decodes out of 81 MB of Adobe text, now 65 MB. No decode is refused earlier
  than it was, so no verdict moved: `make eval` still holds at 100 % recall and no
  false positives.
- Tradecraft expressions compile on first use, which takes start-up from 54 ms of CPU
  and 26 MB to 17 ms and 19 MB for every command. `cau defend` builds them before
  taking work, so the first file to land does not pay for it.
- `ScanDirectory` scans as it walks, so a large tree has results at once. Nested
  parallel work borrows idle CPUs rather than stacking goroutines, large files are
  hashed in parallel, and worker counts respect a CPU quota.
- `cau defend` gives a sweep half the workers, stops within 5 seconds of a scan that
  can't be interrupted, and passes the threat feed to the engine as `cau scan` does.
- `correlate.PlanFor` acts on less. Nothing under `/etc` is quarantined, however it
  was flagged, since a PAM stack or a cron table going missing locks an operator out.
  A process is stopped only on its own live or exact evidence, or when another layer
  points at it: sharing an interpreter outside the system paths used to let a live
  shell's confirmation stop an unrelated process with only argv text against it.
- `cau defend` quarantines a file only on that file's own verdict. A clean file moved
  to a running implant's path used to be taken for it, and the implant kept running.
- An old guard refusal no longer names a process unless its name still matches, so a
  reused PID isn't stopped for last week's log line. Refusals also kept being lost once
  the log passed 4 MiB, because the count of lines read stopped growing.
- A file written back to a quarantined path is raised and acted on again. Its
  fingerprint used to silence it.
- A sparse file can no longer hold a scan slot: past 1 GiB a file raises
  `file.too-large` instead of being read. A few such files used to stop the file layer
  and shutdown, and the watchdog kept reporting a healthy daemon.
- Files that arrive with no write and no close are seen: hard links, `O_TMPFILE`, and
  a writer that keeps its descriptor. Deletions are reported too, so a verdict on a
  file that has gone does not stay for ever. Reaching the directory limit at run time
  starts a sweep, and sweeps also run every five minutes, which is the only way the
  file layer works at all without inotify. Walks of new trees are bounded.
- `cau ps` finds network shells by resolving stdin and stdout to a real TCP
  connection, pipe relays, set-uid shells and the tradecraft vocabulary on argv.
- `cau ps --respond stop|kill` acts on confirmed processes only, and never on PID
  1, the responder or its ancestors. A deleted executable alone is not confirmed,
  because any program upgraded while running looks the same.
- `cau ps --kernel-events` correlates the `cau-kernel` guard's log with live
  processes, and `--block-exe` asks the kernel to refuse a confirmed implant's file,
  refusing system paths and interpreters.
- New `cau persist`: a read-only audit of Linux persistence, for a live host or a
  mounted disk.


### Added
- **`scripts/regex-audit.py`, a regex sweep for known bug shapes** (`make
  regex-audit`). 87 rules across Go, C and BPF, Python, shell and workflow files
  cover swallowed errors, memory handling, broken logic, bad code, filesystem races
  and injection. Rules run per line, across lines, per function ("opens a file and
  never closes it") and per loop ("a `break` that only leaves the `select`"). Each
  carries a sample of what it catches and what it must not, and `--self-test`
  checks them. Hits are candidates; `audit:ok` on a line marks it as read, and
  `scripts/regex-audit.baseline` records the rest, so the sweep reports only new
  code and exits 1 on a hit nobody has looked at.
- **The peeler reads every common base, rot and Caesar, and layers chain in any
  order.** New: bases 2, 8, 10, 36, 45, 58, 62, 85, 91 and 92, the base32 and base64
  variants, byte lists (`0x48,0x65`, `\x48\x65`, `%48%65`), every Caesar shift,
  rot5, rot18, rot47, atbash, reversal, UTF-16, and line-wrapped encodings, which
  is what `base64` writes by default and which used to be no layer at all. A
  substitution has to reveal something before it counts, because rotating text
  gives more text and depth is scored. One substitution is a finding by itself,
  since no packaging tool writes one, and scripts are recognised without a shebang.
  A blob carved out of a script is peeled too, but carving is not a layer: one
  base64 blob in a script is the same packaging as one base64 file.
  The default depth goes from 16 to 32 and the width from 4 to 6.
- **Peeling is parallel and layers work together.** All the decoders at a node run
  at once and rejoin in rank order, so a report does not depend on scheduling. One
  layer can open several branches, so a script holding three payloads is three
  chains, each through its own stack. A panic stops at the decoder that raised it.
  `WithParallelism(1)` is now actually serial. `Peeler.Start` runs a peel in the
  background and streams each layer as it is found. `cau peel` takes several files,
  with `--jobs` and `--stream`.
- **The self-scan SARIF is uploaded to code scanning.** The `selfscan` lane runs
  `cau scan --dir .` in SARIF and OCSF and hands `cau.sarif` to
  `github/codeql-action/upload-sarif@v3` (`security-events: write`), which is
  the CI recipe `docs/cli.md` documents but no workflow ever wired up. A rule or
  heuristic that starts firing on the tree is now a review item rather than an
  artifact nobody opens.
- **A `fuzz` lane and a `vendor/` consistency gate.** Every pull request runs
  `make fuzz FUZZTIME=30s`, a coverage-guided hunt over every `Fuzz*` target
  (the seed corpora already run as unit tests, so the lane buys mutation
  coverage, not re-runs), and the `lint` lane runs `go mod vendor` plus
  `git diff --exit-code -- vendor`, so a stale committed tree fails where it
  costs seconds instead of in the Debian and Arch builds that carry
  `GOPROXY=off`.
- **CI now proves the Debian source package builds.** `dpkg-buildpackage
  -us -uc -S` runs from a copy of the tree, so the "source + binary `.deb`"
  claim in `docs/packaging.md` is measured rather than aspirational. It is
  bounded (10 minutes, `set -eu`, so a broken source package fails the job
  rather than looking like a pass) and scoped to non-PR, non-tag runs: a tag
  build already proves it by building the real source package, and a PR is a
  preview of a merge. The copy carries only what a packager would publish —
  the tree's own build products, the nested `cau-kernel` repository and the
  local WIP paths (`scripts/lintworkflows/`, `docs/p.p`, `cau.sarif`,
  `cau.ocsf.json`) are excluded by the step and now by `.gitignore` too, so
  the proof is not spent on artifacts this repository refuses to publish.
  `.github/dependabot.yml` is new (weekly, grouped updates for the actions the
  workflows pin); the Go module ecosystem is deliberately absent because the
  `vendor/` tree is committed.
- **A security policy, a support policy and a machine-readable price list.**
  `SECURITY.md` states what is in scope (including the anti-tamper claims:
  anything that silently disables detection or makes `cau selftest` pass on
  tampered content), what is not (false positives and missed detections are
  issues, not vulnerabilities — report the sample's SHA-256, never the
  sample), the private reporting channels, the triage clock and 90-day
  coordinated disclosure. `SUPPORT.md` says which artifact is supported how:
  the engine and agents are MIT software supported publicly by issue at every
  scale, the console carries contractual tiers, and the tier tables are
  generated from `pricing.toml` rather than typed twice. `pricing.toml` is the
  checked-in source of truth for the commercial surface — per-managed-agent
  volume bands, tiers, term, the air-gapped renewal path, and a TCO model in
  which every row is labelled FACT or ASSUMPTION so no invented number reads
  as a measurement. `docs/pricing.md` renders it and states in its own header
  that the numbers are a draft under owner review. Both files record the split
  the licensing mechanics already enforce: detection and on-host prevention
  are free and unmetered; only the multi-agent management plane is billed.

### Changed
- **The CI pipeline is six parallel, named, time-bounded lanes** rather than one
  serial job: `lint` (15 min), `test` (45 min, `make test-race` over every
  package), `gates` (20 min: `make build build-mcp`, `make lint-rules`,
  `make coverage`, `make eval`), `selfscan` (20 min), `fuzz` (30 min) and
  `release` (30 min, on a `v*` tag, `needs` the other five). The five
  non-release lanes share the new composite action `.github/actions/cau-env`
  (Go pinned by `go.mod`, libyara 4.3+, pkg-config); the unneeded `yara` CLI is
  no longer installed. A per-ref `concurrency` group cancels a superseded
  pull-request run, a nightly `schedule` is the drift canary for CGO against a
  moving Go/libyara/glibc runner image, `workflow_dispatch` was added, and pull
  requests touching only Markdown, wiki, docs, completions, packaging, scripts
  or `debian/` get no runner time. `make ci` is unchanged and is still the
  local aggregate.
- **A release ships `cau-mcp` and signs everything it publishes.** The release
  job builds `cau` *and* `cau-mcp` (`cau-mcp` was the only artifact the release
  job never built), and the signed `SHA256SUMS` is generated after the integrity
  manifest and the pinned public key are staged, so both are covered by the
  signature instead of shipped unsigned.
- **The module path is `github.com/s-b-repo/cau`.** `go.mod` and all 74
  non-vendor `.go` files carried `github.com/cau-edr/cau`, which is not this
  repository: the published module, every `go get` recipe, every import block
  and the docs that quote them disagreed with the remote in `git remote -v`.
  The default build stamp is `0.1.0-dev`, not `0.4.0-dev` — the first tagged
  release is `v0.1.0` and a default that outranks it is a version lie, so
  `main.go` and `cmd/cau-mcp/main.go` now report the pre-release stamp and let
  the ldflags override supply the real version.
- **No file can stop `cau defend`.** A corrupted or planted public key, baseline,
  `cau.conf`, signature database, fuzzy database or rule file used to make it
  refuse to start or hang, and `StartLimitBurst=5` then made systemd give up, so
  one file left the host with no EDR. It now always starts, keeps detecting with
  what it still has, and raises a score-10 `defend.tamper.*` signal. A key or
  baseline it cannot check vouches for nothing, is never reported as verified, and
  is retried every selftest cycle, so a repair needs no restart. The key must now
  pass `CheckFile`, so a key other users can replace is not believed. These reads
  no longer block on a FIFO, including `cau selftest`, which runs as
  `ExecStartPre`, and an unreadable canary manifest now raises tamper. A mistake on
  the command line still stops it. `cau selftest` stays strict. If `cau.conf` is
  broken the daemon runs on built-in defaults, which act, so set `--report-only` on
  the command line rather than only in that file.
- **A key file can no longer hang or exhaust a run.** `--sign-key` on `selftest`,
  `bundle` and `feed update`, `--pubkey` on `selftest` and `update`, and
  `heldout --key-file` now share `safefs.ReadOperatorFile`. Each takes a regular
  file or a pipe, up to 64 KiB. A pipe gets two minutes for a private key or
  passphrase and five seconds for a public key, which `cau defend` reads at
  startup. A FIFO with no writer is an immediate error and a device is refused,
  where these could block
  forever or read `/dev/zero` until the host ran out of memory.
  `--sign-key <(pass show cau/key)` keeps working; `boot-scan` still takes regular
  files only.
- **The docs caught up with the changelog.** The README, man pages, wiki and
  `docs/` now cover every new command, the architecture page no longer calls
  `cau-mcp` planned or `cau defend` a separate product, `docs/detectors.md` and an
  ADS document the peeler, and the firmware page no longer says compressed sections
  are skipped. `cau --help` lists `cau peel <file>...` and `bundle sbom`.
- **The docs match the repository.** `docs/installation.md` no longer says no
  tag has been cut: it names `v0.1.0` (2026-11-02), where its artifacts are
  attached and where the maintainer checklist lives. `docs/README.md` and
  `README.md` cite the JSON schema as 1.10.0, and the README's table links
  `docs/mcp.md` and `docs/packaging.md`, which existed but were unreachable
  from the index. `docs/library.md`, `docs/output-formats.md` and `PLAN.md`
  drop the old module path and the stale `v0.4.0` example version.

### Fixed
- **`cau scan /bin` scanned nothing and reported clean.** `filepath.Walk` lstats
  its root, so a root that is a symlink comes back as a non-directory and the
  walk ends: `Files scanned: 0`, exit 0, on `/bin`, `/sbin` and `/lib` of every
  merged-`/usr` host. A directory the caller names is now resolved; links found
  during the walk still are not. The rules loader, `cau static` and the
  `selftest` digest had the same hole, and the digest's version meant a
  symlinked rules directory hashed as an empty tree and passed whatever it held.
  `selftest` now also binds symlinks inside the tree, which it used to skip
  while the rule loader followed them.
- **`cau ps` could not see past the first page of a socket table.**
  `/proc/<pid>/net/tcp` and `maps` are seq_files, which return about a page per
  read, and they were read once: 27 of 40 sockets on the development host. A
  reverse shell further down had no peer and did not count as one.
- **A crafted header could end a file's scan early, or the whole process.** Eight
  bounds checks in the Mach-O, CHM, UEFI and ELF parsers wrapped (`off+size`
  landing back inside the file, `base+stride` going negative), so the check
  passed and the slice panicked, abandoning every detector still to run on that
  file. They now subtract. The peeler's worker goroutines had no recover, and
  `ScanFile`'s only covers its own goroutine, so a decoder panic there would
  have ended the process and the daemon with it; it now marks the peel
  exhausted.
- **A file swapped mid-scan could hang or exhaust the scanner.** A stat followed
  by a read checks one file and reads another: a FIFO swapped in blocked a worker
  forever, a link to `/dev/zero` read until the host ran out of memory. Every
  read of an attacker-reachable path now goes through `internal/safefs`, which
  opens first, asks the descriptor, cannot block, and never returns a prefix.
  `cau quarantine`, which runs privileged, refuses a link at the open rather than
  after an lstat, so one swapped in can no longer pull `/etc/shadow` into the
  vault.
- **Quarantining concurrently lost files for good.** The daemon and the CLI share
  a vault, and index updates were an unlocked read-modify-write: 24 concurrent
  quarantines kept 4 entries. An entry is the only key to its blob and the
  original is deleted once stored, so the other 20 were unrecoverable. Index
  updates now hold a file lock.
- **File names could rewrite the text report.** A name carrying `\x1b[2K\r
  [CLEAN] harmless.txt\x1b[8m` erased its own line, printed a forged verdict and
  concealed the rest of the output; a newline forged a whole line. The text
  report and the CLI's other human output now escape control and bidi characters
  (`report.TermSafe`). JSON, SARIF and OCSF keep the exact bytes. An existing test
  named this attack but asserted only the invalid UTF-8 half of it.
- **Any web page could drive `cau-mcp --http`.** The server ignored `Origin`,
  which the MCP transport requires it to validate, so a page open in an analyst's
  browser could call `add_signature` on loopback, directly or through DNS
  rebinding. Browser origins other than loopback now get 403. The non-loopback
  warning also missed `[::]:port` and every concrete LAN address.
- **`yara_test_rule` could read past the sandbox.** Rule text from an MCP client
  reached a compiler with `include` enabled; it is disabled for inline text.
  `--root /` also contained nothing, because the prefix check became `//`.
- **`make fuzz` skipped five parsers.** `chm`, `uefi`, `archive` and `tradecraft`
  had targets it never ran and `linuxpkg` had none, which is how the wrapping
  checks above survived. Mach-O and the ELF dynamic section gain targets of their
  own.
- **A symlink could hide persistence from `cau persist`.** Links were skipped so a
  user's dotfile could not get `/etc/shadow` quoted into a root audit, but the
  loader follows them: making `/etc/ld.so.preload` a link took the audit from one
  detection to none. A link at an audited path is now judged by where it points,
  and its target is still never opened. Pointing into a world-writable or hidden
  location is a detection, and so is `ld.so.preload`, `sudoers`, `passwd`, `shadow`
  or `crontab` being a link at all. Pointing outside the system trees is an
  observation, since `/opt` installs and dotfile managers do that. All 100 links
  at audited paths on the development host stay quiet.
- **`cau update` accepted an older signed bundle.** A signature proves a bundle
  was released, not that it is current, so a compromised mirror could replay a
  year-old database and drop every detection added since. The installed manifest
  is now recorded as `<db>.manifest` and an older bundle is refused, as is an
  undated one replacing a dated one. `--allow-downgrade` backs out a bad release.
  The first install has nothing to compare against.
- **`cau defend` watched nothing through a symlinked root.** The `/bin` bug again,
  in newer code: the file watcher and the startup sweep skipped a root that was a
  symlink, with no error, so the watch was silently empty. `cau persist` and the
  ESP walk had the same call. Signature appends also reported success when the
  final flush failed, and `internal/ingest` cut the error chain.
- **`cau update --from` read an unverified bundle with no limit.** That directory is
  the air-gap path, so it can hold whatever was on the media, and it is read before
  the signature is checked: a FIFO hung the update and a huge file filled memory.
- **Workflow actions are pinned to commit hashes.** A tag can be moved, and these
  steps run with release credentials. Dependabot keeps the hashes current.
- **`scripts/lintworkflows` flagged every workflow.** It never recognised an indented
  list item, so two steps with a `run` key read as a duplicate: 35 false alarms.
- **`cau ps --respond` could signal a recycled PID.** Identity was comm and exe,
  and a reverse shell is usually `/usr/bin/bash`, so another bash that inherited
  the PID passed the check. The kernel's start time is now compared too.
- **Flags after a path were treated as files.** `cau scan /bin --no-yara` scanned
  a file called `--no-yara` and left YARA on. Every command now takes flags on
  either side of its arguments; `--` still ends them.
- **32-bit builds could panic on crafted files.** `debian/control` says
  `Architecture: any`, and on a 32-bit build a ten-digit `ar` size, an RPM string
  offset, an OLE FAT index, or an ELF version, hash-chain or module-signature field
  could go negative as an `int` and pass its bounds check. `scanner/static` tests
  also did not compile for 386. All of it now runs as real 386 binaries.
- The encoded-executable report line carried a double-encoded em dash, putting
  raw C1 control bytes in every such detection. `cau-kernel` no longer reads an
  unparseable taint value as a clean kernel, and `cau_guard` holds enough
  kretprobe instances that a burst of execs cannot pass the freeze unprobed.
  `heldout.Save` syncs before its rename, which its crash-safety comment already
  claimed. `canary plant` creates decoys with `O_EXCL`.
- **`package.yml` could never attach anything to a release.** The workflow set
  `permissions: contents: read` workflow-wide, while the `action-gh-release`
  steps that attach the `.deb`, the Kali `.deb` and the `.pkg.tar.zst` to a tag
  need `contents: write`, so each could only fail with a 403 and publish
  nothing; every job now carries `contents: write`.
- **`package.yml`'s `pull_request` allow list silently skipped work.** It omitted
  `main.go`, `scripts/package-smoke.sh` and every new top-level file, so a
  change there ran no packaging gate; the trigger is now a `paths-ignore` list.
  The full-depth checkout (`fetch-depth: 0`) lets `git describe` stamp the tag
  version into a package instead of a commit sha, and `workflow_dispatch` plus a
  bounded runtime per job make the three container legs re-runnable by hand.
- **`package.yml`'s install step smoke-tested nothing on arm64.** Both legs
  installed `./dist/cau_*_amd64.deb` by name, so on an arm64 runner the glob
  matched no file and `apt-get install` installed nothing — the smoke test then
  passed against whatever `cau` was already on the image, which is a green
  packaging gate over an untested package. The architecture is now read from
  `dpkg --print-architecture`, which is the one the builder produced (the cgo
  binding to libyara is built, not cross-compiled), so the file installed is
  the file that was built.

### SIEM sinks, intel intake and the boot chain

- **SIEM sink formats.** `cau scan --format` gained `ecs`, `cef`, `leef`, `gelf`,
  `syslog` (RFC 5424), `syslog-ecs`, `syslog-cef`, `syslog-leef` and `otlp`. All
  nine are profiles of the OCSF finding, so every format reports the same
  findings with the same uid. A hostile file name cannot forge a second event
  in the line formats, and the JSON formats carry it byte-exact.
- **Conformance fixtures.** One committed fixture per standard (RFC 5424, CEF,
  LEEF, GELF, ECS, OCSF, OTLP) is regenerated, compared and parsed back by an
  independent reader on every test run.
- **Collector forwarding.** `cau scan --sink-url` delivers a sink format over
  `udp://`, `tcp://`, `tls://` (RFC 6587 octet counting for syslog) or
  `https://` (OTLP `/v1/logs`, OpenSearch `_bulk` with `--sink-index`, GELF
  HTTP). Flags are validated before the scan; delivery is best-effort and never
  changes the exit code. `http://` needs `--sink-insecure`; redirects are not
  followed; the `Authorization` value comes from an environment variable.
- **TAXII 2.1 intake.** `cau intake --taxii <collection>` polls a collection
  with pagination, a persisted cursor (`--taxii-state`) and bounds on pages,
  objects and bytes. HTTPS only unless `--allow-http`; cross-host redirects
  are refused.
- **Intake provenance.** `--provenance <file>` records source, origin,
  retrieved-at and the source-stated confidence for every new signature.
- **Intake now skips withdrawn intel.** STIX indicators that are `revoked` or
  past `valid_until`, and MISP attributes with `to_ids: false`, are no longer
  turned into signatures. This changes what an existing feed yields.
- **Weekly intake workflow** (`.github/workflows/intake.yml`): reads the public
  feeds, gates the candidates on the evaluation corpus, publishes them as an
  artifact and fails when a feed parses to nothing. It never commits.
- **`cau boot-scan`** (new command, `internal/bootscan`): a read-only scan of
  the boot chain. Disks: MBR, GPT primary and backup with both CRC32s,
  partition boot sectors, a ransom note in the boot area. EFI System
  Partition: every EFI binary with digest, subsystem and signature presence.
  Firmware variables: Secure Boot and setup mode, boot entries, dbx size and a
  comparison against a reference dbx. Inventory: WPBT, PCI option ROMs, ESRT.
  A test fails the build if the package ever gains a write.
- **SBOM.** `cau bundle sbom [--binary <path>]` writes a reproducible CycloneDX
  1.5 bill of materials from the build information embedded in the binary; the
  release job publishes one per binary under the signed `SHA256SUMS`.
- **Source gates.** `source_gates_test.go` fails the build if the engine gains
  an injection primitive (ptrace, `process_vm_writev`, module loading,
  `memfd_create`, raw `bpf`), if anything under `scanner/` or `internal/peeler/`
  starts a process, opens a socket or writes outside two allowlisted
  signature-database appends, or if a new file imports `os/exec` without being
  listed with its reason.
- **Hostile file names, every format.** One test renders a file name built to
  break each format through all thirteen `--format` values.
- **Docs checked against the CLI.** `cmd_docs_test.go` fails when a `cau`
  example in the README, `docs/` or the wiki names a command or a flag the CLI
  does not define. Its first run found and fixed one stale example
  (`cau cluster --dir`).
- **`cau honesty`** (new command): one document of what is covered, what was
  measured and whether the detection content is intact, with a state per
  section, a list of what it does not claim, and no overall score.
- **`cau firmware` now sees real images.** The firmware-volume walk treated a
  pad file (all-0xFF name, placed first by edk2 in every volume with an
  extended header) as free space and stopped, so the inventory was empty on
  stock OVMF images. It now steps over the pad file.
- **`cau firmware` opens compressed volumes and runs rules.** An in-tree,
  bounded LZMA decoder opens the compressed sections modern images keep their
  driver volumes in, nested volumes are walked, and every module's executable
  body goes through the YARA rules (`uefi.module-rule-match`; `--rules`,
  `--no-yara`). On the OVMF images Debian ships, the eight code images went
  from 0-1 to 91-156 inventoried modules, and no rule fired on 1,079 module
  bodies across all eleven.
- **`cau hwid`** (new command, `internal/hwanchor`): a read-only snapshot of the
  hardware identity (DMI, NIC addresses, TPM PCRs, entropy source) with a
  state per field, a list of what could not be verified, `--record` / `--check`
  against a baseline and `--redact` for sharing.
- **Opt-in periodic update.** `packaging/systemd/cau-update.service` and
  `cau-update.timer` run `cau verify-self` then `cau update` weekly, sandboxed
  and unprivileged. Nothing enables them; the unit refuses to run until the
  release URL and public key are configured.
- **RPM packaging** (`packaging/rpm/cau.spec`): offline build from the release
  tarball, same install targets as the Debian and Arch packages. Built locally
  with `rpmbuild --nodeps`; not yet built on an RPM distribution.
- **Reproducible-build lane.** CI builds the same checkout in two directories
  and fails if `cau` or `cau-mcp` differ; releases depend on it.
- **Intake keeps galaxy tags.** MISP galaxy-cluster tags and the Malpedia
  family a feed attaches are recorded in the intake provenance file.
- **Docs test widened.** Man pages, inline code spans, completion scripts and
  every `--help` text are now checked against the flags the code defines. It
  found and fixed 38 mismatches (bash and fish completions offering flags that
  `hash`, `cluster`, `rules`, `coverage`, `peel`, `firmware`, `add-hash` and
  `add-fuzzy` reject; `-no-heur` in the man page).
- **Strict rule lint.** `make lint-rules` fails on warnings as well as errors.
- **`--format stix`.** `cau scan` can write its findings as one STIX 2.1
  bundle; `cau intake --format stix` reads it back.
- **Intake takes only malicious STIX indicators.** An indicator whose
  `indicator_types` say `benign`, or do not include `malicious-activity` or
  `compromised`, is no longer turned into a signature. Untyped indicators are
  taken as before.
- **Daemon forwarding seam.** `collector.NewSender` lets the resident agent's
  queue deliver any SIEM sink format; no `cau defend` flag uses it yet.
- **OpenSearch `_bulk` results are read per document.** `--sink-url` now
  reports how many documents were indexed instead of treating a chunk as all
  or nothing.
- **`cau boot-scan --record / --check`.** A baseline of the boot chain, with
  optional Ed25519 signing, and typed differences: only security-relevant
  changes fail the check. All of boot-scan's file reads now go through the
  bounded, non-blocking reader, so a named pipe can no longer hang it.
- **Hybrid post-quantum signatures.** Update bundles and `SHA256SUMS` can be
  signed with Ed25519 + ML-DSA-65 (`cau bundle keygen --hybrid`); a hybrid
  verifier requires both. Ed25519-only keys and releases behave as before.
  Needs a binary built with Go 1.27 or later; CI is still on 1.24, so releases
  remain Ed25519-only for now.
- `cau update` and `cau verify-self` now print which signatures were checked.
- **VBA stomping** (T1564.007): the OLE pass parses the VBA `dir` stream and
  reports modules whose compiled p-code and source disagree
  (`ole.vba.stomp.source-missing`, `source-blank`, `mismatch`). Weighted so
  that structure alone does not cross the threshold: only six VBA-bearing
  documents were available to measure on.
- **Peeler: zip as a layer, depth as a signal.** The obfuscation-chain peeler
  opens zip archives through its own bounded reader (nothing written to disk,
  encrypted members skipped and counted, bomb caps shared with the rest of
  the walk), scores chains four or more layers deep (`peel.deep-chain`,
  measured at 0 hits on 131,253 benign files), cancels speculative branches
  when a budget is nearly spent, and enforces its task-graph bounds as
  checked invariants. xz is recognised and reported as opaque, not opened.
  `cau peel` exits 1 on the new `deep-chain` outcome.
- **ELF content classes.** The static pass now reads what a Linux binary
  carries: raw syscall stubs in a dynamically linked image for calls it does
  not import (`content.direct-syscalls`), an embedded SSH key next to an
  `authorized_keys` path, an `sshd_config` directive set to yes, a crontab
  line, a systemd unit body, several autostart mechanisms at once. A location
  string alone is never enough, and a new `Persistence` category is capped so
  content alone cannot cross the threshold. Measured on 11,519 system ELF
  files: no new detection.
- **MCP surface.** `cau-mcp` exposes six more read-only analyses as tools
  (`honesty_index`, `eval_report`, `peel_file`, `firmware_image`, `boot_scan`,
  `hardware_identity`), a `frameworks` view on `mitre_coverage`, the
  `cau://honesty` resource and a `boot_chain_review` prompt, all behind the
  same path sandbox and bounding. New `cau-mcp` flags `--expect`, `--eval`,
  `--manifest`, `--pubkey`. Nothing that acts on the host is exposed.
- **Macro-enabled Office documents.** The archive pass recognises
  `.docm`/`.xlsm`/`.pptm`, opens the embedded `vbaProject.bin` and runs the
  full OLE/VBA analysis over it (classes prefixed `archive.ooxml.`, with the
  member in `via`), and reports remote-template injection
  (`archive.ooxml.remote-template`, T1221). JSON schema 1.13.0 adds
  `archive.vba_member`, `archive.embedded_vba` and `via` on archive findings.
- **`cau scan --provenance`.** Every scanned file can carry its package owner
  and whether its content matches what the package shipped (dpkg and pacman;
  usr-merge, diversions and conffiles handled). A package-owned executable
  that no longer matches is reported as the unscored observation
  `provenance.modified-system-binary` (T1554). Carried in every output
  format. Off by default: the database load costs a few seconds and ~70 MB.
- **Nightly fuzzing budget.** The scheduled CI run now fuzzes each target for
  4 minutes instead of 30 seconds; pushes and pull requests keep the 30-second
  smoke hunt. `make fuzz` gained the two boot-scan targets.

## 0.1.0 - 2026-11-02

First tagged release: the detection engine, the evaluation harness and the
packaging for Debian, Kali Linux and Arch Linux all ship as one version. Every
claim on this page is covered by a test, a measured baseline or a CI gate.

### Notable

- **Packaging that is proven, not claimed.** `dpkg-buildpackage` and `makepkg`
  both build from this repository (the vendored Go module tree is committed, so
  the Debian buildds and the AUR builder need no module-proxy network access).
  `.github/workflows/package.yml` then installs each package into a clean
  Debian trixie, Kali rolling and Arch Linux container and runs
  `scripts/package-smoke.sh`, which asserts the verdicts rather than only the
  exit codes: the malicious smoke sample is caught with zero flags, the benign
  one stays clean, man pages, completions and content are installed, and
  `cau selftest` fails closed. A `.deb`, a Kali `.deb` and a
  `.pkg.tar.zst` are attached to every `v*` release; `scripts/apt-repo.sh`
  builds a signed apt repository from them (see `docs/packaging.md`).
- **The detector list and thresholds are one story.** The engine's detectors,
  thresholds, report formats and content are identical across `cau scan`,
  `cau-mcp` and the packages: all three install through the same Makefile
  target, and the version stamped into a binary is derived from the tag, not
  from the build directory (which is also why the builds are `-trimpath`
  reproducible).
- **`cau selftest` refuses to trust unrecorded content.** With no recorded
  manifest it fails closed (exit 3) instead of reporting success on content
  nobody measured. The release pipeline records a signed manifest.


### Fixed
- **`scripts/clean-manifest.sh` was not executable**, although the Makefile
  invokes it as a command (`make eval-specificity` failed with "Permission
  denied" on a fresh clone). It now carries the executable bit it always had;
  the other scripts are only `source`d and so deliberately do not.
- **Unbounded input read in `cau peel` and `cau intake`** (memory-exhaustion
  DoS). Both read the input file with `os.ReadFile`, so a multi-gigabyte file,
  `/dev/zero`, or a FIFO could exhaust memory (reproduced: a 3 GiB file OOM-killed
  the process). Reads are now capped at 256 MiB via a bounded reader
  (`readFileCapped` / `readStdinCapped`) and refused with a clear error above
  that — found in an adversarial audit. New coverage-guided fuzzers
  (`FuzzParse` for the intake and SHA256SUMS parsers, `FuzzVerify` /
  `FuzzVerifySignature` for the fail-closed Ed25519 verifiers) ran millions of
  mutations with no panic and no accepted forgery, and are wired into
  `make fuzz`.
- **Two YARA rules were case-sensitive** where the rest carry `nocase`, so a
  case-folded sample evaded them: the wannacry rule's indicator strings and
  the generic-ransomware rule's extension strings (`.locked`, `.encrypted`,
  `.crypt`; its ransom-note strings were already `nocase`, and the note
  co-requirement keeps false positives down). Both surfaced by the
  detection-robustness harness and closed with `nocase`; the eval gate
  confirms unchanged recall and zero new false positives.
- **ELF parser out-of-bounds read (panic on hostile input).** A relocatable
  object whose `.symtab` declared a sub-minimum `sh_entsize` let the per-entry
  guard pass while the parser read a fixed-size `Elf64_Sym`, panicking on a
  table placed at end-of-file. `parseSymbols` now floors the stride to the
  struct size, exactly as `parseDynamic` already did. Regression test:
  `TestParseELFSymtabTinyEntsize`.
- **Address-range overflow could hide content from the scanner.** PE
  `sectionIndexForRVA` and ELF `vaToOffset` / `segmentIndexForVA` tested
  `addr < base+size`, which wraps when a crafted section/segment range
  overflows; a legitimate RVA/VA in such a range resolved to "not mapped" and
  the imports/strings/entry there were silently skipped. Rewritten as the
  non-wrapping `addr-base < size`.
- **32-bit builds: file-controlled offsets could become negative indices.**
  `rvaToOffset`, `parseDebug` (CodeView) and `gnuHashSymbolCount` now use
  width-safe comparisons and bound the symbol offset, so a high offset is
  rejected rather than indexing a slice negatively on `GOARCH=386`/`arm`.
- Coverage-guided fuzz harness for every untrusted-input entry point
  (`FuzzParseELF`, `FuzzParsePE`, `FuzzAnalyze`, stego `FuzzScan`,
  `FuzzScanHeuristicsData`; `make fuzz`). Each ran millions of mutations with
  no crash after the fixes above; the seed corpora run as unit tests in CI.
- Detection-robustness harness (`scanner/robustness_test.go`): measures the
  benign-transform envelope (case, UTF-16 widening, NUL-infixing, junk
  padding, base64) each string/import detector survives on synthetic
  fixtures, locks in the true positives, and fails if a bundled rule becomes
  brittle. It found the wannacry case-sensitivity gap above. Companion
  harnesses cover the other two content detectors: the structural pass
  (`scanner/static`, a dropper profile stays detected when benign data is
  appended) and the stego pass (`scanner/stego`, an invisible-codepoint dead
  drop stays detected when wrapped in text or re-encoded as UTF-16). The YARA
  harness covers the wannacry, mimikatz, lokibot, generic-ransomware and
  obfuscated-powershell rules (every string-based bundled rule);
  it found both case-sensitivity gaps above.
- Per-file panic isolation in `Engine.ScanFile`: a panic in any detector
  degrades to a per-file error result instead of crashing the whole scan, so
  one hostile file can never drop the rest of a directory batch. Test:
  `TestEngineHostileFileDoesNotBreakBatch`.
- `cau scan --output`, `cau coverage --output` and `cau rules --output` now
  check the file's close error (a `defer fh.Close()` hid a failed flush on a
  written report); `coverage.WriteText` and `FuzzyDB.Add` no longer swallow
  write and TLSH-parse errors.

### Added
- **`cau firmware` — UEFI firmware scan** (`scanner/uefi`): parses a UEFI image's
  Firmware Volumes and FFS files/sections and reports a module inventory (GUID,
  type, UI name, has-PE), FV header checksum integrity, and implant-blocklist
  matches. Deliberately conservative — ships no implant truth set — so only
  `uefi.volume-checksum-invalid` (a tampered/hand-built FV header) and
  `uefi.known-implant-guid` (an operator `--implants` blocklist match) score;
  everything else is inventory. Module bodies are not disassembled and
  compressed/GUIDed sections are not decompressed. `--format text|json`,
  `--threshold`, `--implants`. Adds ATT&CK T1542.001 (System Firmware). A
  standalone command, not part of the per-file `cau scan`.
- **CHM detector** (`scanner/chm`): reads Compiled HTML Help (ITSS) files for
  embedded payloads a help file has no reason to carry — a lone embedded
  executable (`chm.embedded-executable`, crosses on its own), multiple
  executables, an embedded `.lnk`, or a dangerous script (`.hta`/`.vbs`/`.ps1`/
  `.bat`/`.cmd`/`.wsf`, deliberately not plain `.js`). Walks the uncompressed
  ITSF/ITSP/PMGL directory only; the LZX content section is recorded "present but
  not inspected" rather than guessed. New flags `--no-chm` / `--chm-threshold`,
  per-file JSON `chm` object and summary `chm_detections` / `chm_threshold`,
  text/OCSF surfaces and `--fail-on` counting. T1204.002 / T1059 (already-covered
  techniques, so coverage stays at 58).
- **Archive detector** (`scanner/archive`): bounded, write-free ZIP/TAR/gzip
  (and `tar.gz` nesting) container-hygiene analysis — decompression bombs (ratio
  + absolute caps), Zip-Slip/path-traversal members, double-extension lures
  (`invoice.pdf.exe`), disguised single-executable payloads, and encrypted or
  nested members. Never writes to disk or executes a member; every read is
  bounded. New flags `--no-archive` / `--archive-threshold`, per-file JSON
  `archive` object and summary `archive_detections` / `archive_threshold`,
  text/SARIF/OCSF surfaces and `--fail-on` counting. In the coverage matrix as the
  `archive` source (T1036 / T1204.002 / T1027 on existing rows).
- **`cau installed` — installed-package audit** (`internal/linuxpkg` reuse): audits
  the maintainer/install scripts of already-installed packages in place from dpkg
  (`/var/lib/dpkg/info`) and pacman (`/var/lib/pacman/local`) metadata — offline,
  read-only — flagging the same tradecraft as `cau scan` and any abuse-intel
  indicator reference. RPM is reported as a gap. `--format`, `--threshold`,
  `--feed`.
- **`cau feed` — abuse-intel feed** (`internal/intel`): a hybrid offline feed of
  known-bad IPs/CIDRs/domains/URLs/hashes matched by `cau scan` (`--feed`),
  `cau installed` and `cau ps`. Subcommands `list` / `check` / `update`; `update`
  is the only networked action and only with an explicit `--url` (otherwise a
  plain offline file, `--from`/`--replace`).
- **Report-JSON for Mach-O and ELF deep-resolution**: the static object now emits
  `is_macho` and a `macho` object (`magic`, `byte_order`, `fat`, `arches[]` with
  cpu/filetype/flags/signed/encrypted/entry_segment/import_count/import_hash/dylibs),
  and the `elf` object gains `telfhash`, `telfhash_note` and `syscall_stubs`.
- **Linux software-package detector** (`scanner/linuxpkg`): a bounded,
  stdlib-only, detection-only pass that scores the root-run install-time scripts
  in `.deb` (ar → `control.tar` maintainer scripts), `.rpm` (header scriptlets),
  Arch `.pkg.tar` + `PKGBUILD`, Flatpak manifests + bundles, AppImage type-2,
  Docker/OCI `docker save` tarballs, Snap packages, generic `.zip`/`.tar`
  installers, executable configs (`.desktop`/XDG/systemd/shell-rc) and APT/nala
  sources. It scores supply-chain tradecraft (curl-into-shell, reverse/bind
  shell, decode-and-exec, cryptominer, SSH-key backdoor, sudoers NOPASSWD,
  dropper, disable-defenses, persistence, sandbox escape; T1195.002 and family),
  default threshold 8, SUSPICIOUS-tier only, wired into the engine, fusion,
  coverage matrix and every reporter. New flags `--no-pkg` / `--pkg-threshold`
  (also `--no-pkg` on `cau-mcp`); JSON per-file `linuxpkg` object and summary
  `linuxpkg_detections` / `linuxpkg_threshold`. xz/zstd-packed members and
  AppImage/Snap SquashFS are recorded "present but not inspected", never guessed.
- **`cau ps` — live process scan** (`internal/procscan`): a read-only,
  `/proc`-only point-in-time scan of the running process table. It never injects,
  ptraces, or signals a process, and flags what a file scan structurally misses —
  fileless / RAM-only execution (memfd, deleted binary, `/dev/shm`; T1620), name
  masquerading / PID hijacking (T1036.004/005), library-injection hooks
  (world-writable/deleted `.so`, suspicious `LD_PRELOAD`; T1574.006), reverse-shell
  command lines, and ptraced processes (T1055.008). Flags `--format text|json`,
  `--threshold`; exit 0 clean / 1 flagged / 4 usage.
- **Mach-O static support** (`scanner/static/macho.go`): own bounds-checked
  parser for thin and universal/fat images (32/64-bit, both byte orders) —
  segments/sections, dylibs and a dylib-set import hash, `LC_RPATH`,
  `LC_MAIN`/`LC_UNIXTHREAD` entry, `LC_CODE_SIGNATURE` (presence, unverified) and
  `LC_ENCRYPTION_INFO` (cryptid). New `macho.*` anomaly classes (RWX/high-entropy
  segments, writable-executable section, entry outside/non-exec segment,
  executable stack, encrypted/packed region, insecure rpath/dylib path, unsigned
  or unverified signature, overlay), all in the static class catalog.
- **ELF deep-resolution** (`scanner/static/elf_reloc.go`): `.init_array`/
  `.preinit_array` constructor pointers are resolved through the relocations and
  a target outside executable code flags `dynamic.init-array-outside-code`;
  symbol versions are read from `.gnu.version_r`/`_d` (`dynamic.symbol-versions`);
  a raw-syscall libc interposer flags `dynamic.preload-interposer-syscall`; and
  real **telfhash** (TLSH over the Trend Micro filtered symbol set) is computed,
  with an honest note below TLSH's 50-byte floor.
- **Hybrid fusion — attack-path chaining** (`scanner/fusion/chain.go`): on top of
  the independent weighted sum, `FuseChained` (now the engine default) adds
  bounded, capped conditional chains that fire only on a conjunction of two
  distinct counted sources — `packed-and-injects`, `document-dropper`,
  `peel-revealed`. Chaining only ever adds (the lattice stays monotone), is capped
  at 0.75, never resurrects below-floor evidence, and never downgrades a
  definitive hit. The flat `Fuse` is unchanged for library callers.
- **Process concealment & anti-hook self-protection** (`internal/harden`): the
  resident daemon rewrites its own `comm` (always) and command line (best-effort)
  to a neutral random `[a-z0-9]{6,12}` name so malware hunting a defender by name
  (`pgrep`/`pkill`, `/proc/<pid>/comm`) does not find it, strips loader-hijack
  environment variables (`LD_PRELOAD`/`LD_AUDIT`/`LD_LIBRARY_PATH`/`GCONV_PATH`),
  and reports an attached tracer. Best-effort and defensive — it does **not**
  resist `SIGKILL` or a kernel-level kill (that is the resident sensor's job); a
  no-op off Linux. The banner logs the real→random name once.
- **`cau heldout` — held-out recall corpus** (`internal/heldout`): an encrypted
  (AES-256-GCM, PBKDF2) hash+intel database for a recall corpus the detectors were
  not authored from. Subcommands `init`/`pull`/`add`/`remove`/`list`/`manifest`;
  `pull` ingests the MalwareBazaar CSV export incrementally (resumable download,
  batched checkpoints, skip-present). Key from `--key-file` / `$CAU_HELDOUT_KEY`.
  Sample bytes are fetched by `scripts/fetch-heldout.sh`, never committed.
- **Near-miss eval metric**: `cau eval report` gains a `near_miss` section per
  scored detector (threshold, benign-scored count, near-threshold band, minimum
  margin, histogram) so a benign corpus that is *almost* crossing a threshold is
  visible before it becomes a false positive.
- **Signed releases + self-verification** (`internal/release`, `cau verify-self`,
  `cau bundle`, and a signing GitHub Actions release job). Each tagged release is
  signed on GitHub's workers with an Ed25519 CI secret: `cau bundle update`
  produces the signed signature-DB bundle, `cau bundle checksums` a signed
  `SHA256SUMS`, and the job **self-verifies the built binary before publishing**
  — a release that cannot verify itself never ships. `cau verify-self` lets the
  running binary reference itself: it computes its own SHA-256 and checks it
  against the signed `SHA256SUMS` fetched over HTTPS (`--url`) or read offline
  (`--from`), verifying the signature before the hash so a MITM cannot substitute
  a matching digest. (An out-of-band ICMP/QUIC "echo-lane" fetch stays a future
  proprietary transport; the signed-manifest-over-HTTPS path is the secure
  in-engine way today.)
- **GitHub wiki** (`wiki/` + `.github/workflows/wiki.yml`): task-oriented pages
  (install, scanning+prevention, running as a service, updates+self-verification,
  anti-tamper, CLI reference) synced to the project wiki on change.
- **Detection-content self-check / anti-tamper** (`cau selftest`,
  `internal/selftest`): digests the signature database, YARA rules and fuzzy
  database and compares them against a recorded baseline, so an attacker gutting
  signatures or neutering a rule (ATT&CK T1562.001, Impair Defenses) is caught
  rather than silently disabling the scanner. `--record` writes the baseline;
  verification exits 1 and names each drifted resource. A **signed** baseline
  (`--sign-key` / `--pubkey` / `$CAU_SELFTEST_PUBKEY`, Ed25519) is
  tamper-resistant: rewriting the content *and* the manifest still fails because
  the signature can't be forged. The systemd units run it as an `ExecStartPre`
  before each scheduled scan.
- **Automated background scanning** (`cau scan --interval <dur>`, plus systemd
  units in `packaging/systemd/`): a scheduled/resident scan daemon that re-scans
  on a fixed interval until `SIGINT`/`SIGTERM`, writing the report each cycle (a
  finding never stops the daemon; it exits 0 on a clean shutdown). It is portable
  — register it as a systemd service (`cau-daemon.service`), a timer-driven
  one-shot (`cau-scan.service` + `cau-scan.timer`), a container entrypoint, or a
  Windows/`launchd` service. This is a *scheduled* scanner; real-time
  kernel-level file monitoring remains the resident sensor's job.
- **Daemon crash & hang auto-recovery** (`cau scan --interval`). A long-lived
  scanner is a target, so the daemon now supervises itself: every scan cycle
  runs behind a panic barrier (`runCycle`) — a panic in a detector, report
  writing, or quarantine is caught, logged with its stack, counted, and the
  daemon continues to the next cycle instead of dying. Under a `Type=notify`
  systemd unit it speaks the sd_notify protocol (new dependency-free
  `internal/sdnotify`): `READY=1` on start, a `STATUS=` line per cycle, and a
  `WATCHDOG=1` keep-alive on its own cadence (half `WatchdogSec`, independent of
  the scan interval) — so a true hang, deadlock, OOM kill, or hard crash stops
  the pings and systemd restarts the process, with `StartLimitBurst` capping a
  crash-loop. All of it is a silent no-op with no `NOTIFY_SOCKET`, so a
  hand-run or plain-container daemon still gets cycle-level recovery.
- **Daemon process self-protection** (new `internal/harden`, Linux). On startup
  the scan daemon makes its process **non-dumpable** (`PR_SET_DUMPABLE=0`) — the
  kernel then refuses `ptrace`/`/proc/<pid>/mem` from a non-owner and emits no
  core dump, closing the cheapest paths to reading its in-memory state (the
  pinned trust anchor, the loaded signatures) — and sets **`no_new_privs`** so a
  coerced `exec` cannot escalate. It also logs the running binary's own SHA-256
  for comparison against the signed release (`cau verify-self`). Best-effort and
  fail-open: a host that denies a step is reported, never fatal, because
  detection must keep running. Stdlib-only (raw `prctl`), so the default build
  stays dependency-free.
- **Hardened systemd units.** `cau-daemon.service` / `cau-scan.service` now run
  as an unprivileged `cau` user holding only `CAP_DAC_READ_SEARCH` (read any
  file, no root), under a full sandbox: `ProtectProc=invisible` + `ProcSubset=pid`
  (other users cannot see or inspect the process), `ProtectSystem=strict`,
  `PrivateDevices`, `RestrictAddressFamilies`, `SystemCallFilter=@system-service`,
  `LockPersonality`, `UMask=0077`, systemd-managed `StateDirectory`/`LogsDirectory`.
  The daemon unit adds `Type=notify` + `WatchdogSec=60s` + `Restart=always` for
  the recovery above.
- **Scan-time prevention** (`cau scan --quarantine`): auto-detect *and* block in
  one pass — after scanning, flagged files are moved into the integrity-sealed
  vault, with the driving evidence recorded as the threat label. Explicit and
  off by default (the move is destructive). `--quarantine-level` chooses the bar:
  `malicious` (the default) blocks only a hard hash/YARA hit, while `suspicious`
  **also** blocks files the fusion lattice places at the SUSPICIOUS tier — the
  fused, multi-indicator score where each indicator contributes at its own
  weighted level and the sum crosses the threshold, with or without any single
  detector crossing on its own (this is the score-based auto-block, and the
  recorded label names the score and the agreeing indicators). `--quarantine-store`
  sets the vault. On-host prevention is free, in line with the licensing model
  (only multi-agent management is paid).
- **Known-abused code-signing certificate blocklist** (`cau scan --signers`,
  `static.SignerBlocklist`): the static pass now extracts each Authenticode
  certificate's SHA-1 and SHA-256 thumbprint and matches it — or its
  serial+issuer — against an operator-supplied blocklist (lolcerts), emitting the
  `authenticode.known-abused-signer` anomaly (weight 9, T1553.002). A valid
  signature from a stolen or abused key is the ground truth behind the "Certs
  Are Useless" thesis, and this flags it. The blocklist is a JSON array or a
  `thumbprint|issuer|reason` line file (stdlib only; `$CAU_SIGNERS` also sets
  it); converting the lolcerts YAML feed into that file is an ops step.
- **Unified Kill Chain binding** (`cau coverage --frameworks`,
  `internal/frameworks`): maps each covered ATT&CK technique through its tactic
  onto the 18-phase Unified Kill Chain (Paul Pols / Fox-IT) and prints the
  sequencing view grouped by stage, with empty phases named as honest gaps — so
  mapping does not hinge on a single registry. The binding type also carries
  MISP-cluster and Malpedia-family fields, left for an intel feed to populate
  because they tag a sample, not a technique. Scan report findings also carry a
  `frameworks` array on the `fusion` object (ATT&CK id + UKC phase/stage per
  technique) — JSON report schema **1.10.0** — so a consumer can pick its scheme.
- **Signed update channel** (`cau update`, `internal/updater`): installs a
  signature-database bundle fail-closed. The bundle is three files —
  `hashes.txt`, `manifest.json`, and a detached `manifest.json.sig` (one Ed25519
  signature over the manifest, which carries the payload's SHA-256). Nothing on
  disk changes unless the signature verifies against the trusted key, the payload
  digest matches the signed manifest, and the bundle's `min_engine_version` is
  satisfied; a success replaces the database atomically and keeps `<db>.bak` for
  rollback. Read from `--from <dir>` or an explicit `--url` fetch (never
  automatic); `--dry-run` verifies only. The trusted key comes from `--pubkey`,
  `$CAU_UPDATE_PUBKEY`, or the source-pinned key — with none configured, update
  refuses to install anything. Release-side keypair/signing and the CI publish
  step are tracked as ops follow-ons in PLAN.md.
- **Threat-intel intake** (`cau intake`, `internal/intake`): parsers that feed
  the hash signature database from machine-readable feeds instead of hand-typed
  entries — STIX 2.1 bundles (indicator `file:hashes` patterns), MISP event JSON
  (md5/sha1/sha256 attributes, including `filename|hash` composites),
  MalwareBazaar query/dump JSON and the abuse.ch CSV, and the LOLDrivers catalog
  (known-malicious driver hashes). Each normalizes to validated signatures,
  dedupes against the live database (an existing hash is never re-labelled), and
  appends in the database's own `TYPE|hash|name` format. Input from a file or
  stdin, or an explicit `--url` fetch (bounded, never automatic); `--dry-run` and
  `--output` for review. Fixture tests per format. The TAXII polling client and
  scheduled sync remain follow-ons in PLAN.md.
- **Obfuscation-chain peeler** (`cau peel`, `internal/peeler`): the first
  increment of NOVEL-012 — a bounded, concurrent tree walk that removes
  reversible layers (base64/base32/hex, gzip/zlib/flate/bzip2; decode only,
  never execute) under a single global per-sample budget wall shared across
  every branch, so adding layers costs latency, not spend. Chain *depth* is the
  signal; `peel-exhausted` is a first-class, scored outcome, never a silent
  clean. A revealed payload is a finding only at chain depth >= 2 (a single
  ordinary layer stays `scanner/encchain`'s job), which is why it measured
  0/116,201 false positives across `/usr/bin`, `/usr/share/doc`,
  `/usr/lib/python3` and `/usr/share/nmap`. Each peel renders a stable chain
  signature (e.g. `base64>gzip>base64`); CAS dedupe, a depth sweep, a
  decompression-bomb cap, and `FuzzPeel` (in `make fuzz`) back it. It is wired
  into `cau scan` as a first-class detector (default on, `--no-peel` /
  `--peel-threshold`): `ScanResult.Peel`, a `peeler` fusion source, the `peel` /
  `peel_*` fields in text / JSON / SARIF / OCSF, and `peeler` content in
  `cau coverage` (T1027). The eval gate is unchanged (recall / precision / FP /
  FN flat) and a repo self-scan flags 0 of 291 files. A cheap entropy estimator
  ranks each node's frontier so the bounded budget is spent on the most-probable
  transform first (reordering only — detections and the 0-FP envelope are
  unchanged); the input's Shannon entropy rides on the result. The PE/ELF
  structural-fingerprint routing and the emulation fallback are tracked as
  follow-ons in PLAN.md.
- **JSON report schema 1.9.0**: added the optional per-file `peel` object and the
  summary fields `peel_detections` / `peel_threshold` (additive, minor bump).
- **Quarantine vault** (`cau quarantine`, `internal/quarantine`): a local,
  directory-backed store for files a scan flagged, giving the OSS engine
  somewhere to put found files short of deletion. Every entry is XOR-masked at
  rest — the vault never holds a runnable PE/ELF on disk and a scanner pointed
  at it (including `cau` itself) does not re-flag it — and sealed with the
  SHA-256 of both the original and the masked bytes, so a corrupted or tampered
  vault fails *closed* (`ErrIntegrity`, exit 1) rather than writing wrong bytes
  back to the live path. Subcommands: `add` (move, or `--keep` to copy), `list`
  (text/JSON), `restore` (to the recorded original or `--to`), `verify` (one
  entry or the whole vault), `delete`. Index writes are atomic. Masking is
  reversible obfuscation for safety, never encryption for secrecy — the key is
  stored alongside the entry and the docs say so.
- **Canary / decoy files** (`cau canary`, `internal/canary`): `plant` writes
  plausible decoy files (credential, finance, key names) and records a baseline
  manifest; `check` diffs them and classifies each as intact, modified,
  deleted, or meta-changed, so a rewrite (the ransomware signal) is never
  conflated with a permission change. Cheap ground truth with near-zero false
  positives; `check` is honest about being a point-in-time comparison a cron
  job or task hook runs, not a live watch.
- **ATT&CK coverage matrix** (`cau coverage`, `internal/coverage`): derived
  from the shipped content (heuristic categories, the new static and stego
  class catalogs, compiled YARA rule meta), never typed in; text, JSON and
  ATT&CK Navigator layer output; each detector labeled with its Pyramid of
  Pain level; unmapped content listed, never padded. `--expect
  baselines/attack-coverage.txt` gates CI: a lost technique is a regression
  and a gained one must be recorded (`--record`). Four per-technique states:
  detected, partial (acknowledged incomplete), planned (a declared gap:
  T1027.013, T1140, T1564.001) and none (owned by the sensor or console);
  the SARIF rendering flags planned gaps as warnings.
- **YARA rule linter** (`cau rules lint`, `internal/rulelint`): compile
  diagnostics, required meta (description, author, threat_level 1-5, family,
  mitre_attack with a valid id), hex-written-as-text strings (the dead-rule
  class Phase 0 found), strings under four bytes, narrow-only text, trivial
  conditions; `cau` and `generic` profiles, text or JSON, `--strict`.
  `cau rules list` prints the compiled inventory. `make lint-rules` runs in CI.
- **OCSF output** (`--format ocsf`): one Detection Finding (class 2004, OCSF
  1.3.0) per suspicious or malicious file with severity, the leading
  analytic, ATT&CK techniques with names, file evidence and digests, malware
  names and the engine-native detail under `unmapped`.
- `mitre_attack` meta on every bundled rule; `static.Classes()`,
  `stego.Classes()` and `YaraScanner.RuleInfos()` expose the content
  catalogs; `internal/attack` carries technique names (ATT&CK v15).
- **ELF structural pass** (`scanner/static`): own bounds-checked ELF parser
  (32- and 64-bit, both byte orders; executables, shared objects, relocatable
  objects and kernel modules) reading segments, sections, the dynamic table,
  dynamic or `.symtab` symbols, notes, `.modinfo` and the appended module
  signature, overlay, UPX markers and the generic packed profile, and an
  import-set hash for clustering. Labeled anomaly classes for RWX and packed
  segments, stripped or invalid section tables, entry-point placement,
  executable stacks, non-system program interpreters, insecure
  `RPATH`/`RUNPATH`, text relocations, `DT_INIT` outside code,
  LD_PRELOAD-style libc interposers (known interposers named at weight 0),
  loader-only imports, unsigned or `modinfo`-less kernel modules and
  malformed tables. Rendered in text, JSON (`is_elf`, `static.elf`,
  `static.import_hash`; schema 1.3.0) and SARIF (`import_hash`, `interp`,
  `packer` properties); `cau hash` and `cau cluster` accept ELF. Measured: 0
  detections on 4,974 ELF files and 40 kernel modules from a Kali install.
- Heuristics read ELF imports (undefined dynamic symbols, or a kernel
  module's undefined `.symtab`) through the same indicator table, with a
  small Linux set (`ptrace`, `process_vm_readv`/`writev`, `pidfd_getfd` as
  injection) and a **Kernel Rootkit** category (T1014: `kallsyms_lookup_name`,
  kprobe and ftrace registration, `set_memory_rw`, `text_poke`,
  `sys_call_table`). `HeuristicResult.IsELF`; `is_elf` in JSON.
- Smoke corpus: two synthetic ELF fixtures (a clean PIE and a dropper
  profile) written byte-for-byte by `TestWriteELFFixtures`; baseline
  re-recorded with the `static` detector's first true positive.
- Documentation set under `docs/` (installation, CLI reference, detectors,
  output formats, detection content, evaluation, library usage, architecture,
  limitations, contributing); the README is now the landing page.
- **Detection fusion lattice** (`scanner/fusion`): every detector's result is a
  source with evidence labels and ATT&CK / NOVEL ids; the strongest counts in
  full, sources at or above 0.4 of their own threshold corroborate at half
  weight, hash and YARA hits are never downgraded. Rendered in text, JSON
  (`fusion`), SARIF (`fusion/corroborated`) and the exit policy; a `fusion`
  eval detector reports only corroborated-only verdicts. Measured: 0 fused-only
  detections and 0 new false positives on the 349-file Kali Windows tool set.
- **Invisible-codepoint detector** (`scanner/stego`, NOVEL-001/002):
  zero-width characters, bidirectional overrides (Trojan Source), TAG
  characters and data-carrying variation selectors in UTF-8 / UTF-16 text and
  code, presence-based with named context exceptions (BOM, emoji sequences,
  joining and spaceless scripts, right-to-left lines, CJK variation sequences,
  flag sequences). `--no-stego`, `--stego-threshold`; SARIF `stego/<class>`
  rules with byte-offset regions. Measured: 0.10 % false positives on 70,102
  benign text artifacts.
- ATT&CK technique on every heuristic category (`scanner.CategoryTechnique`,
  `scanner.Categories`), rendered in text and JSON.
- **Static structural pass** (`scanner/static`): own bounds-checked PE parser,
  Shannon entropy (whole file and sliding window), TLSH / ssdeep / imphash,
  section / entry-point / header / import / packer / overlay / Authenticode
  anomalies as labeled classes with ATT&CK mapping, fuzzy-hash database
  (`signatures/fuzzy.txt`), import clustering. New commands `cau hash`,
  `cau cluster`, `cau add-fuzzy`; `--no-static`, `--static-threshold`,
  `--fuzzy-db`, `--no-fuzzy`.
- Evaluation harness (`cau eval validate|run|report|diff|gate|policy`,
  `internal/eval`), committed smoke corpus, baseline and regression policy;
  `make eval` in CI.
- JSON (schema 1.2.0) and SARIF 2.1.0 output, `--fail-on` exit-code policy,
  `--jobs` concurrency, resource discovery relative to the install prefix.
- **Distribution packaging.** Debian/Kali source and binary packages
  (`debian/`: control, rules, postinst creating the unprivileged `cau` user,
  postrm removing it only on purge, docs, watch with a real tagged upstream),
  an Arch `PKGBUILD` + `.SRCINFO` ready for the AUR (`packaging/arch/`), the
  systemd units installed by both, a `make install` that also carries the man
  pages, shell completions and the license (plus `make install-systemd`),
  `scripts/apt-repo.sh` for a signed apt repository, and CI that builds,
  installs and smoke-scans every one of those packages (`package.yml`).
- **Shell completion** (`cau completion bash|zsh|fish`): the scripts are
  embedded in the binary, mirror the real dispatch, accept both `-flag` and
  `--flag` spellings, and are installed for all three shells. A test asserts
  every command in `cau help` appears in every script, so the two cannot drift.
- **Man pages** for `cau` and `cau-mcp` (`docs/cau.1`, `docs/cau-mcp.1`),
  installed under the share directory and by every package.

### Changed
- **Durable atomic writes:** the quarantine vault and the update channel now
  `fsync` the temp file before the rename (and best-effort `fsync` the
  directory after), so a crash can never leave a renamed-in index or database
  with torn or zero contents — the integrity seals only mean something if the
  bytes they cover reached disk.
- **Honest MCP sandbox claim:** the path-confinement comment and `docs/mcp.md`
  no longer overstate the guarantee. Resolve-time symlink containment holds, but
  access is by resolved path (not a retained `O_NOFOLLOW` descriptor), so a
  component swapped after resolution is a residual TOCTOU; this is now stated
  plainly rather than claimed closed.
- The `cau-mcp` server now runs the full CLI detector set: the Shell Link
  (`lnk`), OLE macro (`ole`), PDF (`pdf`), ISO container (`iso`) and
  obfuscation-chain (`peel`) passes are enabled by default (each with a
  `--no-*` flag) and surfaced in the tools' per-detector scores and
  suspicious-tier verdict, so the agent-facing scan matches `cau scan` as the
  docs state.
- Remaining "Astra" naming in the plan, layout and ignore rules renamed to
  CAU, and the GitHub repository is renamed to `s-b-repo/cau` (the old name
  redirects); only the historical origin keeps the Astra name.
- YARA runs in-process through go-yara with a per-scan timeout; rules are
  compiled once; rule meta, namespaces and warnings are kept.
- Heuristics score once per pattern with category caps and a weak-category
  budget; threshold retuned to 7 on the Kali Windows tool set (60 → 28
  detections, credential tools still detected).
- Bundled rules carry `ascii wide`; two rules that could never fire were
  rewritten; the loose ransomware-extension rule requires a ransom-note name.
- Signature database loading validates type, hex and length, rejects
  duplicates and conflicting re-labels; synthetic filler entries removed.

### Removed
- Shelling out to the `yara` binary.
