# Architecture & Public System Design

This document is the open system design of the entire CAU EDR ecosystem
(`cau`, `cau-mcp`, `cau pq-icmp`, `cau-kernel`, `cau-console`, and `cau-agent`).
Every trust boundary, data flow, build-enforced security invariant, and honest
limit is published here so operators, auditors, and integrators can verify how
the system works end to end.

- Wire-level protocol details: [Communication Protocols](protocols.md)
- Licensing boundary & offline license protocol: [Licensing Protocol](licensing.md)
- End-to-end installation, configuration & setup: [Complete Unified Guide](GUIDE.md)

---

## 1. Ecosystem Architecture

```
┌───────────────────────────────────────────────────────────────────────────────────┐
│                          HOST / ENDPOINT (Free, MIT)                              │
│                                                                                   │
│  Files / Archives / Firmware ──► Single-Read Scanner Engine (15 detectors) ──┐    │
│  /proc (processes, sockets)  ──► procscan / netscan (AF_PACKET + io_uring) ──┼─►  │
│  Persistence / Boot / HWID   ──► persist / bootscan / hwanchor / behavior  ──┤    │
│  Planted Canaries            ──► canary                                     ──┤    │
│  cau-kernel (MIT, BPF-LSM)   ──► exec-guard event log (start-time bound)   ──┤    │
│  External JSONL / OCSF       ──► ingest (peer-IP join, no local response)  ──┘    │
│                                              │                                    │
│                                              ▼                                    │
│                                   internal/correlate                              │
│                         (host-scoped keys + pure PlanFor policy)                  │
│                                  │                       │                        │
│                                  ▼                       ▼                        │
│                    On-Host Response (Free)      Outputs & Forwarding (Free)       │
│                    • procscan stop / kill       • text / JSON 1.13 / SARIF 2.1    │
│                    • XOR-masked sealed vault    • OCSF 1.3 / STIX 2.1 / 9 sinks   │
│                    • cau-kernel inode block     • Wazuh REST (SPKI pinned)        │
│                    • nftables / iptables /      • Syslog / CEF / LEEF / GELF /    │
│                      WFP / PF peer blocks         ECS / OpenSearch _bulk / OTLP   │
│                                                 • cau-mcp (JSON-RPC 2.0)          │
│                    ONNX Sidecar ◄── Unix ───────• cau model score (4B+JSON)       │
└──────────────────────────────────┬──────────────────────────────┬─────────────────┘
                                   │                              │
            ┌──────────────────────┘ (Free, MIT)                  └────────────────────────┐ (Commercial)
            ▼                                                                              ▼
┌──────────────────────────────────────────┐   ┌──────────────────────────────────────────────────────┐
│ cau pq-icmp dashboard (Free, MIT)        │   │ cau-console (Proprietary Fleet Plane)                │
│ • ML-KEM-1024 + X25519 + AES-256-GCM     │   │ • Pull-only HTTPS API + embedded single-page UI      │
│ • 4-packet QUIC-FEC (3 data + 1 parity)  │   │ • cau-agent relay (cau-agent/v1 HMAC-SHA256 + replay)│
│ • ICMPv4 / ICMPv6 / UDP / HTTPS / CF     │   │ • Multi-tenancy, RBAC, immutable policy revisions    │
│ • Double 8-Digit TOTP (Passwordless)     │   │ • Cross-host incident links, content/model drift     │
│ • Deny-by-default ACL + 2-Admin Quorum   │   │ • Offline Ed25519 Licence Gate (zero phone-home)     │
│ • Hash-chained JSONL audit log           │   │ • Append-only SHA-256 Audit Chain (cau-audit/v1)     │
└──────────────────────────────────────────┘   └──────────────────────────────────────────────────────┘
```

---

## 2. The Single-Read Detection Pipeline

```
                 ┌─────────────── one read (≤ 64 MiB in memory, else streamed) ───────────────┐
  file ──────►   │ MD5 / SHA-1 / SHA-256 ──► signature DB ──────────────────► hash hit        │
                 │ libyara in-process (timeout) ───────────────────────────► YARA matches     │
                 │ PE/ELF imports + ASCII/UTF-16 strings ► capped scoring ───► heuristic score  │
                 │ entropy, TLSH/ssdeep/imphash, PE/ELF/Mach-O anatomy ────► static score     │
                 │ UTF-8/UTF-16 decode ──► invisible codepoints + context ──► stego score     │
                 │ encchain + parallel peeler + LNK/OLE/PDF/ISO/CHM/pkg/arc ► format scores   │
                 │ tradecraft (shells, LOLBAS/GTFOBins, lolol.farm, bypass) ► tradecraft score│
                 └───────────────────────────────┬────────────────────────────────────────────┘
                                                 ▼
                              fusion lattice: ratios, roles, techniques, tier
                                                 ▼
                      internal/report: text | JSON 1.13.0 | SARIF 2.1.0 | OCSF 1.3.0
                                      | STIX 2.1 | 9 SIEM sink formats + exit-code policy
                      internal/eval:   corpus runner, metrics, diff, regression
                                      gate and the temporal gate
```

Before the engine existed, every file was opened and parsed up to four times.
Now `scanner.Engine.ScanFile` reads the bytes once, hashes them in memory,
scans them in memory with libyara and hands the same slice to every structural,
behavioural, document, archive, stego, and peeler pass. Files over the
in-memory limit are streamed: hashing streams, YARA memory-maps, and the other
passes record that they were skipped and why, so a multi-gigabyte sample never
makes the scanner allocate its size and never looks clean by accident.

---

## 3. The Runtime Planes and the Correlator

Runtime collectors combine kernel state, host configuration, and external
telemetry into incidents.

```
  /proc/<pid>/{exe,comm,maps,fd,environ}  ──► internal/procscan ──┐
  /proc/<pid>/net/{tcp,udp}, /proc/net/{arp,route},               │
  /etc/{resolv.conf,hosts}, AF_PACKET     ──► internal/netscan  ──┤
  cron, systemd, PAM, keys, SUID, preload ──► internal/persist  ──┼─► internal/correlate ─► incidents
  auditor libs, fanotify, generators, BPF ──► internal/behavior ──┤      (joins on host-scoped
  cau-kernel exec-guard event log         ──► kernel signals    ──┤       files and PIDs, and on
  planted decoys                          ──► internal/canary   ──┤       peer addresses across hosts)
  another host's or sensor's telemetry    ──► internal/ingest   ──┘
                                                                            │
                                                  correlate.PlanFor ────────┤
                                                                            ▼
                      procscan.Respond (stop/kill) · quarantine · cau-kernel block · netblock (drop peers)
```

`internal/correlate` is a pure function of its input, which is what makes the
response policy reviewable: `Confirmed` decides what a machine may act on and
`PlanFor` decides what that action is, both testable without a host or an
attack.

- **Link keys are host-scoped.** Two machines each with a `/tmp/payload` and a
  PID 900 are two artefacts. The peer address is the one key that joins across
  hosts on purpose.
- **Only local signals direct a response.** A signal carrying a host name
  corroborates an incident and is never acted on, because its PID and its paths
  belong to another machine.
- **Packet findings stand on their own.** The correlator reports Linux scan and
  flood advisories independently of other signals. An address seen on the wire
  can be spoofed, so the advisory contributes no authority to a response.
  [Packet detections](network.md#packet-detections)
- **Process identity is start-time bound.** Kernel guard events carry the
  process start time (matching field 22 of `/proc/<pid>/stat`), defeating PID
  reuse races across asynchronous log reads.

---

## 4. Verdict Tiers

| Tier | Produced by | Meaning |
|---|---|---|
| `MALICIOUS` | hash signature, YARA | the content is known |
| `SUSPICIOUS` | heuristic, static, stego, document, archive, package, peeler, tradecraft scores at threshold; fusion by corroboration | evidence with a score and an explanation |
| `observed` / low suspicion | any sub-threshold evidence | recorded, visible with `--fail-on clean` |
| `CLEAN` | nothing seen | no detector recorded evidence |
| `ERROR` | a read failure | a coverage gap, never a clean bill of health |

Scores never promote to `MALICIOUS`. The lattice never demotes a definitive
hit. Both rules are enforced by unit tests.

---

## 5. Trust Boundaries & Threat Model

| Boundary | Attacker Capability Assumed | Enforced Control |
|---|---|---|
| **Hostile file input** | Crafted PE/ELF/Mach-O/PDF/OLE/ZIP/ISO/CHM/firmware, decompression bombs, FIFOs, symlink swaps | `internal/safefs` (open-first `fstat`, no FIFO block, exact cap), unsigned subtraction bounds checks (`size > n-off`), per-file panic recovery, libyara timeout, `report.TermSafe` escaping |
| **Tampered config / rules / feed** | Local attacker modifies `/etc/cau/cau.conf`, YARA rules, or threat feed to blind or redirect agent | Two-stage trust (`internal/trust` ownership/mode/symlink refusal + `cau selftest` Ed25519 `cau-selftest/v3` baseline with `siem` & `siem-cert` pins + build-time `SELFTEST_PUBKEY`); failure raises confirmed tamper incident and keeps last trustworthy state rather than acting as a kill switch |
| **Compromised TLS CA / MITM** | Attacker obtains a valid CA-signed cert for SIEM host | `siem-cert-pin` SPKI SHA-256 pinning in addition to full chain validation; `cau verify-self` & `cau update` verify Ed25519 / hybrid `cau-hybrid-v1` (Ed25519 + ML-DSA-65) signatures before touching hashes or payloads |
| **Hostile network / lossy ICMP** | Eavesdropping (including future quantum HNDL), packet injection, packet loss, spoofed headers | `cau pq-icmp` hybrid ML-KEM-1024 + X25519 + AES-256-GCM, 4-packet QUIC-FEC 3+1 XOR + CRC-32C, `TrustedProxyCIDRs` gating `CF-Connecting-IP`, same-origin CSRF checks |
| **Compromised operator / stolen token** | Phished password, replayed OTP, stolen read session, rogue single admin | Passwordless Double 8-Digit TOTP (Fail-Anywhere-Restart, single-use monotonic step, no Layer-1 oracle), action-digest challenge binding, IP-bound read sessions never accepted for serious commands, optional 2-admin Dual-Control Quorum |
| **Autonomous AI/MCP client** | Prompt-injected agent tries to scan `/etc/shadow` or run host actions | `cau-mcp` is strictly read-only (no `defend`, no response, no quarantine), enforces `--root` allowlist + `--max-bytes`/`--max-files`, forbids YARA `include`, guards HTTP against cross-origin DNS rebinding |
| **Multi-tenant console** | Cross-tenant ID guessing, replayed heartbeats, forged license | Tenant-scoped `404` anti-enumeration, pull-only `cau-agent/v1` HMAC-SHA256 + monotonic `seq` + `reported_at` clock replay refusal, offline Ed25519 `cau-console-licence/v1` gate (`402`), append-only SHA-256 `cau-audit/v1` chain |

---

## 6. Build-Enforced Design Rules

Promises in this architecture are enforced by tests in CI rather than prose alone:

- **No injection primitives (`TestNoInjectionPrimitives` in `source_gates_test.go`).** AST scan rejects `ptrace`, `process_vm_writev`, `init_module`, `finit_module`, `memfd_create`, `SYS_BPF`, and Go `plugin` across the entire engine.
- **Scanning never executes or writes samples (`TestScanningNeverExecutesOrWritesSamples`).** Packages touching untrusted bytes (`scanner/`, `internal/peeler/`) cannot import `os/exec`, `net`, `net/http`, or `plugin`, and may write only to operator-named signature DBs (`AddSignature`, `AddFuzzySignature`).
- **Process execution is strictly allowlisted (`TestProcessExecutionIsAllowlisted`).** Every importer of `os/exec` is explicitly audited and justified in `execAllowlist`.
- **No ML inference inside the engine (`TestNoInferenceInTheEngine`).** ONNX/PyTorch/TF runtimes cannot be imported by the core; inference is isolated across the Unix socket protocol in `internal/sidecar`.
- **Documentation verified against the real CLI (`cmd_docs_test.go`).** Every `cau` / `cau-mcp` command line in fenced blocks, inline code spans, man pages, and shell completions is checked against the real `flag.FlagSet`s on every test run.
- **Measure or don't ship (`make ci`).** Every change passes `-race` tests, `cau rules lint --strict`, `cau coverage` expectation gate, `cau eval gate`, `cau eval temporal`, and `scripts/regex-audit.py`.
- **No trust store, and say so.** Authenticode chains are parsed and judged for implausibility, never verified; `verified` is always `false` and the report carries the note.
- **Honest skips.** A pass that did not run on a file says so in every format, and `--fail-on-scan-error` turns unscanned files into a non-zero exit.
- **Detection content never anchors on attacker-controlled surface.** PDB paths, file names and similar strings render as metadata, never as a verdict.

---

## 7. Reading Hostile Input & The Obfuscation-Chain Peeler

Everything a scan touches was chosen by an attacker, so four rules hold throughout:
1. **Open first, then ask.** `internal/safefs` opens first, asks the descriptor (`fstat`), cannot block on a FIFO, and fails rather than return a prefix over its cap.
2. **Bounds subtract.** Checks use `size > n-off` on unsigned values so offsets cannot wrap on 32-bit or 64-bit targets.
3. **A panic stops where it starts.** Per-decoder and per-file `recover()` turns faults into incomplete markers; `internal/parallel` propagates worker panics cleanly.
4. **Text is untrusted at the terminal.** `report.TermSafe` escapes control and bidi characters in human output, while machine formats preserve exact bytes.

**The obfuscation-chain peeler (`internal/peeler`):** A node's decoders run concurrently through `internal/parallel` sharing one bounded pool (`WithParallelism(n)`), borrowing slots rather than blocking ancestors so deep chains cannot deadlock. Results rejoin in rank order before charging budget, ensuring deterministic reports. `Peeler.Start` streams layers and chains live without a slow reader blocking discovery.

---

## 8. The Engine / Console Boundary

This repository (`cau`) is the **engine and agent**, under **MIT**: detection
content, scanning library, evaluation harness, `cau-mcp`, `cau pq-icmp`
post-quantum transport & Zero-Trust Dashboard, SIEM forwarders, and the
resident `cau defend` with every on-host response. Fleet inventory, central
policy rollouts, cross-host timelines, and multi-tenancy live in the separate,
proprietary control plane (`cau-console`). See [Licensing Protocol](licensing.md)
and [Pricing](pricing.md).

---

## 9. Repository Layout

```
cau/                         MIT — the engine and agent (github.com/s-b-repo/cau)
  main.go, cmd_*.go          CLI commands (scan, defend, ps, net, persist, pq-icmp, ...)
  defend_*.go                Resident agent core, file watcher, layers, bounded queues, trust, response
  scanner/                   Single-read Engine, hash DB, libyara, heuristics, tradecraft, fusion
    static/                  Own PE/ELF/Mach-O parsers, entropy, TLSH/ssdeep/imphash/telfhash, Authenticode
    stego/, encchain/        Invisible-codepoint & encoded-executable detectors
    lnk/, ole/, pdf/, iso/   Document & container detectors
    chm/, linuxpkg/, archive/, uefi/, firmware/
  cmd/cau-mcp/               Model Context Protocol server binary (stdio + streamable HTTP)
  internal/
    procscan/, netscan/, netblock/, persist/, behavior/, watch/   Runtime planes & response
    correlate/, ingest/      Incident correlation & cross-host telemetry ingestion
    pqicmp/                  Post-quantum ML-KEM-1024+X25519 transport, 4-packet QUIC-FEC,
                             Cloudflare Tunnel integration, Double 8-Digit TOTP Zero-Trust Dashboard
    forward/                 Bounded async queue, Wazuh SPKI-pinned sender, multi-protocol SIEM collector
    trust/, selftest/, updater/, release/, harden/   Config trust, signed baselines, hybrid PQ releases, hardening
    quarantine/, canary/, bootscan/, hwanchor/, honesty/   Vault, decoys, boot chain, HWID, honesty index
    model/, sidecar/         Signed model registry & Unix-socket inference sidecar protocol
    mcp/, peeler/, evasion/, eval/, coverage/, rulelint/, report/, safefs/, parallel/
  packaging/                 systemd, sysusers, tmpfiles, logrotate, cau.conf, Arch, RPM,
                             macOS, Windows, Android, KDE, and deploy/ (Zero-Trust dashboard/agent scripts)
  rules/, signatures/, corpus/smoke/, baselines/
  docs/                      Public technical specifications, architecture, protocols, licensing, unified GUIDE.md
  wiki/                      GitHub Wiki pages (synced by .github/workflows/wiki.yml)

cau-kernel/                  MIT (sibling repo) — Linux kernel sensor & BPF-LSM exec guard

cau-console/                 Proprietary (sibling repo) — commercial multi-agent management console
  cmd/cau-console/           Console server + embedded static dashboard UI
  cmd/cau-agent/             Agent-side pull-only relay (runs free `cau`, signs `cau-agent/v1` heartbeats)
  internal/{api,auth,fleet,policy,incidents,content,models,audit,tenants,licence,store,web,config,version}
  docs/, packaging/systemd/
```
