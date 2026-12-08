# CAU EDR

**Certs Are Useless** — a transparent, open-source malware detection *and
prevention* engine. Detection, all on-host prevention/response, SIEM forwarding,
and the post-quantum Zero-Trust Management Dashboard (`cau pq-icmp`) are MIT and
free forever on every host; only the commercial multi-agent fleet console
(`cau-console`) is paid.

This wiki is synced directly from the repository (`wiki/`) so **docs and wiki
stay unified**. Start with the **[Complete Guide](Complete-Guide)** (mirrored in
[`docs/GUIDE.md`](https://github.com/s-b-repo/cau/blob/main/docs/GUIDE.md)) for
installation, configuration, setup, protocols, licensing, and troubleshooting in
one place. Additional deep references live in
[`docs/`](https://github.com/s-b-repo/cau/tree/main/docs) and the roadmap in
[`PLAN.md`](https://github.com/s-b-repo/cau/blob/main/PLAN.md).

## Start here

- **[Complete Guide](Complete-Guide)** — **everything in one unified handbook**:
  installation (Linux/macOS/Windows/Android), `/etc/cau/cau.conf`, services,
  anti-tamper, SIEM, `cau pq-icmp` dashboard & agents, commercial console, MCP,
  protocols, licensing, and troubleshooting.
- **[Communication Protocols](Communication-Protocols)** — public wire-level
  protocol specifications (`PQIC` v1, `CAUQ` v1 QUIC-FEC, Double 8-Digit TOTP,
  `cau-agent/v1`, `cau-audit/v1`, SIEM/Wazuh, `cau-hybrid-v1`, sidecar, `cau-mcp`).
- **[License Protocol and Design](License-Protocol-and-Design)** — public
  offline Ed25519 `cau-console-licence/v1` specification, MIT vs. proprietary
  structural boundary, system architecture, threat model, and trust boundaries.
- **[Installation](Installation)** — packages, desktop/Android installers, source
  builds, and release verification.
- **[Scanning and Prevention](Scanning-and-Prevention)** — `cau scan`, detect and
  quarantine in one pass.
- **[Running as a Service](Running-as-a-Service)** — `cau-defend.service`,
  scheduled scanning, PQ-ICMP dashboard/agent units, and commercial console units.
- **[Updates and Self-Verification](Updates-and-Self-Verification)** — signed
  signature updates (`cau-hybrid-v1` Ed25519 + ML-DSA-65) and `cau verify-self`.
- **[Anti-Tamper](Anti-Tamper)** — signed baselines, pinned SIEM targets, and
  process self-protection.
- **[CLI Reference](CLI-Reference)** — every command, exit codes, and key flags.

## What it finds

Hash signatures, YARA (in-process libyara), string/API heuristics, a bounds-checked
PE/ELF/Mach-O static-structure pass, invisible-codepoint (stego) analysis, an
encoded-executable pass, document/archive detectors (LNK, OLE, PDF, ISO), a Linux
software-package pass (.deb/.rpm/Arch/Flatpak/AppImage/Docker/Snap install
scripts), a compressed-archive pass (ZIP/TAR/gzip: bombs, Zip-Slip,
lure/payload members), a Compiled HTML Help (CHM) pass (embedded executables,
shortcuts, dangerous scripts), a parallel obfuscation-chain peeler through every
common base, rot and Caesar (NOVEL-012), a behavioural **tradecraft** pass over scripts and payload bytes (web shells,
network shells, in-memory loaders, LOLBAS and GTFOBins abuse, the full
[lolol.farm](https://lolol.farm) catalogue of trusted-SaaS command channels, and
the EDR-bypass primitives from the
[ArcticFox detection-bypass catalogue](https://github.com/s-b-repo/arcticfox-c3/blob/main/docs/Detection-Bypasses.md)),
and a known-abused code-signing certificate blocklist — joined by a fusion
lattice with attack-path chaining. Beyond files: a live process scan (`cau ps`),
a network plane scan with passive Linux NDR and reversible firewall blocks (`cau net`),
a persistence audit (`cau persist`), UEFI & device firmware scans (`cau firmware`),
a read-only boot-chain scan (`cau boot-scan`), a hardware identity baseline (`cau hwid`),
an installed-package audit (`cau installed`), an abuse-intel feed (`cau feed`), and a
post-quantum multi-channel Zero-Trust alert/control transport (`cau pq-icmp`).
`cau defend` chains all of it into one resident agent that correlates incidents and
responds by itself. Every verdict is machine-readable (text, JSON, SARIF, OCSF,
STIX 2.1 and nine SIEM sink formats) with CI exit codes, ATT&CK coverage is
**derived from the shipped content, never hand-typed** (`cau coverage`), and
`cau honesty` states what is covered and what was measured, with no overall score.

## Licensing in one line

Everything that finds and stops threats on a host (`cau` and `cau-kernel`) is
MIT and free forever with zero licence checks. The paid artifact (`cau-console`)
is only the separate commercial multi-agent fleet console, verified strictly
offline via Ed25519 (`cau-console-licence/v1`). See
[License Protocol and Design](License-Protocol-and-Design) and
[`docs/pricing.md`](https://github.com/s-b-repo/cau/blob/main/docs/pricing.md).
