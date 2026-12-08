# CAU EDR documentation

CAU EDR ("Certs Are Useless") is an open-source malware detection and endpoint
response engine written in Go. Start with the **[Complete Public Guide](GUIDE.md)**
for a single unified handbook covering installation, configuration, setup,
services, protocols, licensing, and operations — or jump directly to any
specialized reference below (and the repository [README](../README.md) or
[GitHub Wiki](../wiki/Home.md)).

| Page | What it covers |
|---|---|
| **[Complete Public Guide](GUIDE.md)** | **unified all-in-one handbook**: installation (Linux/macOS/Windows/Android), `/etc/cau/cau.conf`, systemd/launchd/Windows services, anti-tamper baselines, SIEM, PQ-ICMP dashboard/agents, commercial console, MCP, protocols, licensing, troubleshooting |
| **[Communication protocols](protocols.md)** | **public wire-level protocol specifications**: `PQIC` v1 hybrid PQ envelope, `CAUQ` v1 4-packet QUIC-FEC, raw ICMP/UDP/HTTPS+Cloudflare carriers, Double 8-Digit TOTP zero-trust control plane, `cau-agent/v1`, `cau-audit/v1`, SIEM/Wazuh/ingest, `cau-hybrid-v1` + `cau-selftest/v3`, sidecar, `cau-mcp`, and roadmap boundary |
| **[Licensing protocol](licensing.md)** | **public license protocol & boundaries**: MIT vs proprietary structural guarantee, offline Ed25519 `cau-console-licence/v1` canonical `SigningBytes()`, `Digest()`, `Verify()`, `licence.Gate`, seat/trial rules, and plan-to-capability matrix |
| **[Architecture](architecture.md)** | **public system design**: full ecosystem topology, single-read detector pipeline, runtime planes, verdict tiers, threat model, trust boundaries, build-enforced invariants, and repository layout |
| [Installation](installation.md) | requirements, building, installing, release tarballs, desktop/Android installers, resource discovery |
| [Command-line reference](cli.md) | every command and flag (`scan`, `defend`, `pq-icmp`, `coverage`, `rules`, `eval`, ...), exit codes, CI recipes |
| [MCP server](mcp.md) | `cau-mcp`: the engine over the Model Context Protocol, its tools/resources/prompts and the scan-root sandbox |
| [Network plane](network.md) | Linux packet advisories, socket attribution, capture coverage, firewall response, and cross-host telemetry |
| [Detectors](detectors.md) | hash signatures, YARA, heuristics, static structure, invisible codepoints, encoded executables, tradecraft (web/net/in-memory shells, LOLBAS/GTFOBins, trusted-SaaS C2, EDR-bypass primitives), the fusion lattice |
| [Output formats](output-formats.md) | the text report, the JSON document (schema 1.13.0), SARIF 2.1.0, OCSF Detection Findings, network coverage, and the `--fail-on` policy |
| [Detection content](detection-content.md) | signature databases, YARA rule conventions and the linter, the fuzzy-hash database, external rule sets |
| [Detection engineering](detection-engineering.md) | ADS documents per detector, the ATT&CK coverage matrix and its gate, Pyramid of Pain levels, OCSF |
| [ADS](ads/README.md) | one Alerting and Detection Strategy per detector, the obfuscation-chain peeler included |
| [Evaluation harness](evaluation.md) | corpora, manifests, baselines, regression policies, the measurements behind every number |
| [Evasion report](evasion.md) | how fragile the shipped detections are: the bytes that must change for each detector to stop firing, measured per file and per corpus |
| [Library usage](library.md) | using the engine from Go |
| [Limitations](limitations.md) | what each detector cannot do, the documented false-positive classes |
| [Contributing](contributing.md) | development environment, tests, the measure-or-don't-ship rule, corpus policy, the regex audit |
| [Packaging](packaging.md) | the Debian/Kali `.deb`, the Arch PKGBUILD and the RPM spec, the signed apt repository, and the release workflow with its desktop installers |
| [Pricing](pricing.md) | what stays free (all detection and all on-host prevention/response, MIT, unmetered) and what the multi-agent console is paid for, rendered from [`pricing.toml`](../pricing.toml) |

Roadmap and design reasoning live in [PLAN.md](../PLAN.md); release notes in
[CHANGELOG.md](../CHANGELOG.md).
