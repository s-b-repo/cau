# CLI Reference

Full detail: [`docs/cli.md`](https://github.com/s-b-repo/cau/blob/main/docs/cli.md).
`cau <command> --help` prints usage for any command. Flags can go before or after
the paths, and everything after `--` is a path.

| Command | What it does |
|---|---|
| `cau scan` | scan files/dirs; detectors (PE/ELF/Mach-O, document, Linux-package), thresholds, formats, `--quarantine`, `--interval` (daemon) |
| `cau ps` | read-only scan of the live process table — Linux reads `/proc` (fileless, masquerade, injection, ptrace, network shells); `--respond` stops confirmed ones |
| `cau net` | snapshot visible sockets and process owners. Linux adds default-on packet advisories for scans and SYN floods. `block` / `unblock` / `blocks` / `clear` manage firewall rules, `dns` inspects the resolver |
| `cau persist` | read-only persistence audit, of a live host or a mounted disk |
| `cau defend` | the resident agent: every layer, correlated incidents, real-time file scanning, automatic response. `--report-only` watches without acting |
| `cau notify` | show `cau defend` incidents as desktop notifications (KDE Plasma, GNOME); reads the incident log and changes nothing |
| `cau pq-icmp` | post-quantum encrypted (`ML-KEM-1024 + X25519 + AES-256-GCM`) 4-packet QUIC-FEC alert transport (ICMP, UDP, HTTPS/Cloudflare Tunnel) and Zero-Trust Management Dashboard (`deploy`, `keygen`, `acl`, `dashboard`, `send`, `fetch`, `command`, `tunnel`) |
| `cau boot-scan` | read-only boot-chain scan: MBR, GPT, the ESP, Secure Boot and dbx, WPBT, option ROMs |
| `cau firmware` | parse a UEFI image: module inventory through LZMA and nested volumes, integrity, rules, implant blocklist |
| `cau hwid` | snapshot the hardware identity; `--record` / `--check` against a baseline, `--redact` for sharing |
| `cau installed` | audit already-installed packages' maintainer scripts in place (dpkg/pacman; RPM is a gap) |
| `cau inventory` | report registered system software from local package and installer records |
| `cau patches` | assess cached OS update and restart readiness |
| `cau posture` | read firewall and disk-encryption settings, changing nothing |
| `cau capabilities` | report platform capability providers and their support |
| `cau feed` | abuse-intel feed (IPs/domains/URLs/hashes): `list` / `check` / `update` (offline cache, opt-in fetch) |
| `cau hash` | print SHA-256, imphash, TLSH, ssdeep digests |
| `cau cluster` | group PE files by import-table similarity |
| `cau add-hash` / `cau add-fuzzy` | append a signature to the database |
| `cau eval` | corpus evaluation harness (`validate` / `run` / `report` / `diff` / `gate` / `policy` / `temporal`) |
| `cau heldout` | manage the encrypted held-out recall corpus (init/pull/add/remove/list/manifest) |
| `cau rules` | `lint` / `list` the YARA rules |
| `cau coverage` | ATT&CK coverage matrix derived from content; `--frameworks` for the Unified Kill Chain view |
| `cau model` | the signed registry of model artifacts: `list` / `verify` / `promote` / `rollback` (plus `card`, `score`) |
| `cau quarantine` | vault flagged files: `add` / `list` / `restore` / `verify` / `delete` |
| `cau canary` | plant decoy files and detect tampering |
| `cau peel` | walk obfuscation chains through every common base, rot and Caesar, in parallel; `--jobs` for several files, `--stream` for live output (NOVEL-012) |
| `cau evasion` | `report` / `bench`: how many bytes must change for each detector to stop firing, per file or per corpus |
| `cau intake` | ingest a threat-intel feed (STIX / MISP / MalwareBazaar / LOLDrivers, or TAXII 2.1 with `--taxii`) into the DB, recording `--provenance` |
| `cau update` | install a signed signature-DB bundle, fail-closed; refuses an older bundle unless `--allow-downgrade` |
| `cau selftest` | verify detection content, the feed, the config and the binary against a baseline |
| `cau honesty` | what is covered, what was measured and whether the content is intact, with no overall score |
| `cau verify-self` | verify this binary against the signed release manifest |
| `cau bundle` | `update` / `checksums` / `sbom` / `keygen` — produce signed release artifacts (`--hybrid` for Ed25519 + ML-DSA-65) and a CycloneDX SBOM (CI) |
| `cau completion` | print a shell completion script (bash, zsh or fish) |
| `cau version` | print the version |

## Prevention and self-protection flags on `cau scan`

| Flag | Meaning |
|---|---|
| `--quarantine` | move MALICIOUS-verdict files into the vault (free prevention) |
| `--quarantine-level <bar>` | what `--quarantine` blocks: `malicious` (hash/YARA, the default) or `suspicious` (also the fused multi-indicator score) |
| `--quarantine-store <dir>` | vault directory |
| `--interval <dur>` | daemon mode: re-scan every interval until SIGINT/SIGTERM |
| `--signers <file>` | flag binaries signed by a known-abused certificate (lolcerts) |
| `--format <fmt>` | text, json, sarif, ocsf, stix, or a SIEM sink: ecs, cef, leef, gelf, syslog, syslog-ecs, syslog-cef, syslog-leef, otlp |
| `--sink-url <url>` | deliver a sink format over `udp://`, `tcp://`, `tls://` or `https://` |
| `--wazuh-url <url>` | post findings to a Wazuh manager (free) |

## Linux packet capture

`cau net` and `cau defend` capture by default on supported Linux Ethernet
interfaces when `CAP_NET_RAW` is available. Use `--packet-interface <name>`
to select an interface, `--packet-interface off` for socket-only operation,
or `--packet-window <duration>` to change the six-second one-shot window.
`cau net --interval 30s` keeps collection running until stopped. Packet
findings are advisory. One-shot `net` and `defend --once` return 2 when
packet collection is incomplete and there are no findings.
[Network detection and response](https://github.com/s-b-repo/cau/blob/main/docs/network.md)

## Post-quantum transport & Zero-Trust Dashboard (`cau pq-icmp`)

`cau defend` forwards alerts to a dedicated Management Dashboard using
`--pq-icmp-target`, `--pq-icmp-pubkey`, `--pq-icmp-transport` (`icmp`, `icmp6`,
`udp`, `https`), `--pq-icmp-channels`, `--pq-icmp-token-env`,
`--cf-access-id-env`, and `--cf-access-secret-env`.

```sh
cau pq-icmp deploy --dir /etc/cau/dashboard --mode cloudflare --hostname dash.example.com --admin alice --admin2 bob --quorum 2
cau pq-icmp send --target https://dash.example.com --pubkey /etc/cau/dashboard/dashboard.pub --transport https --channels 4 --message '{"event":"test"}'
cau pq-icmp fetch --url https://dash.example.com --user alice --totp1 12345678 --totp2 87654321
cau pq-icmp command --url https://dash.example.com --user alice --totp1 11223344 --totp2 55667788 --action mass_quarantine --targets "workstations/*" --artifact "sha256:..." --reason "IR-42"
```

See [Complete Guide §6](Complete-Guide#6-pq-icmp-zero-trust-management-dashboard--remote-agents-free--mit) and [Communication Protocols](Communication-Protocols).

## Exit codes

`0` completed with nothing at or above `--fail-on` · `1` a finding at or above
`--fail-on` · `2` some files could not be scanned / collection was incomplete ·
`3` the run failed · `4` usage error.
