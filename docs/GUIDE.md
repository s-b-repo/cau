# CAU EDR Complete Public Guide

> **One handbook covering everything:** installation across Linux, macOS, Windows, and Android; configuration (`/etc/cau/cau.conf` and environment variables); systemd, launchd, and Windows services; tamper-resistant signed baselines; scanning, runtime defense, SIEM forwarding, and cross-host telemetry; the free Post-Quantum Zero-Trust Management Dashboard (`cau pq-icmp`) and remote agent deployment; the commercial fleet console (`cau-console` & `cau-agent`); the MCP server (`cau-mcp`) and inference sidecar (`cau model`); public wire protocols; public licensing protocol; system design; and troubleshooting.

---

## Table of Contents

1. [Overview & Ecosystem Architecture](#1-overview--ecosystem-architecture)
2. [Installation (All Platforms)](#2-installation-all-platforms)
3. [Configuration (`/etc/cau/cau.conf` & Environment Variables)](#3-configuration-etccaucauconf--environment-variables)
4. [Anti-Tamper, Signed Baselines, Updates & Services](#4-anti-tamper-signed-baselines-updates--services)
5. [Scanning, Runtime Defense, SIEM Forwarding & Cross-Host Telemetry](#5-scanning-runtime-defense-siem-forwarding--cross-host-telemetry)
6. [PQ-ICMP Zero-Trust Management Dashboard & Remote Agents (Free / MIT)](#6-pq-icmp-zero-trust-management-dashboard--remote-agents-free--mit)
7. [Commercial Multi-Agent Console & Fleet Relay (`cau-console` & `cau-agent`)](#7-commercial-multi-agent-console--fleet-relay-cau-console--cau-agent)
8. [MCP Server (`cau-mcp`) & Signed Model Registry (`cau model`)](#8-mcp-server-cau-mcp--signed-model-registry-cau-model)
9. [Public Communication Protocol Specifications](#9-public-communication-protocol-specifications)
10. [Public License Protocol & System Design](#10-public-license-protocol--system-design)
11. [Post-Install Verification & Troubleshooting](#11-post-install-verification--troubleshooting)
12. [Deep-Dive Reference Map](#12-deep-dive-reference-map)

---

## 1. Overview & Ecosystem Architecture

**CAU EDR ("Certs Are Useless")** is a transparent, open-source malware detection and endpoint response engine written in Go. Fifteen file detectors read every file once, three runtime planes monitor processes, sockets/packets, and persistence, and a correlator joins every plane into explainable incidents mapped to MITRE ATT&CK. Detections never trust code-signing certificates: signed binaries are scanned on their content, and signatures are reported rather than believed.

The ecosystem is structurally divided across three repositories with a clean boundary between free endpoint defense and paid fleet management:

| Repository | License | Binaries | Role |
|---|---|---|---|
| **`cau`** | **MIT** (free forever, unmetered) | `cau`, `cau-mcp` | Complete detection engine (15 file detectors + fusion lattice), live runtime defense (`ps`, `net`, `persist`, `defend`), all on-host prevention/response (`stop`/`kill`, quarantine vault, firewall `netblock`, canaries), UEFI firmware & boot-chain scanning, 14-format SIEM/Wazuh forwarding, post-quantum multi-channel transport & Zero-Trust Management Dashboard (`cau pq-icmp`), MCP server, signed updates, evaluation harness. |
| **`cau-kernel`** | **MIT** (free forever) | `cau-kernel` | Optional Linux kernel integrity drift checker and eBPF/BPF-LSM execution guard (`execve` blocking correlated via `/proc/<pid>/stat` start time). |
| **`cau-console`** | **Proprietary** (commercial) | `cau-console`, `cau-agent` | Optional multi-agent management console: fleet pane, central policy distribution, cross-host incident correlation, RBAC/multi-tenancy, pull-only control queue, model registry governance, hash-chained audit log, backup/restore. |

```text
+------------------------------------------------------------------------------+
|  ENDPOINT HOST (Linux / macOS / Windows / Android) — MIT                     |
|                                                                              |
|  15 File Detectors + Fusion Lattice                                          |
|  + Runtime Planes: Process | Network/NDR | Persistence | Canary | Packages   |
|  + Optional cau-kernel BPF-LSM guard (MIT)                                   |
|  + On-Host Response: stop/kill | Quarantine Vault | Firewall netblock        |
|  + Tamper Protection: signed cau-selftest/v3 baseline + pinned SIEM address  |
+--------+-------------------------+-----------------------------+-------------+
         | OCSF / ECS / CEF /      | PQIC v1 + CAUQ v1 4-pkt FEC | cau-agent/v1
         | LEEF / GELF / OTLP      | (ICMPv4/v6, UDP, HTTPS/CF)  | (HMAC-SHA256
         v                         v                             v  pull-only)
+------------------+   +-------------------------+   +-------------------------+
| SIEM / Wazuh     |   | cau pq-icmp dashboard   |   | cau-console (Commercial)|
| (Free / MIT)     |   | (Free / MIT)            |   | Multi-tenant fleet UI,  |
| SPKI-pinned TLS  |   | Default-deny ACL +      |   | policies, control queue,|
| or UDP/TCP/HTTPS |   | Double 8-Digit TOTP +   |   | cau-audit/v1 hash chain,|
|                  |   | optional 2-admin quorum |   | offline Ed25519 licence |
+------------------+   +-------------------------+   +-------------------------+
```

**Core design invariants (enforced by CI tests in `source_gates_test.go`):**
- **Never dial into an endpoint:** Neither `cau pq-icmp dashboard` nor `cau-console` opens inbound connections to managed hosts; all control planes are pull-only or outbound-initiated.
- **Evidence gates response, never a single layer:** Under `cau defend`, automatic response only fires on a **CONFIRMED** incident (live malicious state, known-bad hash/YARA, or two independent planes agreeing). A single heuristic score alerts a human and never takes destructive action.
- **Fail-active against tamper:** Tampering with a rules file, feed, baseline, or `cau.conf` never turns `cau defend` off; the daemon retains the last trusted value and emits a top-score tamper incident (`defend.tamper.*`, T1562.001).
- **No silent degradation:** Missing resources, unreadable surfaces, or unavailable firewall/kernel capabilities are explicitly reported rather than treated as clean.

Full architecture details and trust boundaries live in [architecture.md](architecture.md).

---

## 2. Installation (All Platforms)

### 2.1 Requirements (Building from Source)

| Dependency | Version | Purpose |
|---|---|---|
| Go | 1.24+ | Single Go module build (`cau` and `cau-mcp`) |
| `libyara` + dev headers | 4.3+ | In-process YARA via `go-yara` (the `yara` CLI binary is not required) |
| `pkg-config` | any | Locates `libyara` flags for cgo |
| C compiler (`gcc` / `clang`) | any | cgo compilation for `libyara` |

Install build prerequisites:

```sh
# Debian / Ubuntu / Kali
sudo apt install golang-go libyara-dev pkg-config build-essential

# Fedora / RHEL
sudo dnf install golang yara-devel pkgconf-pkg-config gcc

# Arch Linux
sudo pacman -S --needed base-devel go yara pkgconf

# macOS (Homebrew)
brew install go yara pkg-config
```

### 2.2 Linux Packages (Fastest Supported Path)

Every official package is built, installed, and smoke-tested by CI against a known-malicious sample before release.

**Debian / Ubuntu / Kali Linux (`.deb`):**
```sh
# Install a downloaded GitHub release .deb
sudo apt install ./cau_<version>-1_amd64.deb

# Or subscribe to a signed APT repository
curl -fsSL https://<host>/pubkey.asc | sudo tee /usr/share/keyrings/cau.asc
echo 'deb [signed-by=/usr/share/keyrings/cau.asc] https://<host> stable main' \
    | sudo tee /etc/apt/sources.list.d/cau.list
sudo apt update && sudo apt install cau
```

**Build `.deb` locally from a checkout with `vendor/`:**
```sh
sudo apt install build-essential debhelper golang-go libyara-dev pkg-config
dpkg-buildpackage -us -uc
sudo apt install ../cau_*_amd64.deb
```

**Arch Linux (`PKGBUILD` / AUR):**
```sh
cd packaging/arch && makepkg -si
# Or once published in AUR:
yay -S cau
```

### 2.3 Build & Install from Source (Linux / macOS)

```sh
git clone https://github.com/s-b-repo/cau.git cau && cd cau
make build                             # builds ./cau and stamps version from git describe
sudo make install                      # installs to /usr/local (PREFIX=/usr/local)
```

For an unprivileged user-local install:
```sh
make install PREFIX=$HOME/.local
```

If Go or `libyara` are installed under `~/.local/go` and `~/.local/yara`, load the helper environment first:
```sh
source scripts/dev-env.sh
make build
```

What `make install` installs:

| Path | Contents |
|---|---|
| `$PREFIX/bin/cau`, `$PREFIX/bin/cau-mcp` | Scanner/agent binary and MCP server binary |
| `$PREFIX/share/cau/rules/*.yar` | Bundled YARA rule set |
| `$PREFIX/share/cau/signatures/hashes.txt` | Hash signature database |
| `$PREFIX/share/cau/signatures/fuzzy.txt` | Fuzzy-hash database (TLSH/ssdeep/imphash) |
| `$PREFIX/share/man/man1/cau*.1` | Manual pages (`man cau`, `man cau-mcp`) |
| `$PREFIX/share/{bash-completion,zsh,fish}/...` | Shell completions |

Optional systemd units, agent configuration, logrotate policy, and KDE/desktop notifications:
```sh
sudo make install-systemd PREFIX=/usr
sudo systemd-sysusers /usr/lib/sysusers.d/cau.conf   # creates unprivileged 'cau' user
sudo make install-config                             # /etc/cau/cau.conf
sudo make install-logrotate                          # /etc/logrotate.d/cau
```

Generate shell completions manually if needed:
```sh
cau completion bash       > /etc/bash_completion.d/cau
cau completion zsh        > /usr/share/zsh/site-functions/_cau
cau completion fish       > /usr/share/fish/vendor_completions.d/cau.fish
cau completion powershell > cau.ps1
```

### 2.4 macOS (Intel & Apple Silicon)

Desktop release archives statically link `libyara` and its crypto dependency. Signed `.pkg` installers are published only when Apple Developer ID signing is enabled (never unsigned).

1. **Signed `.pkg` (when available):**
   ```sh
   pkgutil --check-signature cau-<version>-darwin-arm64.pkg
   sudo installer -pkg cau-<version>-darwin-arm64.pkg -target /
   ```
   Installs binaries and resources to `/Library/Application Support/CAU`, registers the `org.cau.defend` launchd daemon in report-only mode, and writes logs to `/var/log/cau`. Uninstall with `sudo "/Library/Application Support/CAU/uninstall.sh"`.

2. **Release tarball + `launchd` service:**
   - Extract `cau`, `cau-mcp`, `rules/`, and `signatures/` into a root-owned `/Library/Application Support/CAU`.
   - Place `org.cau.defend.plist` in `/Library/LaunchDaemons` (`root:wheel`, mode `0644`) and create `/var/log/cau` (`0700`).
   - Load and inspect:
     ```sh
     sudo launchctl bootstrap system /Library/LaunchDaemons/org.cau.defend.plist
     sudo launchctl print system/org.cau.defend
     sudo launchctl bootout system/org.cau.defend
     ```
   - On macOS, `--respond stop` freezes confirmed processes (`task_suspend`/`SIGSTOP`), `--respond kill` terminates them (`task_terminate`/verified `SIGKILL` fallback under SIP/Hardened Runtime), `--netblock` uses the opt-in CAU PF anchor + launchd firewall broker (see [network.md](network.md#macos-pf)), `cau notify` uses macOS Notification Center inside the GUI user session (default log `/private/var/log/cau/incidents.jsonl` is root-only `0700`/`0600`), and `cau hwid` reads IORegistry.
   - Real-time monitoring uses **FSEvents** (async post-event, not inline `EndpointSecurity` blocking; `EndpointSecurity`/`NetworkExtension` require Apple-approved entitlements). Grant **Full Disk Access** (or deploy `packaging/macos/mdm/org.cau.fda-pppc.mobileconfig` via MDM) so cron tabs, user `Downloads`, and TCC databases are not reported as incomplete.
   - A universal (`arm64` + `x86_64`) payload helper lives at `scripts/build-macos-universal.sh`, and a Homebrew formula template lives at `packaging/macos/homebrew/cau.rb.in`.

### 2.5 Windows (x64 & ARM64)

1. **Signed `.msi` (when available):**
   Verify with `Get-AuthenticodeSignature <package.msi>`, then install via `msiexec.exe /i <package.msi>` from an elevated prompt. Installs `CauDefend` under `C:\Program Files\CAU` in report-only mode with logs in `C:\Program Files\CAU\Logs`.

2. **Release ZIP + Windows Service (`CauDefend`):**
   Extract into an administrator-writable-only directory (`C:\Program Files\CAU`) keeping `rules\` and `signatures\` alongside `cau.exe`. From elevated PowerShell:
   ```powershell
   $binary = 'C:\Program Files\CAU\cau.exe'
   $logs = 'C:\Program Files\CAU\Logs'
   New-Item -Force -ItemType Directory -Path $logs
   $command = '"' + $binary + '" --windows-service "' + $logs + '" --report-only'
   New-Service -Name CauDefend -BinaryPathName $command -StartupType Automatic
   Start-Service -Name CauDefend
   Get-Service -Name CauDefend
   ```
   Remove `--report-only` once baselined to arm active response: `--respond stop` uses `NtSuspendProcess`, `--netblock` uses a temporary Windows Filtering Platform (WFP) session, `cau notify` delivers Windows Toast alerts, and `cau hwid` reads WMI.

### 2.6 Android (`adb shell` & Termux)

Per-device Android archives (`arm64` phones, `amd64` emulators) include `cau`, `cau-mcp`, `rules/`, `signatures/`, `cau.conf`, and `install-android.sh`.

```sh
tar -xzf cau-<version>-android-arm64.tar.gz -C cau-android && cd cau-android
./install-android.sh adb /data/local/tmp/cau      # recommended: adb shell sees beyond app sandbox
# OR on-device inside Termux:
./install-android.sh termux
```

Run checks over `adb shell`:
```sh
adb shell '/data/local/tmp/cau/cau capabilities'
adb shell '/data/local/tmp/cau/cau ps'
adb shell '/data/local/tmp/cau/cau net'
adb shell '/data/local/tmp/cau/cau scan --rules /data/local/tmp/cau/rules /sdcard/Download'
```

**Android notes:** Inside Termux (unprivileged app sandbox), Android restricts cross-app `/proc` and socket visibility so `cau ps`, `cau net`, `cau persist`, and `cau inventory` honestly report partial coverage rather than clean. `cau defend` watches `/data/local/tmp`, `/sdcard/Download`, and `/sdcard/Documents` via inotify; `cau net --respond block` uses `nftables`/`iptables` when rooted; `libyara` is built without OpenSSL (custom rules importing `hash` or `pe` signatures will not compile). Build from source with `ANDROID_NDK_HOME=<ndk> make build-android ANDROID_ARCH=arm64`.

### 2.7 Verifying Releases & Binaries

Tagged releases publish a signed `SHA256SUMS` + `SHA256SUMS.sig` (Ed25519 or `cau-hybrid-v1` Ed25519 + ML-DSA-65), `release-pubkey.hex`, CycloneDX `.cdx.json` SBOMs, and signed `integrity.json`. Verify offline before trusting a binary:

```sh
# Verify the cau binary itself against the signed release manifest
cau verify-self --from dist --pubkey release-pubkey.hex --name cau-v0.1.0-linux-amd64

# Verify any downloaded tarball or package against SHA256SUMS
sha256sum --check --ignore-missing SHA256SUMS

# Generate a reproducible CycloneDX SBOM from the installed binary's build info
cau bundle sbom --output cau.cdx.json
```

### 2.8 Resource Discovery Order

`cau` and `cau-mcp` locate `signatures/hashes.txt`, `rules/`, and `signatures/fuzzy.txt` in strict priority order (first existing wins):

1. Explicit CLI flag (`--db`, `--rules`, `--fuzzy-db`)
2. Environment variable (`CAU_SIGNATURES`, `CAU_RULES`, `CAU_FUZZY`)
3. Next to the executable (`<dir-of-cau>/signatures/hashes.txt`, `<dir-of-cau>/rules`)
4. Share directory relative to executable (`<dir-of-cau>/../share/cau/...`)
5. `/usr/local/share/cau` then `/usr/share/cau`
6. Current working directory

A missing hash signature database is fatal (exit `3`); missing YARA rules or fuzzy database disables that detector with an explicit stderr warning.

---

## 3. Configuration (`/etc/cau/cau.conf` & Environment Variables)

### 3.1 Precedence & Safety Rules

Configuration resolves in strict order:
1. **Built-in defaults** (active defense enabled in `cau defend`)
2. **`/etc/cau/cau.conf`** (or `--config <path>`) — the **only** source that can be cryptographically signed into the `cau selftest` baseline
3. **Command-line flags** — always win over the file for interactive overrides

**Security rules enforced on `/etc/cau/cau.conf`:**
- Must **not** be a symlink (refused to prevent post-check repointing).
- Must be owned by the daemon's user (`root` for `cau-defend.service`) and **never** group-writable or world-writable (`chmod 0644` or `0600`, `chown root:root`).
- **Important `--report-only` nuance:** If `cau.conf` is corrupted, unreadable, or fails ownership/mode checks, the agent refuses to trust the file, raises `defend.tamper.config-unusable`, and falls back to built-in defaults (which defend). Therefore, on a host that must **never** take active response even if `cau.conf` is damaged, put `--report-only` on the service's `ExecStart` command line rather than relying solely on `report-only = true` in `cau.conf`.

### 3.2 Complete `/etc/cau/cau.conf` Key Reference

| Key | Default | Values / Format | Description |
|---|---|---|---|
| `siem` | *(empty)* | IP, host, `host:port`, or URL | Target SIEM address. A bare IP/host (e.g. `10.0.0.5`) expands to `https://10.0.0.5:55000` (Wazuh Manager API). **Pinned** in the `selftest` manifest so editing `cau.conf` cannot redirect or silence alerts. |
| `siem-user` | *(empty)* | string | Wazuh Manager API username. |
| `siem-password-env` | `WAZUH_PASSWORD` | env var name | Name of the environment variable holding the SIEM password (never stored in `cau.conf` or argv). Supply via a `0600 root:root` `EnvironmentFile=/etc/cau/forward.env`. |
| `siem-ca` | *(empty)* | file path | PEM CA bundle trusted for the SIEM manager's TLS certificate. |
| `siem-cert-pin` | *(empty)* | comma-separated SHA-256 SPKI pins (`sha256/<b64>` or hex) | Pins the SIEM server's (or private CA's) DER SubjectPublicKeyInfo SHA-256 in addition to normal TLS validation. Survives cert renewal when key is retained; list multiple pins for zero-downtime key rotation. |
| `siem-insecure` | `false` | `true` / `false` | Skip TLS verification and allow plain `http://` (lab testing only). |
| `respond` | `stop` | `stop`, `kill`, `none` | Process response for confirmed incidents. `stop` freezes processes (`SIGSTOP` / `NtSuspendProcess`) preserving forensic memory; `kill` terminates permanently. |
| `quarantine` | `true` | `true` / `false` | Move confirmed malicious files into the XOR-masked, SHA-256-sealed quarantine vault. |
| `quarantine-store` | *(OS user data dir)* | absolute directory path | **Set `/var/lib/cau/quarantine` when running `cau-defend.service`!** Under systemd `ProtectSystem=strict`, `/root` is read-only whereas `/var/lib/cau` is listed in `ReadWritePaths`. |
| `block-exe` | `true` | `true` / `false` | Instruct `cau-kernel` (BPF-LSM) to block execution of confirmed files; skipped with a startup log line if `cau-kernel` is absent or lacks `CAP_BPF`. |
| `netblock` | `true` | `true` / `false` | Drop confirmed incident peers in CAU's own firewall table (`inet cau` nftables / iptables / WFP / macOS PF) with automatic kernel TTL expiry. Never blocks loopback, self IPs, default gateways, or DNS resolvers. |
| `report-only` | `false` | `true` / `false` | Disable all response actions (detect, log, and forward only). |
| `exclude` | *(none)* | absolute directory paths (repeatable or comma-separated) | Directories excluded from file scanning and response (e.g. a malware analyst's lab corpus). **Config-only** (no CLI flag) so exclusions are signed into the baseline. **Refuses `/` and all persistence-audit trees** (`/etc/cron*`, `/etc/systemd`, `/etc/pam.d`, `/etc/sudoers*`, `/etc/profile*`, `/etc/ld.so*`, etc.); attempting to exclude a protected tree is treated as tampering. |
| `feed` | *(auto-discovered)* | file path | Path to local abuse-intel threat feed (e.g. `/var/lib/cau/feed.txt`). Verified against the integrity baseline on every reload. |

### 3.3 Environment Variables

| Variable | Used By | Purpose |
|---|---|---|
| `CAU_SIGNATURES` | `cau`, `cau-mcp` | Override path to `hashes.txt` |
| `CAU_RULES` | `cau`, `cau-mcp` | Override path to YARA `rules/` directory |
| `CAU_FUZZY` | `cau`, `cau-mcp` | Override path to `fuzzy.txt` |
| `CAU_SIGNERS` | `cau` | Override path to abused code-signer blocklist |
| `CAU_QUARANTINE_DIR` | `cau quarantine` | Override default quarantine vault path |
| `CAU_MODEL_PUBKEY` | `cau model` | Trusted public key for verifying the model registry |
| `CAU_SIEM` | `cau defend` | Override SIEM target address |
| `WAZUH_PASSWORD` | `cau defend`, `cau scan` | Default password env var for Wazuh Manager API |
| `CAU_DASHBOARD_TOKEN` | `cau pq-icmp`, `cau defend` | Optional Bearer token for PQ-ICMP HTTP/HTTPS fallback auth |
| `CF_ACCESS_CLIENT_ID` | `cau pq-icmp`, `cau defend` | Cloudflare Access Service Token ID for tunneled dashboards |
| `CF_ACCESS_CLIENT_SECRET` | `cau pq-icmp`, `cau defend` | Cloudflare Access Service Token Secret |

### 3.4 Production `/etc/cau/cau.conf` Example & SPKI Pin Extraction

Extract your Wazuh manager's SPKI pin:
```sh
openssl s_client -connect wazuh.example.com:55000 </dev/null 2>/dev/null \
  | openssl x509 -pubkey -noout \
  | openssl pkey -pubin -outform der \
  | openssl dgst -sha256 -binary | base64
```

Create `/etc/cau/forward.env` (`0600 root:root`):
```sh
sudo install -m 0600 -o root -g root /dev/null /etc/cau/forward.env
printf 'WAZUH_PASSWORD=replace-with-api-password\n' | sudo tee /etc/cau/forward.env >/dev/null
```

Write `/etc/cau/cau.conf` (`0644 root:root`):
```ini
siem              = 10.0.0.5
siem-user         = cau-agent
siem-password-env = WAZUH_PASSWORD
siem-ca           = /etc/cau/wazuh-ca.pem
siem-cert-pin     = sha256/K7tbT0d3kEHgKqkTSL4L0xNfz7pQBHJ+Zq0Xq8kVn1A=

respond           = stop
quarantine        = true
quarantine-store  = /var/lib/cau/quarantine
block-exe         = true
netblock          = true
report-only       = false

# Optional: exclude an isolated research directory (never / or persistence trees)
# exclude         = /srv/malware-lab
feed              = /var/lib/cau/feed.txt
```

**Always re-record the integrity baseline after editing `/etc/cau/cau.conf`!**

---

## 4. Anti-Tamper, Signed Baselines, Updates & Services

### 4.1 Integrity Baselines & Build-Time Trust Pinning (`cau selftest`)

`cau selftest --record` writes a canonical `cau-selftest/v3` JSON manifest (`integrity.json` next to the signature DB by default) recording SHA-256 digests of:
- Hash signature DB, YARA rules directory, fuzzy-hash DB
- Threat-intel feed
- `/etc/cau/cau.conf` + **pinned SIEM destination**
- The `cau` binary itself (and optional canary manifest / `cau-kernel` guard artifacts)

Generate an offline signing keypair (keep the private key **off** the monitored host — use `--hybrid` for dual Ed25519 + ML-DSA-65):
```sh
# On an offline/admin signing machine:
cau bundle keygen --out ./signing-keys --hybrid

# Record and sign the baseline (pass private key via removable media or CI):
sudo cau selftest --record --sign-key ./signing-keys/release.key

# Verify against the public key on the host:
sudo cau selftest --pubkey ./signing-keys/release.pub
```

**Strongest anti-tamper hardening:** Compile the trusted public key directly into the binary so an attacker with root cannot swap a pubkey file on disk:
```sh
make build SELFTEST_PUBKEY="$(cat ./signing-keys/release.pub)"
```

What happens when drift is detected while `cau defend` is running:
- **Feed tampered:** Refused on reload; last valid feed stays active; raises `defend.tamper.*` incident.
- **SIEM redirected in `cau.conf`:** Daemon ignores the tampered address, keeps forwarding to the pinned SIEM address from the signed baseline, and raises `defend.tamper.siem-redirected`.
- **Rules, DB, binary, or baseline corrupted/missing:** Daemon keeps running with whatever remains intact and emits top-score `defend.tamper.*` incidents (MITRE ATT&CK `T1562.001`).

### 4.2 Signed Updates & Threat Feeds (`cau update`, `cau feed`, `cau intake`)

```sh
# Install a signed signature-DB update bundle (refuses bad signatures AND rollbacks!)
sudo cau update --url https://releases.example.com/cau-db/ --pubkey /etc/cau/release.pub

# Air-gapped local bundle update
sudo cau update --from /mnt/usb/cau-update/ --pubkey /etc/cau/release.pub

# Update the local abuse-intel feed and re-sign the baseline so it is not flagged as drift
sudo cau feed update --sign-key /mnt/usb/release.key

# Ingest external intel feeds (STIX, MISP, MalwareBazaar, LOLDrivers, TAXII 2.1)
cau intake --format stix --input ./indicators.json --db /usr/local/share/cau/signatures/hashes.txt
```

`cau update` stores `<db>.manifest` and `<db>.bak` next to the database and enforces a strictly monotonic bundle timestamp unless `--allow-downgrade` is explicitly passed.

### 4.3 Linux `systemd` Services & Desktop Alerts

CAU ships three Linux systemd workflows:

| Unit | Runs As | Purpose |
|---|---|---|
| `cau-defend.service` | `root` (hardened sandbox) | Continuous multi-plane real-time EDR (`cau defend`). Grants `CAP_NET_RAW` + `AF_PACKET` for passive Linux packet capture and writes `/var/log/cau/defend.jsonl` (`0600`). |
| `cau-scan.timer` / `cau-scan.service` | `cau` (unprivileged) | Scheduled periodic filesystem scan (disabled by default). |
| `cau-daemon.service` | `cau` (unprivileged) | Interval-based file scanner (`cau scan --interval ...`). |

**Two critical `cau-defend.service` hardening checks:**
1. **Quarantine vault path:** Set `quarantine-store = /var/lib/cau/quarantine` in `/etc/cau/cau.conf` (or add `--quarantine-store /var/lib/cau/quarantine` in a systemd drop-in). Because `ProtectSystem=strict` makes `/root` read-only, leaving the default vault path causes silent quarantine failure on packaged installs.
2. **Kernel guard (`cau-kernel`) access:** If you run `cau-kernel` alongside `cau-defend.service` for `--block-exe`, add a drop-in granting `CAP_BPF` and allowing `bpf(2)` (see `packaging/systemd/README.md`).

Enable and monitor:
```sh
sudo systemctl enable --now cau-defend.service
sudo systemctl status cau-defend.service
sudo journalctl -u cau-defend.service -f
```

**Desktop notifications (KDE Plasma / GNOME / freedesktop):**
```sh
sudo make install-kde
sudo usermod -aG cau-alerts "$USER"   # log out and back in
cau notify --once --dry-run           # verify reading /var/log/cau/defend.jsonl
```
`cau notify` escapes markup, reveals Unicode spoofing characters (e.g. RLO overrides), exposes no clickable actions, and speaks directly to D-Bus without spawning external helpers.

### 4.4 Recommended Day-1 Host Rollout

1. Install CAU and verify providers: `cau capabilities` and `cau honesty`.
2. Start in observation mode: `sudo cau defend --report-only --once` (check for any benign lab directories needing `exclude =` in `/etc/cau/cau.conf`).
3. Plant ransomware/tamper decoys: `sudo cau canary plant --dir /srv/share/.decoys --manifest /var/lib/cau/canary.json`.
4. Configure `/etc/cau/cau.conf` (including `quarantine-store = /var/lib/cau/quarantine` and optional SIEM/PQ-ICMP settings).
5. Sign the integrity baseline: `sudo cau selftest --record --sign-key <offline-key>`.
6. Enable `cau-defend.service` (optionally with `--report-only` for 24–72 hours first, then remove `--report-only` to arm active containment).

---

## 5. Scanning, Runtime Defense, SIEM Forwarding & Cross-Host Telemetry

### 5.1 File Scanning & CI/CD Recipes (`cau scan`)

Exit codes are consistent across CI and automation:
- `0`: clean (nothing at or above `--fail-on`)
- `1`: detection at or above `--fail-on` (`malicious`, `heuristic`, `clean`, or `none`)
- `2`: completed with partial coverage (unreadable files or incomplete packet capture)
- `3`: execution error (missing DB, invalid config, I/O failure)
- `4`: invalid CLI usage

```sh
# Basic recursive scan
cau scan --dir ./downloads

# GitHub Code Scanning / SARIF (never fail the build step before upload)
cau scan ./dist --format sarif --output cau.sarif --fail-on none

# Strict CI gate: fail on SUSPICIOUS (heuristic) or MALICIOUS
cau scan ./build --format json --fail-on heuristic --quiet

# Emit OCSF Detection Findings or a STIX 2.1 bundle
cau scan ./dist --format ocsf --output findings.json
cau scan ./dist --format stix --output bundle.stix.json
```

### 5.2 Live Runtime, Firmware, Boot & Posture Commands

```sh
cau ps                                         # inspect live processes (fileless, masquerade, injection, net shells)
sudo cau ps --respond stop                     # freeze confirmed malicious processes (memory preserved)
sudo cau persist                               # audit cron, systemd, preload, SSH keys, sudoers, PAM, SUID, autostart
sudo cau net                                   # sockets, resolver policy, passive Linux NDR advisories
sudo cau net --respond block --block-ttl 30m   # block confirmed peers in 'inet cau' table with kernel TTL expiry
sudo cau net blocks                            # inspect active CAU firewall blocks
sudo cau net clear                             # remove only CAU's own firewall table/chains
sudo cau net dns                               # inspect resolver config and verify expected nameservers
cau firmware ./bios.rom --implants known.txt   # UEFI firmware volume inventory, checksum integrity, YARA on PE modules
cau firmware scan ./router-fw.bin              # extract squashfs/cramfs/jffs2/ext/FAT/tar/zip/uImage and scan members
sudo cau boot-scan                             # strictly read-only MBR/GPT/ESP/Secure Boot/WPBT/option ROM audit
sudo cau hwid --record /var/lib/cau/hwid.json  # baseline DMI, NICs, TPM PCRs, entropy source (--check compares)
cau posture --format json                      # firewall + disk encryption posture (Linux/macOS/Windows)
cau inventory --format json                    # registered OS packages/software inventory
cau patches --format json                      # cached OS update & reboot readiness assessment
cau installed                                  # audit installed dpkg/pacman maintainer scripts for root tradecraft
cau peel --stream --jobs 8 ./samples/*         # parallel multi-layer base/rot/Caesar/compression de-obfuscator
cau quarantine list --format json              # inspect integrity-sealed quarantine vault
cau quarantine restore <id> --to ./restored    # fail-closed SHA-256-verified restore
```

### 5.3 Wazuh & Generic SIEM Forwarding (Free / MIT)

CAU supports **14 SIEM/lake formats** (`ocsf`, `ecs`, `cef`, `leef`, `gelf`, `syslog`, `syslog-ecs`, `syslog-cef`, `syslog-leef`, `otlp`, `stix`, `sarif`, `json`, `text`) and delivers over `udp://`, `tcp://`, `tls://`, or `https://` (`--sink-url`) as well as directly to the **Wazuh Manager REST API** (`--wazuh-url` or `siem =` in `cau.conf`).

```sh
# One-shot scan forwarded to Wazuh Manager
WAZUH_PASSWORD=... cau scan ./dist \
  --wazuh-url https://wazuh.example.com:55000 \
  --wazuh-user cau-agent --wazuh-password-env WAZUH_PASSWORD \
  --wazuh-ca /etc/cau/wazuh-ca.pem

# One-shot scan forwarded to a generic TLS/HTTPS SIEM collector in ECS or CEF
cau scan ./dist --sink-url tls://siem.example.com:6514 --sink-format syslog-cef

# Continuous defend daemon forwarding to Wazuh (configured in signed /etc/cau/cau.conf)
sudo cau defend
```

Forwarding runs on an isolated goroutine with a bounded queue (`--forward-queue`, default `4096`, oldest evicted if full), exponential backoff, and partial-tail retry so detection never blocks on network outages and duplicate events are avoided (`finding_info.uid` deduplicates re-raised incidents).

### 5.4 Cross-Host Telemetry Ingestion (`--ingest`)

Feed incidents from other CAU hosts, OCSF firewalls/IDS, or plain JSONL sensors into `cau defend`:

```sh
sudo cau defend --ingest /var/spool/cau-remote/ --ingest-max-age 24h
```

Remote telemetry joins local events by **peer IP address** and adds confirmed remote peers to the local network watchlist so sub-threshold local connections surface immediately. Remote evidence **corroborates** — it never triggers local kill/quarantine on remote PIDs or paths.

---

## 6. PQ-ICMP Zero-Trust Management Dashboard & Remote Agents (Free / MIT)

CAU ships a built-in, MIT-licensed **Post-Quantum Multi-Channel Transport & Zero-Trust Management Dashboard** (`cau pq-icmp`) for dedicated LAN, Internet, or Cloudflare Tunnel servers:

- **End-to-end hybrid PQ encryption:** `ML-KEM-1024 + X25519 + HKDF-SHA256 + AES-256-GCM` (`PQIC` v1) using Go's standard library only.
- **4-packet QUIC-style FEC (`CAUQ` v1):** Every encrypted message is split into `3` data shards + `1` XOR parity shard across up to 16 parallel channels; any 1 of 4 lost or corrupted packets recovers 100% losslessly.
- **Multiple carriers:** Raw `icmp` (IPv4), `icmp6` (IPv6), `udp`, or `https` (including **Cloudflare Tunnel `cloudflared`** with zero inbound firewall ports).
- **True Zero-Trust Control Plane:** Passwordless **Double 8-Digit TOTP** (*Fail-Anywhere-Restart*, HMAC-SHA256, 30s period, single-use codes, NIST rate limiting), deny-by-default role & agent-glob ACLs, optional **2-admin dual-control quorum** for `mass_quarantine`/`mass_allow`, and hash-chained audit logs.

### 6.1 Automated First-Time Server Deployment (Recommended)

Run on a dedicated Linux dashboard server (supports `--mode cloudflare`, `lan`, or `internet`):

```sh
# Automated script (creates dedicated OS user, 0700 state dir, keys, ACL, TOTP URIs, systemd, cloudflared, agent-bundle/)
sudo ./packaging/deploy/deploy-dashboard.sh \
  --mode cloudflare \
  --hostname cau-dash.example.com \
  --tunnel-id 11111111-2222-3333-4444-555555555555 \
  --admin alice --admin2 bob --quorum 2
```

Or invoke the built-in Go subcommand directly (identical fail-closed generation; refuses to overwrite existing keys/ACL unless `--force` is passed):

```sh
sudo cau pq-icmp deploy \
  --dir /etc/cau/dashboard \
  --mode cloudflare \
  --hostname cau-dash.example.com \
  --tunnel-id 11111111-2222-3333-4444-555555555555 \
  --admin alice --admin2 bob --quorum 2
```

**Exposure profiles (`--mode`):**
- `cloudflare` (default): Dashboard binds loopback `127.0.0.1:8443`, carrier `--transport none`, exposed strictly through outbound `cloudflared`.
- `lan`: Dashboard binds `0.0.0.0:8443` with raw `icmp` carrier (or `--transport udp` if raw ICMP is restricted).
- `internet`: Dashboard binds `0.0.0.0:8443` behind TLS reverse proxy or UDP/HTTPS transport; pair with `--cidrs` to restrict admin source IPs.

### 6.2 Manual Setup, ACLs & Double 8-Digit TOTP Enrollment

```sh
# 1. Generate hybrid PQ keypair (writes dashboard.key [0600] and dashboard.pub [0644])
cau pq-icmp keygen --out /etc/cau/dashboard/dashboard

# 2. Initialize deny-by-default ACL with 2-admin quorum for mass commands
cau pq-icmp acl init --file /etc/cau/dashboard/acl.json --quorum 2

# 3. Enroll operators (roles: viewer, auditor, responder, admin)
cau pq-icmp acl add-user --file /etc/cau/dashboard/acl.json --user alice --role admin --agents "*" --cidrs "10.0.0.0/8"
cau pq-icmp acl add-user --file /etc/cau/dashboard/acl.json --user bob   --role admin --agents "*" --cidrs "10.0.0.0/8"
cau pq-icmp acl add-user --file /etc/cau/dashboard/acl.json --user soc1  --role responder --agents "workstations/*"
```

**CRITICAL enrollment rule:** `add-user` and `deploy` output TWO distinct `otpauth://` URIs per user (`L1` and `L2`, 8-digit, 30s, `SHA256`). Scan `L1` onto **Device A** and `L2` onto a **separate Device B**, verify codes work, and **immediately shred** `/etc/cau/dashboard/enrollment-uris.txt` (`shred -u /etc/cau/dashboard/enrollment-uris.txt`).

Revoke an operator immediately at any time:
```sh
cau pq-icmp acl revoke --file /etc/cau/dashboard/acl.json --user soc1
```

Start the dashboard manually (or via the generated `cau-dashboard.service`):
```sh
cau pq-icmp dashboard \
  --key /etc/cau/dashboard/dashboard.key \
  --acl /etc/cau/dashboard/acl.json \
  --audit-log /etc/cau/dashboard/audit.jsonl \
  --log /etc/cau/dashboard/alerts.jsonl \
  --http 127.0.0.1:8443 \
  --transport none \
  --cf-tunnel-hostname cau-dash.example.com
```

### 6.3 Cloudflare Tunnel (`cloudflared`) & Cloudflare Access

Generate ingress YAML and a hardened `cloudflared-cau.service` unit:
```sh
cau pq-icmp tunnel config \
  --hostname cau-dash.example.com \
  --tunnel-id 11111111-2222-3333-4444-555555555555 \
  --service http://127.0.0.1:8443 \
  --credentials-file /etc/cloudflared/11111111-2222-3333-4444-555555555555.json \
  --systemd
```

For defense-in-depth at the Cloudflare edge, enable Cloudflare Access and add `--cf-access-aud <aud-tag> --cf-require-access` on `cau pq-icmp dashboard`. Agents authenticate through Access via service token environment variables (`CF_ACCESS_CLIENT_ID` and `CF_ACCESS_CLIENT_SECRET`), while operators still complete CAU's Double 8-Digit TOTP inside the tunnel.

### 6.4 Onboarding Remote Endpoint Agents

Copy the generated `agent-bundle/dashboard.pub` (NEVER `dashboard.key`!) and its printed SHA-256 fingerprint to each managed endpoint.

**Linux / macOS / Android Termux:**
```sh
sudo ./packaging/deploy/deploy-agent.sh \
  --target https://cau-dash.example.com \
  --pubkey ./dashboard.pub \
  --pubkey-sha256 <64-hex-sha256> \
  --transport https \
  --channels 4 \
  --install-systemd
```
This verifies `dashboard.pub` against `--pubkey-sha256`, sends an encrypted 4-packet QUIC-FEC onboarding test alert, and installs `cau-pq-agent.service` running:
```sh
cau defend --pq-icmp-target https://cau-dash.example.com \
  --pq-icmp-pubkey /etc/cau/agent/dashboard.pub \
  --pq-icmp-transport https --pq-icmp-channels 4
```

**Windows (PowerShell):**
```powershell
.\packaging\deploy\deploy-agent.ps1 `
  -Target "https://cau-dash.example.com" `
  -PubKey ".\dashboard.pub" `
  -PubKeySha256 "<64-hex-sha256>" `
  -Transport "https" `
  -Channels 4 `
  -InstallTask
```
Registers and starts the `CAU-PQ-Agent` scheduled task running as `SYSTEM`.

### 6.5 Operating the Dashboard (Fetch, Commands, Quorum & Relays)

```sh
# Send a manual encrypted test alert
cau pq-icmp send --target https://cau-dash.example.com --pubkey /etc/cau/agent/dashboard.pub \
  --transport https --channels 4 --message '{"event":"healthcheck"}'

# Fetch alerts end-to-end PQ-encrypted (fresh ephemeral ML-KEM-1024 + X25519 exchange per request)
cau pq-icmp fetch --url https://cau-dash.example.com --user alice --totp1 12345678 --totp2 87654321 --limit 50

# Issue a serious command (mass_quarantine, mass_allow, quarantine, allow, isolate, kill)
cau pq-icmp command --url https://cau-dash.example.com \
  --user alice --totp1 11223344 --totp2 55667788 \
  --action mass_quarantine --targets "workstations/*" \
  --artifact "sha256:e3b0c442..." --reason "IR-2026-42"

# Second admin approves a pending quorum=2 command (different operator, fresh Double-TOTP)
cau pq-icmp command --url https://cau-dash.example.com \
  --user bob --totp1 22334455 --totp2 66778899 \
  --approve <command-id>
```

**Tiered/air-gapped relay:** Pass `--relay-target <upstream> --relay-pubkey <upstream.pub> --relay-transport https --relay-channels 4` to a site-level `cau pq-icmp dashboard` to re-encrypt and forward alerts upstream to a central SOC dashboard.

---

## 7. Commercial Multi-Agent Console & Fleet Relay (`cau-console` & `cau-agent`)

For organizations managing multi-tenant fleets with central policy revisions, cross-host incident correlation, RBAC/SSO, control queues, and backup/restore, deploy the sibling **`cau-console`** repository alongside the free `cau` agents.

### 7.1 Building & Bootstrapping `cau-console`

```sh
cd ../cau-console
make build

# Create the platform tenant's first owner (generated password prints ONCE)
./cau-console --state /var/lib/cau-console --bootstrap --user operator
```

`cau-console` refuses to start without an owner account and refuses to bind a non-loopback address without TLS configured (in v0.2.0, place TLS termination in a reverse proxy on the same host and bind `cau-console` to `127.0.0.1:8443`; see `cau-console/docs/deployment.md`).

### 7.2 Running `cau-console` with Offline Licence & Reverse Proxy TLS

```sh
./cau-console \
  --listen 127.0.0.1:8443 \
  --state /var/lib/cau-console \
  --licence /etc/cau-console/licence.json \
  --vendor-key <hex-or-base64-ed25519-public-key>
```

- **State layout:** `<state>/console.db` (SQLite, WAL mode, `0600`). Back up cleanly using the console's own backup/restore endpoints (`enterprise` plan) or `sqlite3 console.db ".backup ..."` — never `cp` a live WAL file.
- **Systemd service:** See `cau-console/packaging/systemd/cau-console.service` and `cau-console/docs/deployment.md` (note: align `--state` and `ReadWritePaths` to the same directory and keep `--listen 127.0.0.1:8443` behind nginx/Caddy/HAProxy TLS).
- **Dashboard UI:** Embedded single-page UI served directly from `/` (7 views: Fleet, Incidents, Policy, Content, Controls, Audit, Admin).

### 7.3 Provisioning & Running `cau-agent` Fleet Relays

`cau-agent` is a thin pull-only relay that invokes the local MIT `cau` binary and speaks the HMAC-SHA256 `cau-agent/v1` protocol to `cau-console`.

1. Enroll an agent through the console API (`POST /api/v1/agents`) or UI to receive its `agent_id` and 256-bit hex secret.
2. Run `cau-agent` on the endpoint alongside `/usr/bin/cau`:
   ```sh
   ./cau-agent \
     --console https://console.example.com \
     --agent-id ag-0123456789abcdef \
     --secret <64-char-hex-secret> \
     --cau /usr/bin/cau \
     --interval 60s
   ```
   Every HTTP request is signed with `cau-agent-req/v1` headers (`X-CAU-Agent-ID`, `X-CAU-Agent-Timestamp`, `X-CAU-Agent-Nonce`, `X-CAU-Agent-Sig` over `HMAC-SHA256(secret, "cau-agent-req/v1\n<METHOD>\n<request_uri>\n<agent_id>\n<timestamp>\n<nonce>\n<sha256-hex-of-body>\n")`, 5-minute clock skew, 10-minute nonce replay cache), and push payloads additionally carry `cau-agent/v1` HMAC-SHA256 signatures.

### 7.4 Offline Licence Verification & Hash-Chained Audit Log

- **No phone-home licensing:** `cau-console` validates `--licence` purely offline against `--vendor-key` (Ed25519). Without a licence file it runs in an unauthenticated-for-licence **14-day, 5-seat `basic` trial**; expired or invalid signatures fail closed (`402 Payment Required`) on gated capabilities while keeping `GET /api/v1/audit/verify`, `GET /api/v1/licence`, and session login accessible.
- **Verify the audit chain anytime:** `GET /api/v1/audit/verify` recomputes the entire `cau-audit/v1` SHA-256 hash chain from sequence 1 and reports the first tampered entry if any byte changed.

---

## 8. MCP Server (`cau-mcp`) & Signed Model Registry (`cau model`)

### 8.1 Model Context Protocol Server (`cau-mcp`)

`cau-mcp` exposes the full 15-detector CAU engine to AI agents and IDEs over JSON-RPC 2.0, strictly confined to an explicit `--root` allowlist (symlinks escaping the root are rejected; files over `--max-bytes`, default 256 MiB, are refused; inline `yara_test_rule` disables `include`).

**Stdio transport (default — MCP client config):**
```json
{
  "mcpServers": {
    "cau": {
      "command": "cau-mcp",
      "args": ["--root", "/srv/samples"]
    }
  }
}
```

**Loopback Streamable HTTP transport (`/mcp`):**
```sh
cau-mcp --root /srv/samples --http 127.0.0.1:8923
```
Browser requests carrying a non-loopback `Origin` header are refused with `403 Forbidden`. Full tool/resource/prompt catalog in [mcp.md](mcp.md).

### 8.2 Signed Model Registry & Isolated Inference Sidecar (`cau model`)

CAU enforces an architectural wall (`TestNoInferenceInEngine` in `source_gates_test.go`): the core `cau` engine never executes ML runtimes in-process. Models are tracked in a signed registry (each with digest, SBOM, and model card) and scored across an isolated Unix domain socket (`/run/cau-model.sock`) by a separate sidecar process:

```sh
cau model list
cau model verify --registry models/registry.json --sig models/registry.sig --pubkey release.pub
cau model card --model embedder@1.2.0
cau model promote --model embedder@1.2.0
cau model score --model embedder@1.2.0 --file ./sample.bin --sidecar /run/cau-model.sock --fail-at 0.85
cau model rollback
```

---

## 9. Public Communication Protocol Specifications

Every shipped wire protocol in the CAU ecosystem is publicly specified byte-for-byte in **[protocols.md](protocols.md)** (and `cau-console/docs/api.md` for the Console HTTP API):

| Protocol / Plane | Identifier / Framing | Cryptography & Auth | Spec Section |
|---|---|---|---|
| **PQ Hybrid Envelope** | `PQIC` v1 (`1629 B` header + AEAD) | `ML-KEM-1024 + X25519` -> `HKDF-SHA256` -> `AES-256-GCM` | [protocols.md §2.2](protocols.md#22-encrypted-envelope-wire-format-pqic-v1) |
| **4-Packet QUIC-FEC** | `CAUQ` v1 (`32 B` header + 3 data + 1 XOR parity) | Lossless 1-of-4 shard recovery over ICMPv4/v6, UDP, HTTPS | [protocols.md §2.3](protocols.md#23-quic-inspired-4-packet-forward-error-correction-cauq-v1) |
| **PQ-ICMP Dashboard API** | JSON over HTTP/HTTPS / Cloudflare Tunnel | Ephemeral PQ response encryption + Double 8-Digit TOTP (Fail-Anywhere-Restart) + 2-admin quorum | [protocols.md §2.5–2.7](protocols.md#25-zero-trust-double-8-digit-totp-passwordless-auth-protocol) |
| **Commercial Fleet Relay** | `cau-agent/v1` over HTTPS | `HMAC-SHA256` canonical envelope + 10m clock skew + nonce replay cache | [protocols.md §3.2](protocols.md#32-canonical-hmac-sha256-signing-cau-agentv1) |
| **Console Audit Chain** | `cau-audit/v1` | Append-only SHA-256 hash chain over `seq`, `ts`, `actor`, `action`, `target`, `outcome`, `prev_hash` | [protocols.md §3.5](protocols.md#35-operator-http-auth--console-audit-hash-chain-cau-auditv1) |
| **SIEM / Wazuh / Ingest** | OCSF, ECS, CEF, LEEF, GELF, RFC 5424, OTLP, STIX | Wazuh JWT + SPKI SHA-256 cert pinning; `--sink-url` TLS/HTTPS/TCP/UDP; `--ingest` JSONL | [protocols.md §4–5](protocols.md#4-siem--collector-forwarding-protocols-free) |
| **Signed Releases & Baselines** | `cau-hybrid-v1` & `cau-selftest/v3` | Ed25519 + NIST FIPS 204 ML-DSA-65 dual signatures; monotonic update rollback gate | [protocols.md §6](protocols.md#6-supply-chain-update-integrity--model-protocols) |
| **Inference Sidecar & MCP** | `cau-sidecar` Unix socket JSON; `cau-mcp` JSON-RPC 2.0 | Isolated Unix socket (8 MiB cap); stdio & loopback HTTP `/mcp` with Origin guard | [protocols.md §7–8](protocols.md#7-inference-sidecar-protocol-internalsidecar) |

> **Roadmap transparency:** Planned research protocols described in [`PLAN.md`](../PLAN.md) (such as the 5-rung echo-lane transport ladder, garlic-routed peer relays, and hardware-anchored delivery receipts) are explicitly separated in [protocols.md §9](protocols.md#9-roadmap-protocols-not-yet-shipped) and are not claimed as shipped.

---

## 10. Public License Protocol & System Design

CAU's licensing model and cryptographic verification protocol are published openly in **[licensing.md](licensing.md)** (and `cau-console/docs/licensing.md`):

- **Structural Free-Forever Guarantee:** All detection engines, signatures, rules, runtime planes, on-host response (`stop`/`kill`, quarantine, firewall `netblock`), SIEM/Wazuh forwarding, `cau pq-icmp`, `cau-mcp`, and `cau-kernel` live in MIT-licensed repositories with **zero licence code, zero seat caps, and zero telemetry**.
- **Offline `cau-console-licence/v1` Protocol:** Commercial fleet features in `cau-console` are gated by an offline Ed25519-signed JSON document verified strictly against `--vendor-key`:
  - Exact canonical `SigningBytes()` format (`schema\nid\ncustomer\nplan\nseats\nissued_at\nexpires_at\n` + sorted `extra_caps` + sorted `revoked_caps`, all UTC RFC 3339).
  - Exact `Digest()` (`sha256:` over `SigningBytes()`).
  - Fail-closed `licence.Gate` returning HTTP `402 Payment Required` on missing capability, expired licence, or seat-cap violation, with a built-in 14-day / 5-seat `basic` trial when no licence file is passed.
  - Complete plan-to-capability and endpoint matrix (`basic`, `pro`, `enterprise`) in [licensing.md §3.2](licensing.md#32-plans-capabilities--endpoint-gates) and current pricing context in [pricing.md](pricing.md).
- **Public System Design & Trust Boundaries:** Full component diagrams, single-read detector pipeline, verdict/fusion lattice, threat model, trust boundaries, and build-enforced code gates (`source_gates_test.go`, `cmd_docs_test.go`) are documented in [architecture.md](architecture.md).

---

## 11. Post-Install Verification & Troubleshooting

### 11.1 Quick Verification Checklist

```sh
cau version
cau capabilities
cau honesty
cau scan --file corpus/smoke/malicious/mimikatz_strings.bin --db corpus/smoke/hashes.txt   # expect exit 1
sudo cau defend --once --report-only                                                        # expect exit 0 on clean host
sudo cau selftest                                                                           # expect exit 0 after --record
```

### 11.2 Common Issues & Fixes

| Symptom | Root Cause | Fix |
|---|---|---|
| `package yara was not found in the pkg-config search path` | `libyara-dev` missing or installed under `$HOME/.local` | Install `libyara-dev` / `yara-devel` / `yara`, or run `source scripts/dev-env.sh` / export `PKG_CONFIG_PATH`. |
| `cau selftest` exits `3` immediately after fresh install | No `integrity.json` baseline has been recorded on this host yet | Run `sudo cau selftest --record` (or `--record --sign-key <key>`). This is expected fail-closed behavior. |
| `cau-defend.service` logs confirmed detections but quarantine vault stays empty | `ProtectSystem=strict` makes `/root` read-only while default vault is under `$HOME` | Add `quarantine-store = /var/lib/cau/quarantine` to `/etc/cau/cau.conf` (and re-run `sudo cau selftest --record`). |
| `cau defend --once` or `cau net` exits `2` on Linux | Missing `CAP_NET_RAW` / `AF_PACKET` for passive packet capture | Run as root / ensure `AmbientCapabilities=CAP_NET_RAW` + `RestrictAddressFamilies=... AF_PACKET` in systemd unit, or pass `--packet-interface off` for socket-only mode. |
| `cau defend` skips `--block-exe` with a startup message | `cau-kernel` is not installed or systemd unit lacks `CAP_BPF` / `bpf(2)` | Install `cau-kernel` and add the BPF drop-in from `packaging/systemd/README.md`, or ignore if running without the kernel guard. |
| `cau pq-icmp command` or `fetch` rejects valid 8-digit TOTP codes | Clock drift between phone/token and dashboard server, or reusing a code within the same 30s window | Synchronize NTP (`chronyd`/`systemd-timesyncd`), wait for the next 30s window (codes are single-use!), or pass `--totp-skew 1` (±30s) on `cau pq-icmp dashboard`. |
| `cau pq-icmp send --transport icmp` fails with permission denied | Raw ICMP sockets require root or `CAP_NET_RAW` | Run with `sudo`, grant `CAP_NET_RAW`, or switch to `--transport https` (Cloudflare Tunnel) or `--transport udp`. |
| `cau-console` refuses to start on `0.0.0.0:8443` | Non-loopback TLS guard (refuses cleartext outside `127.0.0.1` / `::1`) | Bind `--listen 127.0.0.1:8443` and terminate TLS in nginx/Caddy/HAProxy on the same host (see `cau-console/docs/deployment.md`). |
| `cau-agent` receives `409 Conflict` or `401 Unauthorized` | Clock skew > 10 minutes, reused nonce, or mismatched `--secret` / `--agent-id` | Sync NTP on host and console; verify hex secret matches enrollment output. |

---

## 12. Deep-Dive Reference Map

| Topic | Document |
|---|---|
| Wire-level Communication Protocols | [protocols.md](protocols.md) · [`cau-console/docs/api.md`](../../cau-console/docs/api.md) |
| Public License Protocol & Boundaries | [licensing.md](licensing.md) · [`cau-console/docs/licensing.md`](../../cau-console/docs/licensing.md) · [pricing.md](pricing.md) |
| Public System Design & Architecture | [architecture.md](architecture.md) · [`cau-console/docs/architecture.md`](../../cau-console/docs/architecture.md) |
| Full CLI Reference & Man Page | [cli.md](cli.md) · [cau.1](cau.1) |
| Installation & Packaging Internals | [installation.md](installation.md) · [packaging.md](packaging.md) |
| Console Production Deployment | [`cau-console/docs/deployment.md`](../../cau-console/docs/deployment.md) |
| Detection Internals & Engineering | [detectors.md](detectors.md) · [detection-content.md](detection-content.md) · [detection-engineering.md](detection-engineering.md) · [ads/README.md](ads/README.md) |
| Network Plane & Firewall Backends | [network.md](network.md) |
| Output Formats & Schemas | [output-formats.md](output-formats.md) |
| Evaluation, Benchmarks & Evasion | [evaluation.md](evaluation.md) · [evasion.md](evasion.md) · [limitations.md](limitations.md) |
| MCP Server & Go Library | [mcp.md](mcp.md) · [library.md](library.md) |
| Contributing & Roadmap | [contributing.md](contributing.md) · [PLAN.md](../PLAN.md) · [CHANGELOG.md](../CHANGELOG.md) |
