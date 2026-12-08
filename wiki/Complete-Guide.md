# Complete Guide — Installation, Configuration, Setup & Operations

> **Unified Docs & Wiki Handbook.** This page is synchronized with [`docs/GUIDE.md`](https://github.com/s-b-repo/cau/blob/main/docs/GUIDE.md) and explains everything end-to-end in one place: installation across Linux, macOS, Windows, and Android; `/etc/cau/cau.conf` and environment variables; services and anti-tamper baselines; scanning, runtime defense, and SIEM forwarding; the free Post-Quantum Zero-Trust Management Dashboard (`cau pq-icmp`) and remote agents; the commercial fleet console (`cau-console` & `cau-agent`); the MCP server (`cau-mcp`) and model sidecar; public communication protocols; public licensing protocol & design; and troubleshooting.

---

## 1. Ecosystem Architecture & Free vs. Commercial Boundary

**CAU EDR ("Certs Are Useless")** is organized across three repositories with a structural boundary between free endpoint defense and optional commercial fleet management:

| Repository | License | Binaries | Purpose |
|---|---|---|---|
| **`cau`** | **MIT** (free forever, unmetered) | `cau`, `cau-mcp` | 15 file detectors + fusion lattice, live runtime planes (`ps`, `net`, `persist`, `defend`), all on-host prevention (`stop`/`kill`, quarantine vault, firewall `netblock`, canaries), UEFI firmware & boot-chain audits, 14-format SIEM/Wazuh forwarding, post-quantum multi-channel transport & Zero-Trust Management Dashboard (`cau pq-icmp`), MCP server, signed updates, evaluation harness. |
| **`cau-kernel`** | **MIT** (free forever) | `cau-kernel` | Optional Linux kernel drift monitor and eBPF/BPF-LSM execution guard (`execve` blocking correlated via `/proc/<pid>/stat` start time). |
| **`cau-console`** | **Proprietary** (commercial) | `cau-console`, `cau-agent` | Optional multi-agent management console: fleet pane, central policy revisions, cross-host incident correlation, RBAC/multi-tenancy, pull-only control queue, model governance, `cau-audit/v1` hash chain, backup/restore. |

Full system design, threat model, and trust boundaries: [License Protocol and Design](License-Protocol-and-Design) and [`docs/architecture.md`](https://github.com/s-b-repo/cau/blob/main/docs/architecture.md).

---

## 2. Installation (All Platforms)

### 2.1 Build Prerequisites

| Dependency | Version | Purpose |
|---|---|---|
| Go | 1.24+ | Builds `cau` and `cau-mcp` |
| `libyara` + dev headers | 4.3+ | In-process YARA via `go-yara` (`yara` CLI not required) |
| `pkg-config` + C compiler | any | cgo compilation for `libyara` |

```sh
# Debian / Ubuntu / Kali
sudo apt install golang-go libyara-dev pkg-config build-essential
# Fedora / RHEL
sudo dnf install golang yara-devel pkgconf-pkg-config gcc
# Arch Linux
sudo pacman -S --needed base-devel go yara pkgconf
# macOS
brew install go yara pkg-config
```

### 2.2 Linux Packages & Source Install

**Debian / Kali (`.deb` or signed APT repo):**
```sh
sudo apt install ./cau_<version>-1_amd64.deb

# Or subscribe to a signed APT repository:
curl -fsSL https://<host>/pubkey.asc | sudo tee /usr/share/keyrings/cau.asc
echo 'deb [signed-by=/usr/share/keyrings/cau.asc] https://<host> stable main' \
    | sudo tee /etc/apt/sources.list.d/cau.list
sudo apt update && sudo apt install cau
```

**Arch Linux:**
```sh
cd packaging/arch && makepkg -si
```

**Build and install from source:**
```sh
git clone https://github.com/s-b-repo/cau.git cau && cd cau
make build
sudo make install                                    # PREFIX=/usr/local (or PREFIX=$HOME/.local without root)
sudo make install-systemd PREFIX=/usr                # systemd units + sysusers/tmpfiles
sudo systemd-sysusers /usr/lib/sysusers.d/cau.conf
sudo make install-config                             # /etc/cau/cau.conf
sudo make install-logrotate                          # /etc/logrotate.d/cau
```
If Go or `libyara` live under `~/.local`, run `source scripts/dev-env.sh` before `make build`.

Shell completions:
```sh
cau completion bash       > /etc/bash_completion.d/cau
cau completion zsh        > /usr/share/zsh/site-functions/_cau
cau completion fish       > /usr/share/fish/vendor_completions.d/cau.fish
cau completion powershell > cau.ps1
```

### 2.3 macOS, Windows & Android

- **macOS (Intel / Apple Silicon):**
  - Verify signed `.pkg` (`pkgutil --check-signature <pkg>`) and install via `sudo installer -pkg <pkg> -target /` (installs to `/Library/Application Support/CAU`, registers report-only `org.cau.defend` launchd job, logs to `/var/log/cau`), or extract the desktop tarball to `/Library/Application Support/CAU` and bootstrap `/Library/LaunchDaemons/org.cau.defend.plist` via `sudo launchctl bootstrap system /Library/LaunchDaemons/org.cau.defend.plist`.
  - `--respond stop` uses `task_suspend`/`SIGSTOP`; `--netblock` uses the opt-in CAU PF anchor + launchd broker.
- **Windows (x64 / ARM64):**
  - Verify signed `.msi` (`Get-AuthenticodeSignature`) and run `msiexec.exe /i <package.msi>`, or extract the release ZIP into `C:\Program Files\CAU` (keeping `rules\` and `signatures\` beside `cau.exe`) and register `CauDefend`:
    ```powershell
    $binary = 'C:\Program Files\CAU\cau.exe'
    $logs = 'C:\Program Files\CAU\Logs'
    New-Item -Force -ItemType Directory -Path $logs
    $command = '"' + $binary + '" --windows-service "' + $logs + '" --report-only'
    New-Service -Name CauDefend -BinaryPathName $command -StartupType Automatic
    Start-Service -Name CauDefend
    ```
  - `--respond stop` uses `NtSuspendProcess`; `--netblock` uses temporary Windows Filtering Platform (WFP) rules.
- **Android (`arm64` / `amd64`):**
  ```sh
  tar -xzf cau-<version>-android-arm64.tar.gz -C cau-android && cd cau-android
  ./install-android.sh adb /data/local/tmp/cau   # or ./install-android.sh termux
  adb shell '/data/local/tmp/cau/cau capabilities'
  adb shell '/data/local/tmp/cau/cau scan --rules /data/local/tmp/cau/rules /sdcard/Download'
  ```

### 2.4 Release Verification & Resource Discovery

Verify release artifacts offline before running them:
```sh
cau verify-self --from dist --pubkey release-pubkey.hex --name cau-v0.1.0-linux-amd64
sha256sum --check --ignore-missing SHA256SUMS
cau bundle sbom --output cau.cdx.json
```

`cau` and `cau-mcp` discover `signatures/hashes.txt`, `rules/`, and `signatures/fuzzy.txt` in order:
1. CLI flags (`--db`, `--rules`, `--fuzzy-db`)
2. Environment variables (`CAU_SIGNATURES`, `CAU_RULES`, `CAU_FUZZY`)
3. Next to the binary
4. `<binary-dir>/../share/cau/...`
5. `/usr/local/share/cau`, then `/usr/share/cau`
6. Current working directory

---

## 3. Configuration (`/etc/cau/cau.conf` & Environment Variables)

Precedence is strictly **built-in defaults < `/etc/cau/cau.conf` < CLI flags**.
`/etc/cau/cau.conf` is the only configuration layer that can be **signed** into the `cau selftest` baseline. The agent refuses to read `cau.conf` if it is a symlink, not owned by the daemon's user (`root` for `cau-defend.service`), or group/world-writable.

| Key | Default | Description |
|---|---|---|
| `siem` | *(empty)* | IP, host, `host:port`, or URL (`10.0.0.5` expands to `https://10.0.0.5:55000`). **Pinned** in the `selftest` manifest. |
| `siem-user` | *(empty)* | Wazuh Manager API username. |
| `siem-password-env` | `WAZUH_PASSWORD` | Env var holding the SIEM password (via `0600 root:root` `/etc/cau/forward.env`). |
| `siem-ca` | *(empty)* | PEM CA bundle trusted for the SIEM manager certificate. |
| `siem-cert-pin` | *(empty)* | Comma-separated SHA-256 SPKI pin(s) (`sha256/<b64>` or hex) for the manager key or CA. |
| `siem-insecure` | `false` | Skip TLS verification / allow `http://` (lab use only). |
| `respond` | `stop` | Confirmed process action: `stop` (reversible freeze), `kill`, or `none`. |
| `quarantine` | `true` | Move confirmed files to the XOR-masked, SHA-256-sealed vault. |
| `quarantine-store` | *(OS user dir)* | **Set `/var/lib/cau/quarantine` for `cau-defend.service`!** Under systemd `ProtectSystem=strict`, `/root` is read-only whereas `/var/lib/cau` is writable. |
| `block-exe` | `true` | Drive `cau-kernel` BPF-LSM execution blocking when installed and permitted (`CAP_BPF`). |
| `netblock` | `true` | Drop confirmed incident peers in CAU's own firewall table with automatic TTL expiry (never blocks loopback, self IPs, gateways, or DNS resolvers). |
| `report-only` | `false` | Detect, alert, and forward without acting. For strict guarantee even if `cau.conf` is damaged, pass `--report-only` on the service's `ExecStart` line. |
| `exclude` | *(none)* | Repeatable/comma-separated absolute directories excluded from scanning (e.g. malware research lab). Config-only (no CLI flag) and signed into the baseline; refuses `/` and all persistence-audit directories. |
| `feed` | *(auto)* | Path to local abuse-intel threat feed (verified on every reload). |

**Production `/etc/cau/cau.conf` template (`0644 root:root`):**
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
feed              = /var/lib/cau/feed.txt
```

Extract the SPKI pin from your Wazuh manager:
```sh
openssl s_client -connect wazuh.example.com:55000 </dev/null 2>/dev/null \
  | openssl x509 -pubkey -noout \
  | openssl pkey -pubin -outform der \
  | openssl dgst -sha256 -binary | base64
```

**Environment variables:** `CAU_SIGNATURES`, `CAU_RULES`, `CAU_FUZZY`, `CAU_SIGNERS`, `CAU_QUARANTINE_DIR`, `CAU_MODEL_PUBKEY`, `CAU_SIEM`, `WAZUH_PASSWORD`, `CAU_DASHBOARD_TOKEN`, `CF_ACCESS_CLIENT_ID`, `CF_ACCESS_CLIENT_SECRET`.

---

## 4. Anti-Tamper Baselines, Signed Updates & Services

### 4.1 Signed Baselines & Build-Time Key Pinning

```sh
# Generate a hybrid Ed25519 + ML-DSA-65 signing key pair OFF the monitored host
cau bundle keygen --out ./signing-keys --hybrid

# Record and sign the integrity baseline (signatures, rules, fuzzy DB, feed, cau.conf, pinned SIEM, binary)
sudo cau selftest --record --sign-key ./signing-keys/release.key

# Verify anytime (exit 0 = intact, exit 1 = drift, exit 3 = missing/unverifiable)
sudo cau selftest --pubkey ./signing-keys/release.pub

# Strongest hardening: compile the public key directly into the cau binary
make build SELFTEST_PUBKEY="$(cat ./signing-keys/release.pub)"
```

Tampering with any resource never stops `cau defend` — the daemon keeps the last trusted value (including the pinned SIEM address) and raises top-score `defend.tamper.*` incidents (ATT&CK `T1562.001`). See [Anti-Tamper](Anti-Tamper).

### 4.2 Signed Updates & Feeds

```sh
sudo cau update --url https://releases.example.com/cau-db/ --pubkey /etc/cau/release.pub
sudo cau update --from /mnt/usb/cau-update/ --pubkey /etc/cau/release.pub
sudo cau feed update --sign-key /mnt/usb/release.key
cau intake --format stix --input ./indicators.json --db /usr/local/share/cau/signatures/hashes.txt
```
See [Updates and Self-Verification](Updates-and-Self-Verification).

### 4.3 Systemd Services & Desktop Alerts

```sh
sudo systemctl enable --now cau-defend.service
sudo journalctl -u cau-defend.service -f

# Optional desktop alerts (KDE Plasma / GNOME / freedesktop)
sudo make install-kde
sudo usermod -aG cau-alerts "$USER"
cau notify --once --dry-run
```
See [Running as a Service](Running-as-a-Service) for `cau-defend.service`, `cau-scan.timer`, `cau-daemon.service`, `cau-update.timer`, and `cau-kernel` `CAP_BPF` permissions.

---

## 5. Scanning, Runtime Defense, SIEM Forwarding & Cross-Host Ingest

```sh
# File scans & CI gates (exit 0 clean, 1 finding >= --fail-on, 2 partial, 3 error, 4 usage)
cau scan --dir ./downloads
cau scan ./dist --format sarif --output cau.sarif --fail-on none
cau scan ./build --format json --fail-on heuristic --quiet
cau scan ./dist --format ocsf --output findings.json

# Live runtime planes, firmware, boot chain & posture
cau ps
sudo cau ps --respond stop
sudo cau persist
sudo cau net
sudo cau net --respond block --block-ttl 30m
sudo cau defend --report-only --once
cau firmware ./bios.rom --implants known.txt
cau firmware scan ./router-fw.bin
sudo cau boot-scan
sudo cau hwid --record /var/lib/cau/hwid.json
cau posture --format json
cau inventory --format json
cau patches --format json
cau installed

# SIEM forwarding (14 formats: ocsf, ecs, cef, leef, gelf, syslog*, otlp, stix, sarif, json, text)
cau scan ./dist --sink-url tls://siem.example.com:6514 --sink-format syslog-cef
WAZUH_PASSWORD=... cau scan ./dist --wazuh-url https://wazuh.example.com:55000 \
  --wazuh-user cau-agent --wazuh-password-env WAZUH_PASSWORD --wazuh-ca /etc/cau/wazuh-ca.pem

# Cross-host telemetry correlation (corroborates by peer IP; never acts on remote PIDs/paths)
sudo cau defend --ingest /var/spool/cau-remote/ --ingest-max-age 24h
```
See [Scanning and Prevention](Scanning-and-Prevention) and [CLI Reference](CLI-Reference).

---

## 6. PQ-ICMP Zero-Trust Management Dashboard & Remote Agents (Free / MIT)

`cau pq-icmp` provides end-to-end hybrid post-quantum encryption (`ML-KEM-1024 + X25519 + HKDF-SHA256 + AES-256-GCM`), 4-packet QUIC-style FEC (`3` data + `1` XOR parity; 1-of-4 packet loss tolerant) over raw ICMPv4/v6, UDP, or HTTPS/Cloudflare Tunnel, and a Zero-Trust Management Dashboard protected by default-deny ACLs, **Double 8-Digit TOTP** (*Fail-Anywhere-Restart*, single-use codes), and optional **2-admin dual-control quorum**.

### 6.1 Dedicated Dashboard Server Setup

**Automated fail-closed deployment (Cloudflare Tunnel, LAN, or Internet):**
```sh
sudo ./packaging/deploy/deploy-dashboard.sh \
  --mode cloudflare \
  --hostname cau-dash.example.com \
  --tunnel-id 11111111-2222-3333-4444-555555555555 \
  --admin alice --admin2 bob --quorum 2
```
Or run the Go subcommand directly:
```sh
sudo cau pq-icmp deploy \
  --dir /etc/cau/dashboard \
  --mode cloudflare \
  --hostname cau-dash.example.com \
  --tunnel-id 11111111-2222-3333-4444-555555555555 \
  --admin alice --admin2 bob --quorum 2
```

**Manual step-by-step setup:**
```sh
cau pq-icmp keygen --out /etc/cau/dashboard/dashboard
cau pq-icmp acl init --file /etc/cau/dashboard/acl.json --quorum 2
cau pq-icmp acl add-user --file /etc/cau/dashboard/acl.json --user alice --role admin --agents "*"
cau pq-icmp acl add-user --file /etc/cau/dashboard/acl.json --user bob   --role admin --agents "*"
cau pq-icmp tunnel config --hostname cau-dash.example.com --service http://127.0.0.1:8443 --systemd

cau pq-icmp dashboard \
  --key /etc/cau/dashboard/dashboard.key \
  --acl /etc/cau/dashboard/acl.json \
  --audit-log /etc/cau/dashboard/audit.jsonl \
  --log /etc/cau/dashboard/alerts.jsonl \
  --http 127.0.0.1:8443 \
  --transport none \
  --cf-tunnel-hostname cau-dash.example.com
```
Scan each admin's **Layer 1** and **Layer 2** `otpauth://` URIs onto **two separate authenticator devices**, verify codes, and immediately run `shred -u /etc/cau/dashboard/enrollment-uris.txt`.

### 6.2 Onboarding Remote Endpoint Agents

Copy only `agent-bundle/dashboard.pub` (never `dashboard.key`) and its SHA-256 fingerprint to each endpoint:

**Linux / macOS / Termux:**
```sh
sudo ./packaging/deploy/deploy-agent.sh \
  --target https://cau-dash.example.com \
  --pubkey ./dashboard.pub \
  --pubkey-sha256 <64-hex-sha256> \
  --transport https \
  --channels 4 \
  --install-systemd
```

**Windows (PowerShell):**
```powershell
.\packaging\deploy\deploy-agent.ps1 `
  -Target "https://cau-dash.example.com" `
  -PubKey ".\dashboard.pub" `
  -PubKeySha256 "<64-hex-sha256>" `
  -Transport "https" -Channels 4 -InstallTask
```

### 6.3 Operating the Dashboard

```sh
# Fetch alerts (end-to-end PQ encrypted with ephemeral key exchange)
cau pq-icmp fetch --url https://cau-dash.example.com --user alice --totp1 12345678 --totp2 87654321 --limit 50

# Dispatch a serious command (fresh Double 8-Digit TOTP)
cau pq-icmp command --url https://cau-dash.example.com \
  --user alice --totp1 11223344 --totp2 55667788 \
  --action mass_quarantine --targets "workstations/*" \
  --artifact "sha256:e3b0c442..." --reason "IR-42"

# Second admin approves pending quorum=2 command
cau pq-icmp command --url https://cau-dash.example.com \
  --user bob --totp1 22334455 --totp2 66778899 \
  --approve <command-id>
```

---

## 7. Commercial Fleet Console & Relay (`cau-console` & `cau-agent`)

In the sibling proprietary `cau-console` repository:

```sh
cd ../cau-console && make build

# 1. Bootstrap platform owner account (prints initial password once)
./cau-console --state /var/lib/cau-console --bootstrap --user operator

# 2. Run on loopback behind a same-host TLS reverse proxy (nginx/Caddy/HAProxy)
./cau-console \
  --listen 127.0.0.1:8443 \
  --state /var/lib/cau-console \
  --licence /etc/cau-console/licence.json \
  --vendor-key <hex-or-base64-ed25519-public-key>

# 3. On each managed endpoint alongside /usr/bin/cau, run the pull-only relay
./cau-agent \
  --console https://console.example.com \
  --agent-id ag-0123456789abcdef \
  --secret <64-char-hex-secret> \
  --cau /usr/bin/cau \
  --interval 60s
```

- `cau-console` validates `--licence` purely offline (Ed25519) with zero phone-home; without a licence it runs a 14-day, 5-seat `basic` trial.
- Verify the tamper-evident audit chain anytime at `GET /api/v1/audit/verify`.
- Full deployment guide: `cau-console/docs/deployment.md`.

---

## 8. MCP Server (`cau-mcp`) & Signed Model Registry (`cau model`)

**MCP Server (confined strictly to `--root` allowlist):**
```sh
cau-mcp --root /srv/samples                         # stdio JSON-RPC 2.0 (default)
cau-mcp --root /srv/samples --http 127.0.0.1:8923   # loopback Streamable HTTP (/mcp)
```

**Signed Model Registry & Isolated Sidecar Scoring:**
```sh
cau model list
cau model verify --registry models/registry.json --sig models/registry.sig --pubkey release.pub
cau model score --model embedder@1.2.0 --file ./sample.bin --sidecar /run/cau-model.sock --fail-at 0.85
```
The core `cau` engine never executes ML runtimes in-process (`TestNoInferenceInEngine`).

---

## 9. Public Protocols, Licensing & System Design

- **Full Wire-Level Communication Protocol Specs:** [Communication Protocols](Communication-Protocols) (canonical repo doc: [`docs/protocols.md`](https://github.com/s-b-repo/cau/blob/main/docs/protocols.md)) — byte layouts for `PQIC` v1, `CAUQ` v1 QUIC-FEC, Double 8-Digit TOTP, `cau-agent/v1`, `cau-audit/v1`, SIEM/Wazuh, `cau-hybrid-v1` + `cau-selftest/v3`, sidecar IPC, and `cau-mcp`.
- **Public License Protocol & Public System Design:** [License Protocol and Design](License-Protocol-and-Design) (canonical repo docs: [`docs/licensing.md`](https://github.com/s-b-repo/cau/blob/main/docs/licensing.md), [`docs/architecture.md`](https://github.com/s-b-repo/cau/blob/main/docs/architecture.md), [`docs/pricing.md`](https://github.com/s-b-repo/cau/blob/main/docs/pricing.md)).

---

## 10. Verification & Troubleshooting

**Post-install smoke check:**
```sh
cau version && cau capabilities && cau honesty
cau scan --file corpus/smoke/malicious/mimikatz_strings.bin --db corpus/smoke/hashes.txt   # expect exit 1
sudo cau defend --once --report-only
sudo cau selftest
```

| Issue | Cause & Fix |
|---|---|
| `libyara` not found by `pkg-config` | Install `libyara-dev` / `yara-devel` / `yara`, or `source scripts/dev-env.sh`. |
| `cau selftest` exits `3` right after install | Expected until baseline is recorded: run `sudo cau selftest --record`. |
| `cau-defend.service` quarantine vault stays empty | `ProtectSystem=strict` makes `/root` read-only. Set `quarantine-store = /var/lib/cau/quarantine` in `/etc/cau/cau.conf` and re-record baseline. |
| `cau defend --once` or `cau net` exits `2` on Linux | Missing `CAP_NET_RAW`/`AF_PACKET` for passive packet capture. Run as root / check systemd unit capabilities, or pass `--packet-interface off`. |
| `cau pq-icmp` rejects valid 8-digit TOTP codes | Clock drift or reused single-use code in same 30s window. Sync NTP, wait for next 30s step, or pass `--totp-skew 1` on `cau pq-icmp dashboard`. |
| `cau-console` refuses `0.0.0.0:8443` | Non-loopback TLS guard. Bind `--listen 127.0.0.1:8443` behind a local TLS reverse proxy. |
| `cau-agent` gets `409 Conflict` or `401` | Clock skew > 10m, replayed nonce, or mismatched `--secret` / `--agent-id`. Sync NTP and verify enrollment credentials. |
