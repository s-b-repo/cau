# License Protocol and Public System Design

> **Public Licensing & Architecture Reference.** Synchronized with [`docs/licensing.md`](https://github.com/s-b-repo/cau/blob/main/docs/licensing.md), [`docs/architecture.md`](https://github.com/s-b-repo/cau/blob/main/docs/architecture.md), [`docs/pricing.md`](https://github.com/s-b-repo/cau/blob/main/docs/pricing.md), and `cau-console/docs/licensing.md`.

---

## 1. The Structural MIT vs. Proprietary Boundary

CAU's licensing boundary is **enforced by repository separation**, not feature flags or runtime license checks inside the free agent:

| Repository | License | Contains Licence Code? | What Lives Here |
|---|---|---|---|
| **`cau`** | **MIT** | **No** (zero checks, zero metering, zero phone-home) | All 15 file detectors, fusion lattice, `ps`/`net`/`persist`/`defend`, all on-host prevention (`stop`/`kill`, quarantine, firewall `netblock`, canaries), firmware/boot-chain/hwid scans, 14-format SIEM/Wazuh forwarding, `cau pq-icmp` Zero-Trust Dashboard & transport, `cau-mcp`, signed updates, evaluation harness. |
| **`cau-kernel`** | **MIT** | **No** | Linux kernel integrity drift checker and eBPF/BPF-LSM execution guard. |
| **`cau-console`** | **Proprietary** | **Yes** (`internal/licence`) | Multi-agent fleet console: fleet pane, central policy revisions, cross-host incident correlation, RBAC/multi-tenancy, pull-only control queue, model governance, backup/restore. |

**Rule:** A lone `cau` endpoint detects and stops threats with zero licence and zero limits forever. `cau-console` adds no detection or on-host prevention capability that `cau` lacks; it exists solely for stateful multi-agent fleet governance.

---

## 2. Offline Cryptographic Licence Protocol (`cau-console-licence/v1`)

`cau-console` verifies commercial licences **100% offline** with **Ed25519** against a vendor public key passed via `--vendor-key` (hex or standard base64). There is **no** cloud licence server, **no** online activation, and **no** telemetry phone-home.

### 2.1 JSON Document Schema

```json
{
  "schema": "cau-console-licence/v1",
  "id": "lic-2026-0001",
  "customer": "Example Corp",
  "plan": "pro",
  "seats": 250,
  "issued_at": "2026-12-01T00:00:00Z",
  "expires_at": "2027-12-01T00:00:00Z",
  "extra_caps": ["ops.backup_restore"],
  "revoked_caps": [],
  "signature": "<base64-or-hex-64-byte-ed25519-signature>"
}
```

- `seats = 0` means unlimited active agents.
- `extra_caps` and `revoked_caps` allow per-customer capability overrides (`revoked_caps` always overrides both plan defaults and `extra_caps`).

### 2.2 Canonical `SigningBytes()` & `Digest()`

To guarantee unambiguous cross-language verification, the Ed25519 signature is computed over a canonical newline-delimited UTF-8 byte sequence (`SigningBytes()`), **not** over pretty-printed JSON:

```text
cau-console-licence/v1\n
<id>\n
<customer>\n
<plan>\n
<seats-decimal>\n
<issued_at-UTC-RFC3339>\n
<expires_at-UTC-RFC3339>\n
+<sorted extra_cap 1>\n
...
-<sorted revoked_cap 1>\n
...
```

- `Digest()` = `"sha256:" + lowercase-hex(SHA-256(SigningBytes()))`.
- **Verification algorithm (`Verify(vendorPubKey, now)`):**
  1. Require `schema == "cau-console-licence/v1"`, non-empty `id` and `customer`, valid `plan` (`basic`, `pro`, or `enterprise`), `seats >= 0`, `expires_at > issued_at`.
  2. Decode 64-byte Ed25519 signature (accepts standard base64 or hex).
  3. Reconstruct `SigningBytes()` and run `ed25519.Verify(vendorPubKey, SigningBytes(), sig)`.
  4. Reject if signature fails, `now < issued_at`, or `now >= expires_at`.

### 2.3 Runtime Enforcement (`licence.Gate`) & Built-In Trial

- **Built-in Trial (no `--licence` flag):** Runs for **14 days** from first state-DB initialization with **`basic` plan** and **5 active agent seats**.
- **With `--licence`:** Requires `--vendor-key` (refuses to start if `--licence` is supplied without `--vendor-key` or with a forged/malformed signature).
- **Fail-Closed HTTP `402 Payment Required`:** When a licence expires, a tenant hits its active seat cap on enrollment, or a route requires a capability absent from the plan, `licence.Gate` returns HTTP `402` naming the missing capability or seat limit. Session login, `GET /api/v1/licence`, and `GET /api/v1/audit/verify` remain accessible so operators can inspect status and install a renewed licence without losing audit visibility.

### 2.4 Plan-to-Capability Matrix

| Capability | `basic` | `pro` | `enterprise` | Gated Feature |
|---|---|---|---|---|
| `fleet.read` | Yes | Yes | Yes | Fleet view, agent status, heartbeats |
| `incidents.read` / `incidents.write` | Yes | Yes | Yes | Cross-host timeline, ack/resolve, manual links |
| `audit.read` | Yes | Yes | Yes | Query & verify `cau-audit/v1` hash chain |
| `policy.manage` | — | Yes | Yes | Central policy documents, immutable revisions, rollout tracking |
| `content.manage` | — | Yes | Yes | Signed signature-bundle publication & fleet drift tracking |
| `controls.queue` | — | Yes | Yes | Pull-only remote control queue (`quarantine`, `scan`, `reload`, etc.) |
| `incidents.correlate` | — | Yes | Yes | Automated cross-host correlation proposals |
| `tenants.multi` | — | — | Yes | Multi-tenant isolation & per-tenant roles |
| `models.registry` | — | — | Yes | Central signed ML model registry governance |
| `ops.backup_restore` | — | — | Yes | Authenticated online SQLite backup/restore |
| `auth.sso` | — | — | Yes | Enterprise SSO integration |

Draft commercial pricing (rendered from `pricing.toml`): [`docs/pricing.md`](https://github.com/s-b-repo/cau/blob/main/docs/pricing.md).

---

## 3. Public System Design & Architecture

### 3.1 Single-Read Detection Pipeline & Fusion Lattice

1. **Bounded Single Read:** Every file scanned by `cau scan`, `cau defend`, or `cau-mcp` is read once within configured byte caps (`--max-in-memory`) and handed to all 15 detectors in parallel (`hashes`, `YARA`, `heuristics`, `static structure`, `invisible codepoints`, `encoded executable`, `obfuscation-chain peeler`, `LNK`, `OLE`, `PDF`, `ISO`, `Linux packages`, `Archive`, `CHM`, `tradecraft`).
2. **Strict Verdict Tiers:**
   - **MALICIOUS:** Exact hash signature match or YARA rule match.
   - **SUSPICIOUS:** Any heuristic, structural, container, stego, peeler, or tradecraft threshold breach. Scores are **never** silently promoted to MALICIOUS.
   - **CLEAN:** No threshold breached and no corroborating fusion agreement.
3. **Fusion Lattice:** Joins sub-threshold findings from independent detectors into a `SUSPICIOUS` verdict naming every agreeing detector, role, and MITRE ATT&CK technique. Never lowers a verdict; never turns `SUSPICIOUS` into `MALICIOUS`.
4. **Certificate Zero-Trust:** Code-signing certificates are inspected (including abused-signer blocklists) and reported as metadata, **never** trusted to bypass scanning.

### 3.2 Multi-Plane Runtime Correlator (`cau defend`)

Each runtime plane runs in its own panic-isolated goroutine:
- **Real-time file watcher** (`fsnotify`/inotify + rename-storm tripwire)
- **Process plane** (`cau ps`: fileless/memfd, masquerade, `.so` injection, ptrace, network shells)
- **Network plane** (`cau net`: socket-to-PID attribution, passive Linux `AF_PACKET` NDR, beaconing, bind-shell port-sharing, gateway MAC churn, resolver drift)
- **Persistence plane** (`cau persist`: cron, systemd, preload, SSH keys, accounts, sudoers, PAM, SUID, autostart)
- **External & integrity planes:** `cau-kernel` event correlation (matched by `/proc/<pid>/stat` start time), canary decoys, package maintainer audits, `cau selftest` tamper checks, and `--ingest` remote telemetry.

Automatic response (`stop`/`kill`, quarantine, `block-exe`, `netblock`) fires **only** on **CONFIRMED** incidents (live malicious state, known-bad hash/YARA, or two independent layers agreeing on the same artefact).

### 3.3 Trust Boundaries & Build-Enforced Invariants

| Boundary | Enforcement Mechanism |
|---|---|
| Untrusted files / archives / firmware | Bounded single read, decompression-bomb caps, per-file YARA timeout, per-file panic isolation. |
| AI agents driving `cau-mcp` | Strict `--root` allowlist, symlink-escape rejection, `--max-bytes` cap, YARA `include` disabled, `403` on non-loopback `Origin`. |
| On-host config & content tampering | `cau-selftest/v3` Ed25519/hybrid signed baseline, build-time `SELFTEST_PUBKEY`, pinned SIEM destination, fail-active tamper alerting, non-dumpable + `no_new_privs` Linux daemon. |
| Network & fleet management | Pull-only agent heartbeats (`cau-agent/v1` HMAC-SHA256 + 10m skew + nonce replay guard); `cau pq-icmp` hybrid ML-KEM-1024+X25519 + Double 8-Digit TOTP Fail-Anywhere-Restart + optional 2-admin quorum; firewall never blocks self/loopback/gateways/DNS. |
| Code-level CI gates (`source_gates_test.go`, `cmd_docs_test.go`) | Build fails if: scanning code imports write/exec primitives (`TestScanningNeverModifies`), `cau boot-scan` gains any write call, core engine imports ML inference (`TestNoInferenceInEngine`), or any doc/wiki/man-page example uses a nonexistent CLI flag (`TestDocsExamplesUseRealFlags`). |

Full architecture & repository layout: [`docs/architecture.md`](https://github.com/s-b-repo/cau/blob/main/docs/architecture.md) and `cau-console/docs/architecture.md`.
