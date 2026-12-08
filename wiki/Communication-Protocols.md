# Communication Protocol Specifications

> **Public Wire Protocol Reference.** Synchronized with [`docs/protocols.md`](https://github.com/s-b-repo/cau/blob/main/docs/protocols.md) and `cau-console/docs/api.md`. Every protocol below is implemented in shipped code; planned research items from [`PLAN.md`](https://github.com/s-b-repo/cau/blob/main/PLAN.md) are separated in Section 8.

---

## 1. Protocol Matrix & Shared Invariants

| # | Protocol | Framing / Wire ID | Transport | Cryptography & Auth |
|---|---|---|---|---|
| 1 | PQ Hybrid Envelope | `PQIC` v1 (`1629 B` header + AEAD) | Any byte channel | `ML-KEM-1024 + X25519` -> `HKDF-SHA256` -> `AES-256-GCM` |
| 2 | 4-Packet QUIC-FEC | `CAUQ` v1 (`32 B` header + shard) | Raw ICMPv4/v6, UDP, HTTPS/CF | `3` data + `1` XOR parity shard; 1-of-4 packet loss tolerant |
| 3 | PQ-ICMP Zero-Trust API | JSON over HTTP/HTTPS / Cloudflare | Loopback / LAN / CF Tunnel | Ephemeral PQ response encryption + Double 8-Digit TOTP + 2-admin quorum |
| 4 | Commercial Fleet Relay | `cau-agent/v1` JSON envelope | HTTPS (pull-only) | `HMAC-SHA256` canonical signature + 10m skew + nonce replay cache |
| 5 | Console Audit Chain | `cau-audit/v1` | SQLite / HTTP JSON | Append-only SHA-256 hash chain (`GET /api/v1/audit/verify`) |
| 6 | SIEM, Wazuh & Ingest | OCSF, ECS, CEF, LEEF, GELF, RFC 5424, OTLP, STIX | UDP, TCP, TLS, HTTPS, JSONL | Wazuh JWT + SPKI SHA-256 cert pin; local `--ingest` JSONL |
| 7 | Signing & Integrity | `cau-hybrid-v1` & `cau-selftest/v3` | Offline files / HTTPS | Dual Ed25519 + NIST FIPS 204 ML-DSA-65; monotonic update anti-rollback |
| 8 | Sidecar IPC & MCP | `cau-sidecar` Unix JSON; `cau-mcp` JSON-RPC 2.0 | Unix socket; stdio / HTTP | 8 MiB sidecar cap; `--root` allowlist + loopback `Origin` guard |

**Shared invariants:** pull-only management (no server-initiated dial-in to endpoints), hard frame byte caps before allocation (`4 MiB` PQ envelope, `8 MiB` console/sidecar, `4 MiB` MCP HTTP, `8192 B` UDP collector, `1 MiB` ingest line), and zero secrets in argv or URL query strings. `cau pq-icmp` uses **post-quantum cryptography** (NIST FIPS 203 ML-KEM-1024 + X25519), not hardware QKD.

---

## 2. Post-Quantum Multi-Channel Transport & Zero-Trust Dashboard (`cau pq-icmp`)

### 2.1 Hybrid Key Format (`cau-pqicmp-v1`)
3-line UTF-8 text files (`.pub` mode `0644`, `.key` mode `0600`):
- Line 1: `cau-pqicmp-v1 public-key` (or `private-key`)
- Line 2: `ml-kem-1024: <base64>` (`1568 B` encapsulation key / `64 B` decapsulation seed)
- Line 3: `x25519: <base64>` (`32 B` public / `32 B` private)

### 2.2 Post-Quantum Hybrid Envelope (`PQIC` v1)
Fixed `1629`-byte header followed by AES-256-GCM ciphertext + 16-byte authentication tag (max `4 MiB`):

| Offset | Size | Field |
|---|---|---|
| `0..3` | `4 B` | Magic `PQIC` (`0x50 0x51 0x49 0x43`) |
| `4` | `1 B` | Version `0x01` |
| `5..1572` | `1568 B` | Ephemeral ML-KEM-1024 ciphertext (`ct_kem`) |
| `1573..1604` | `32 B` | Ephemeral X25519 public key (`pk_x25519`) |
| `1605..1616` | `12 B` | Random AES-256-GCM nonce |
| `1617..1628` | `12 B` | HKDF salt |
| `1629..end` | `N + 16 B` | `AES-256-GCM(key, nonce, plaintext, AAD = header[0:1629])` |

**Hybrid KDF:**
`IKM = SS_mlkem1024 (32 B) || SS_x25519 (32 B)` -> `HKDF-SHA256(ikm, salt, info="cau-pq-icmp-mlkem1024-x25519-aes256gcm-v1", len=32)`.
Both primitives must be broken to compromise confidentiality; the entire 1629-byte header is authenticated as AEAD AAD.

### 2.3 4-Packet QUIC-Style FEC (`CAUQ` v1)
Each `PQIC` ciphertext is segmented into stripes of `3` data shards + `1` XOR parity shard (`P = D0 XOR D1 XOR D2`), each prefixed by a 32-byte big-endian `CAUQ` header (max payload per shard: `1180 B` to avoid IPv4/IPv6 fragmentation):

| Offset | Size | Field |
|---|---|---|
| `0..3` | `4 B` | Magic `CAUQ` |
| `4` | `1 B` | Version `0x01` |
| `5` | `1 B` | Flags (`0x01` = parity shard, `0x00` = data shard) |
| `6..7` | `2 B` | Channel ID (`0..15`, big-endian `uint16`) |
| `8..15` | `8 B` | Random Message ID (`uint64`) |
| `16..17` | `2 B` | Stripe Index (`uint16`) |
| `18` | `1 B` | Shard Index (`0, 1, 2` data; `3` XOR parity) |
| `19` | `1 B` | Total Shards in Stripe (`4`) |
| `20..23` | `4 B` | Total Message Length (`uint32`) |
| `24..25` | `2 B` | Stripe Count (`uint16`) |
| `26..27` | `2 B` | Shard Payload Length (`uint16`) |
| `28..31` | `4 B` | `CRC32-IEEE` over `header[0:28] || payload` |

Any **3 of 4** valid shards per stripe reconstruct the stripe 100% losslessly. Incomplete messages expire after `60s`.

### 2.4 Carrier Bindings
- **Raw ICMPv4 (`icmp`) / ICMPv6 (`icmp6`):** Echo Request (`type=8`/`128`), `ID = 0xCA00 | (channel & 0x0F)`, `Seq = ((stripe << 2) | shard) & 0xFFFF`, Echo data = `CAUQ` packet.
- **UDP-ICMP (`udp`):** 8-byte ICMP Echo framing over UDP (default listener `0.0.0.0:9443`) for unprivileged networks.
- **HTTPS / Cloudflare Tunnel (`https`):** `POST /api/v1/pq/shard` (`application/octet-stream` = `CAUQ` packet) or single-envelope `POST /api/v1/pq/alerts` (`application/json` with base64 `PQIC` envelope). Optional headers: `Authorization: Bearer <token>`, `CF-Access-Client-Id`, `CF-Access-Client-Secret`.

### 2.5 Double 8-Digit TOTP Zero-Trust Control Plane
- **Algorithm:** RFC 6238 TOTP, **8 digits**, **30-second period**, **HMAC-SHA256** (default; optional SHA-1), **2 independent 160-bit Base32 seeds** (`SeedA` on Device A, `SeedB` on Device B).
- **Fail-Anywhere-Restart Protocol:**
  1. `POST /api/v1/zt/challenge` (`username`, `scope`) -> returns `challenge_id` (TTL `90s`), state `awaiting_layer1`.
  2. `POST /api/v1/zt/verify-layer1` (`challenge_id`, `code` from Device A) -> single-use code check + constant-time compare -> state `awaiting_layer2`.
  3. `POST /api/v1/zt/verify-layer2` (`challenge_id`, `code` from Device B) -> issues single-use `auth_token` (`60s` TTL for commands) or short read session (`5m` TTL).
  - **Fail-Anywhere-Restart:** Any wrong code, reused step, CIDR mismatch, or timeout immediately **destroys** the challenge; the operator must restart from Step 1. After 5 failures, the user is locked out for 15 minutes.
- **Serious commands (`POST /api/v1/zt/commands`):** `mass_quarantine`, `mass_allow`, `quarantine`, `allow`, `isolate`, `kill`. Denied by default unless the operator's ACL role and agent glob match. When `quorum = 2`, `mass_*` actions enter `pending_approval` until a **distinct** second `admin` submits a fresh Double-TOTP approval via `POST /api/v1/zt/commands/approve`.
- **End-to-end PQ alert retrieval:** `POST /api/v1/pq/fetch` sends an ephemeral client PQ public key; the dashboard encrypts the alert bundle back to that ephemeral key in a `PQIC` v1 envelope.

---

## 3. Commercial Fleet Console & Relay Protocols (`cau-console`)

### 3.1 `cau-agent/v1` Signed Heartbeat Envelope
`POST /api/v1/agent/heartbeat` with header `X-CAU-Agent: <agent_id>` and JSON body:
```json
{
  "agent_id": "ag-...",
  "timestamp": "2026-12-08T12:00:00Z",
  "nonce": "<random-unique-nonce>",
  "signature": "<64-hex-hmac-sha256>",
  "heartbeat": { "...": "status, version, observations, control_results" }
}
```
**Canonical signing input:**
```text
cau-agent/v1\n<agent_id>\n<timestamp>\n<nonce>\n<lowercase-hex-sha256(compact-heartbeat-json)>
```
Signed with `HMAC-SHA256(agent_secret)`.
**Rejection rules:** missing/mismatched `X-CAU-Agent` -> `401`; clock skew `> 10m` past or future -> `400`; bad HMAC -> `401`; revoked agent -> `403`; duplicate `(agent_id, nonce)` -> `409 Conflict`.
The HTTP `200` response returns desired policy revision, desired content bundle digest, and pending queued controls (`delivered` on receipt; `done`/`failed`/`refused` only when reported back by the agent).

### 3.2 `cau-audit/v1` Append-Only Hash Chain
Every console state mutation writes a monotonically sequenced entry whose hash is:
`SHA-256("cau-audit/v1\n" + seq + "\n" + ts_rfc3339nano + "\n" + tenant_id + "\n" + actor + "\n" + action + "\n" + target + "\n" + outcome + "\n" + detail + "\n" + prev_hash)` (with `prev_hash = 64 zero hex chars` for `seq == 1`). Verified end-to-end via `GET /api/v1/audit/verify`.

---

## 4. SIEM, Wazuh & Cross-Host Ingest Protocols

- **Wazuh Manager REST API:** `POST /security/user/authenticate` (Basic auth -> JWT cached ~14m) -> `POST /events` with OCSF Detection Finding payloads. Supports custom CA (`--wazuh-ca` / `siem-ca`) and **SPKI SHA-256 certificate pinning** (`siem-cert-pin`) verified over every cert in the TLS chain. Runs asynchronously with bounded queue (default `4096`) and partial-tail retry.
- **Generic SIEM Collectors (`--sink-url`):** `udp://` (8192 B max datagram), `tcp://` / `tls://` (NDJSON or RFC 6587 octet-counted syslog), `https://` (`POST` with `Authorization` from `--sink-auth-env`). Formats: `ocsf`, `ecs`, `cef`, `leef`, `gelf`, `syslog`, `syslog-ecs`, `syslog-cef`, `syslog-leef`, `otlp`, `stix`.
- **Cross-host Ingest (`cau defend --ingest`):** Reads JSONL files (`1 MiB` line cap, `--ingest-max-age` default `24h`) in CAU incident, OCSF, or flat peer format. Correlates by peer IP and feeds the local network watchlist without executing remote-host actions.

---

## 5. Cryptographic Signing, Update & Baseline Protocols

- **Hybrid Signatures (`cau-hybrid-v1`):**
  - Dual **Ed25519** + **NIST FIPS 204 ML-DSA-65** over identical bytes.
  - A verifier pinning a hybrid public key requires **both** halves to verify; a legacy Ed25519-only verifier still verifies the Ed25519 half cleanly.
  - Domain-separated payloads across `SHA256SUMS` (`cau verify-self`), signature-DB `manifest.json` (`cau update`), model `registry.json` (`cau model verify`), and `integrity.json` (`cau selftest`).
- **Rollback-Resistant Updates (`cau update`):** Verifies signature before reading payload, checks `min_engine_version` and SHA-256 of `hashes.txt`, refuses older `published_at` timestamps than `<db>.manifest` unless `--allow-downgrade` is given, and swaps atomically with `<db>.bak`.
- **Integrity Baseline (`cau-selftest/v3`):** Canonical JSON manifest covering signature DB, YARA rules, fuzzy DB, feed, `/etc/cau/cau.conf`, pinned SIEM target, `cau` binary, and optional canary/`cau-kernel` artifacts.

---

## 6. Inference Sidecar IPC & MCP Server

- **Inference Sidecar (`cau model score`):** Length/size-bounded (`8 MiB`) JSON request/response over a local Unix domain socket (default `/run/cau-model.sock`). Keeps all ML runtime code strictly outside the `cau` process.
- **MCP Server (`cau-mcp`):** Standard JSON-RPC 2.0 over **stdio** (newline-delimited) or **Streamable HTTP** (`POST /mcp`, `4 MiB` body cap, `403` on non-loopback `Origin` header). Every file tool is confined to `--root` allowlist directories.

---

## 7. Complete Byte-Level Reference

For full JSON schemas, HTTP endpoint tables, error codes, and header constants, read [`docs/protocols.md`](https://github.com/s-b-repo/cau/blob/main/docs/protocols.md) and `cau-console/docs/api.md`.

---

## 8. Roadmap Protocols (Not Yet Shipped)

Research items described in [`PLAN.md`](https://github.com/s-b-repo/cau/blob/main/PLAN.md) — including the 5-rung echo-lane transport ladder, garlic-routed peer relays, and hardware-anchored delivery receipts — are **planned future work** and are not shipped in current binaries.
