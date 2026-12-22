# CAU Communication Protocol Specifications (Public Reference)

This document is the public, wire-level specification for every communication
protocol across the CAU EDR ecosystem (`cau`, `cau-mcp`, `cau pq-icmp`,
`cau-console`, `cau-agent`, and the inference sidecar). It is written for
operators, security auditors, integrators, and independent implementers so that
every byte crossing a host or network boundary can be inspected, verified, and
re-implemented without guesswork.

Every wire format below is derived directly from the shipped code. Roadmap
transports that have not yet shipped are separated explicitly in
[Section 9](#9-roadmap-protocols-not-yet-shipped).

## 1. Protocol Matrix and Trust Boundaries

```
                            ┌──────────────────────────────────────────────────────┐
                            │                 ENDPOINT HOST (MIT)                  │
                            │                                                      │
  LLM / IDE ◄── MCP ───────▶│  cau-mcp (JSON-RPC 2.0: stdio | POST /mcp)          │
                            │                                                      │
  ONNX Runtime ◄─ Unix ────▶│  cau (engine + cau defend)  ◄── --ingest JSONL ◄────┼── Firewalls / IDS /
  Sidecar       (4B+JSON)   │    │       │         │                               │   Peer CAU Hosts
                            │    │       │         └── cau-agent (relay)           │
                            └────┼───────┼─────────────────────┼───────────────────┘
                                 │       │                     │
             ┌───────────────────┘       │                     └─────────────────────┐
             ▼ (Free, MIT)               ▼ (Free, MIT)                               ▼ (Commercial)
  ┌────────────────────────┐  ┌──────────────────────────────────┐   ┌────────────────────────────────┐
  │ SIEM / Log Collectors  │  │ cau pq-icmp dashboard (MIT)      │   │ cau-console (Proprietary)      │
  │ • Wazuh REST (HTTPS)   │  │ • Hybrid ML-KEM-1024 + X25519    │   │ • Pull-only HTTPS API          │
  │ • Syslog RFC 5425/6587 │  │ • 4-packet QUIC-FEC (3+1 XOR)    │   │ • HMAC-SHA256 (cau-agent/v1)   │
  │ • CEF/LEEF/GELF/ECS    │  │ • ICMPv4 / ICMPv6 / UDP / HTTPS  │   │ • Monotonic seq + clock replay │
  │ • OpenSearch _bulk     │  │ • Cloudflare Tunnel + Access     │   │ • Offline Ed25519 Licence Gate │
  │ • OTLP /v1/logs        │  │ • Double 8-Digit TOTP + Quorum   │   │ • Append-only SHA-256 Audit    │
  └────────────────────────┘  └──────────────────────────────────┘   └────────────────────────────────┘
```

| Protocol | Wire Version / Magic | Transport | Crypto / Auth | Scope & Licence |
|---|---|---|---|---|
| **PQ-ICMP Envelope** | `PQIC` v1 | ICMPv4/v6, UDP, HTTPS | ML-KEM-1024 + X25519 + HKDF-SHA256 + AES-256-GCM (+ opt. Ed25519) | Free (MIT, `cau`) |
| **QUIC-FEC Framing** | `CAUQ` v1 | ICMPv4/v6, UDP, HTTPS | 3+1 XOR FEC + CRC-32C Castagnoli | Free (MIT, `cau`) |
| **PQ-ICMP Zero-Trust Control API** | HTTP/1.1 + TLS 1.3 / CF Tunnel | HTTPS / HTTP | Double 8-Digit TOTP (Fail-Anywhere-Restart) + Ed25519 agents + PQ-sealed cmds | Free (MIT, `cau`) |
| **Console ↔ Agent Relay** | `cau-agent-req/v1` | HTTPS (pull-only) | `X-CAU-Agent-{ID,Timestamp,Nonce,Sig}` + HMAC-SHA256 + monotonic `seq` + `reported_at` | Commercial (`cau-console`) |
| **Console Operator API** | `/api/v1/*` | HTTPS (TLS 1.2+/1.3) | `Authorization: Bearer` (sessions / API keys) + RBAC + Licence Gate | Commercial (`cau-console`) |
| **Wazuh Forwarder** | Wazuh REST API | HTTPS (TLS 1.2+ + SPKI pin) | HTTP Basic → JWT Bearer → `POST /events` (OCSF) | Free (MIT, `cau`) |
| **SIEM Sink Collector** | RFC 5425/6587, GELF, `_bulk`, OTLP | `udp://`, `tcp://`, `tls://`, `https://` | TLS 1.2+, optional `Authorization` header | Free (MIT, `cau`) |
| **Cross-Host Telemetry Ingest** | JSONL / NDJSON | Local file / directory tail | Inode + 512B tail SHA-256; forced `LayerExternal` | Free (MIT, `cau`) |
| **Supply Chain & Updates** | `cau-hybrid-v1` / Ed25519 | HTTPS or air-gapped dir | Ed25519 or Ed25519 + ML-DSA-65 (FIPS 204) | Free (MIT, `cau`) |
| **Integrity Baseline (`selftest`)** | `cau-selftest/v3` | Local JSON file | Ed25519 over sorted entries + `siem`/`siem-cert` pins | Free (MIT, `cau`) |
| **Inference Sidecar** | Length-prefixed JSON | Unix domain socket | 4B BE length + JSON (`<= 8 MiB`) | Free (MIT, `cau`) |
| **Model Context Protocol** | JSON-RPC 2.0 | stdio / Streamable HTTP | Loopback `Origin` guard + `--root` sandbox | Free (MIT, `cau-mcp`) |

**Shared transport invariants across the entire ecosystem:**
1. **Pull-only management:** Neither `cau pq-icmp dashboard` nor `cau-console` ever initiates an inbound TCP/UDP connection to an endpoint agent. Agents behind NAT or strict egress firewalls operate identically to directly routable hosts.
2. **Bounded frames everywhere:** Every parser and HTTP handler enforces hard byte caps before allocation (`4 MiB` PQ envelope, `8 MiB` console API / sidecar frame, `4 MiB` MCP HTTP body, `8192 B` UDP collector datagram, `1 MiB` ingest line).
3. **No secrets in argv or query strings:** Passwords, tokens, and credentials travel in headers (`Authorization`, `X-CAU-Agent`, `CF-Access-Client-Secret`), environment variables (`WAZUH_PASSWORD`, `CAU_DASHBOARD_TOKEN`), or mode `0600` files — never in URLs or command-line arguments.
4. **Terminology honesty:** `cau pq-icmp` uses **post-quantum cryptography** (NIST FIPS 203 ML-KEM-1024 combined with X25519) to protect against harvest-now-decrypt-later quantum adversaries; it is not hardware Quantum Key Distribution (QKD).

---

## 2. Post-Quantum Multi-Channel Transport & Zero-Trust Dashboard (`cau pq-icmp`)

Implemented in `cau/internal/pqicmp/` and exposed via `cau pq-icmp` and `cau defend` (`--pq-icmp-target`, `--pq-icmp-pubkey`, `--pq-icmp-transport`, `--pq-icmp-channels`). Uses Go's standard library exclusively (`crypto/mlkem`, `crypto/ecdh`, `crypto/hkdf`, `crypto/aes`, `crypto/cipher`, `crypto/ed25519`).

### 2.1 Hybrid Key Representation (`cau-pqicmp-v1`)

Keys are serialized as auditable 3-line UTF-8 text files (max read bound: `1 MiB`).

**Public key (`.pub`, mode `0644`):**
```text
cau-pqicmp-v1 public-key
ml-kem-1024: <standard-base64 of 1568-byte ML-KEM-1024 encapsulation key>
x25519: <standard-base64 of 32-byte X25519 public key>
```

**Private key (`.key`, mode `0600`):**
```text
cau-pqicmp-v1 private-key
ml-kem-1024-seed: <standard-base64 of 64-byte ML-KEM-1024 decapsulation seed>
x25519-priv: <standard-base64 of 32-byte X25519 private scalar>
```

Fingerprint: `SHA-256(public_key_text_bytes)` encoded as lowercase hex (64 hex characters). Used by `deploy-agent.sh --pubkey-sha256` and `GET /api/v1/health` (`public_key_sha256`).

### 2.2 Encrypted Envelope Wire Format (`PQIC` v1)

Cipher suite identifier: `ML-KEM-1024+X25519+HKDF-SHA256+AES-256-GCM`.
Plaintext cap: `maxEnvelopeBytes = 4,194,304` bytes (4 MiB).

**Compression rule:** If `len(plaintext) >= 128`, the sender attempts gzip (`BestSpeed`). If the compressed output is strictly smaller than `plaintext`, bit 0 (`0x01`) of `flags` is set and the compressed bytes are encrypted. Decryption enforces `io.LimitReader(zr, maxEnvelopeBytes+1)` to block decompression bombs.

**Binary wire layout (all multi-byte integers big-endian):**

| Offset | Length (bytes) | Field | Value / Semantics |
|---|---:|---|---|
| `0` | `4` | `magic` | ASCII `"PQIC"` (`0x50 0x51 0x49 0x43`) |
| `4` | `1` | `version` | `0x01` |
| `5` | `1` | `flags` | Bit 0 (`0x01`): gzip-compressed plaintext; Bit 1 (`0x02`): Ed25519 signature appended |
| `6` | `2` | `mlkem_ct_len` | `uint16` BE, MUST equal `1568` (`mlkem.CiphertextSize1024`) |
| `8` | `32` | `ephem_x25519_pub` | Sender's fresh ephemeral X25519 public key |
| `40` | `1568` | `mlkem_ct` | ML-KEM-1024 encapsulation ciphertext |
| `1608` | `12` | `gcm_nonce` | Cryptographically random 96-bit AES-256-GCM nonce |
| `1620` | `N + 16` | `gcm_ciphertext` | AES-256-GCM ciphertext (`N` bytes) followed by 16-byte authentication tag |
| `1620+N+16` | `64` (optional) | `ed25519_sig` | Present iff `flags & 0x02 != 0`: Ed25519 signature over `SHA-256(bytes[0 .. 1620+N+16))` |

Minimum valid envelope length: `1620 + 16 = 1636` bytes (unsigned), or `1700` bytes (signed).

**Hybrid Key Derivation:**
```text
(mlkemSS, mlkemCT) = ML-KEM-1024.Encapsulate(recipient.MLKEM)   # 32B shared secret
xSS                = X25519(ephemPriv, recipient.X25519)        # 32B shared secret
ikm                = mlkemSS || xSS                             # 64B input keying material
salt               = SHA-256(ephemPub || mlkemCT)               # 32B transcript salt
aesKey             = HKDF-SHA256(ikm, salt,
                       info = "cau-pqicmp-v1-mlkem1024-x25519-aes256gcm",
                       length = 32)
```

**AEAD Associated Data (`fullAAD`):**
```text
fullAAD = envelope_bytes[0 .. 1620) || caller_aad
```
Binding the 1620-byte header into AAD makes magic, version, flags, ciphertext length, ephemeral X25519 key, ML-KEM ciphertext, and nonce tamper-evident.

**Context-specific `caller_aad` values:**

| Context | `caller_aad` bytes |
|---|---|
| Multi-channel QUIC-FEC alert (`SendPayload`) | `uint64_be(stream_id) \|\| uint32_be(message_id)` (12 bytes) |
| Single-envelope PQ-HTTP (`POST /api/v1/alerts/pq`) | Optional base64 `aad_b64` from JSON body (empty by default) |
| Encrypted alert export (`GET /api/v1/alerts` + `X-CAU-PQ-PubKey`) | `"cau-dashboard-alerts-v1"` |
| Encrypted remote agent command poll (`POST /api/v1/agents/poll`) | `"cau-agent-commands-v1|" + agent_id` |

**Optional Sender Authentication:** When a dashboard configures `VerifySender` (Ed25519 public key), envelopes without `flagSigned` (`0x02`) or with an invalid signature are rejected with `ErrBadSignature` before decapsulation.

### 2.3 QUIC-Inspired 4-Packet Forward Error Correction (`CAUQ` v1)

Every sealed `PQIC` envelope sent via `MultiChannelSender` is split into **4-packet FEC stripes**:
- `DataShards = 3`, `ParityShards = 1`, `TotalShards = 4`.
- `DefaultMaxShardPayload = 960` bytes (total ICMP frame `8 + 36 + 960 = 1004` bytes, well below 1500B Ethernet MTU to avoid IP fragmentation).
- `stripeBytes = maxShardPayload * 3` (2880 bytes by default).
- For each stripe `s`, `shardLen = ceil(len(chunk) / 3)` (minimum 1 byte). Data shards `0, 1, 2` are zero-padded to `shardLen`; parity shard `3` is their bytewise XOR: `P[j] = D0[j] ^ D1[j] ^ D2[j]`.
- Any **1 of 4** packets in a stripe may be lost, infinitely delayed, or corrupted (rejected by CRC-32C) and the receiver reconstructs the missing data shard losslessly with zero retransmissions.

**36-byte fixed packet header + payload (big-endian):**

| Offset | Length | Field | Description |
|---|---:|---|---|
| `0` | `4` | `magic` | ASCII `"CAUQ"` (`0x43 0x41 0x55 0x51`) |
| `4` | `1` | `version` | `0x01` |
| `5` | `1` | `flags` | Bit 0 (`0x01`): parity shard (`shard_index == 3`) |
| `6` | `2` | `channel_id` | `uint16` BE parallel channel index (`0..channels-1`) |
| `8` | `8` | `stream_id` | `uint64` BE random per-sender connection/stream identifier |
| `16` | `4` | `message_id` | `uint32` BE monotonic per-stream message sequence (`1, 2, ...`) |
| `20` | `2` | `stripe_index` | `uint16` BE (`0 .. total_stripes-1`) |
| `22` | `2` | `total_stripes` | `uint16` BE (`1 .. 4096`) |
| `24` | `1` | `shard_index` | `0, 1, 2` = data; `3` = XOR parity |
| `25` | `1` | `total_shards` | MUST equal `4` |
| `26` | `4` | `orig_len` | `uint32` BE exact unpadded `PQIC` envelope length (`1 .. 4194304`) |
| `30` | `2` | `shard_len` | `uint16` BE payload byte length (`>= 1`) |
| `32` | `4` | `crc32c` | `uint32` BE Castagnoli CRC-32C over `bytes[0..32) \|\| payload` |
| `36` | `shard_len` | `payload` | Raw shard bytes |

**Reassembler bounds and duplicate handling:**
- `maxStripesPerMsg = 4096`, `maxInFlightMsgs = 256` (oldest-evicted on overflow), `defaultReasmTTL = 30s`.
- Completed `(stream_id, message_id)` keys are retained in `doneSeen` for `2 * TTL` (`60s`) so late 4th shards and duplicates are silently counted as `shards_duplicate` rather than re-delivering the message.
- After all stripes complete, concatenated data shards are trimmed to exact `orig_len`, then passed to `Open()` with `aad = uint64_be(stream_id) || uint32_be(message_id)`.

### 2.4 Carrier Encapsulations & Multi-Channel Striping

`MultiChannelSender` uses `DefaultChannels = 4` (configurable up to `MaxChannels = 16`). For each shard `i` in stripe starting at `stripeStart`:
- `chIdx = (stripeStart + i) % channels`
- `target = targets[chIdx % len(targets)]` (stripes across multiple dashboard targets if comma-separated)
- `icmpID = BaseICMPID + uint16(chIdx)` (`DefaultBaseICMPID = 0xCA00`, so channels 0..3 use `0xCA00..0xCA03`)
- `seq = uint16(chanSeq[chIdx].Add(1))`
- All 4 shards of a stripe transmit in parallel goroutines; the stripe succeeds if `>= 3` shards transmit without error.

**Four supported carriers:**

1. **Raw ICMPv4 (`--transport icmp`)** — `net.ListenPacket("ip4:icmp", ...)`. Standard RFC 792 Echo Request (`Type=8, Code=0`) with RFC 1071 16-bit one's-complement checksum over the 8-byte ICMP header + `CAUQ` payload. Requires root / `CAP_NET_RAW` (Linux/macOS/Android) or Administrator (Windows).
2. **Raw ICMPv6 (`--transport icmp6`)** — `net.ListenPacket("ip6:ipv6-icmp", ...)`. RFC 4443 Echo Request (`Type=128, Code=0`, kernel computes IPv6 pseudo-header checksum).
3. **UDP-Encapsulated ICMP (`--transport udp`)** — Exact same RFC 792 8-byte ICMP Echo + `CAUQ` bytes carried as UDP datagram payload (default listen `0.0.0.0:9443`). Requires no elevated privileges and traverses NAT.
4. **HTTPS / Cloudflare Tunnel FEC (`--transport https`)** — `POST <target>/api/v1/shards/pq` with `Content-Type: application/octet-stream`, raw RFC 792 ICMP Echo + `CAUQ` body (max `8192` bytes), plus headers `X-CAU-ICMP-ID` and `X-CAU-ICMP-Seq` (and optional `Authorization: Bearer` / `CF-Access-Client-Id` + `CF-Access-Client-Secret`). Returns `202 Accepted` with `{"status":"accepted","delivered":<bool>}`.
5. **Single-Envelope PQ-HTTP (`--transport http` on `cau pq-icmp send`)** — `POST <target>/api/v1/alerts/pq` with JSON `{"pq_envelope_b64":"...","aad_b64":"..."}` (max body `2 MiB`). Returns `202 Accepted`.

### 2.5 Zero-Trust Double 8-Digit TOTP Passwordless Auth Protocol

Implements passwordless dual-layer authentication modeled on *"Can 2FA Replace Passwords? Double 8-Digit TOTP, Stress-Tested"*. There is **no password field** in `ACLUser`.

- **TOTP parameters:** RFC 6238, `TOTPDigits = 8` (`mod 100,000,000`), `TOTPPeriod = 30s`, `TOTPDefaultAlgo = "SHA256"` (also accepts `"SHA1"`).
- **Dual seeds:** Each enrolled operator gets two independent 256-bit cryptographically random secrets (`SeedA` Layer 1, `SeedB` Layer 2) encoded in unpadded uppercase Base32 (RFC 4648), provisioned via two separate `otpauth://totp/<issuer>:<user>-L1|L2?...` URIs onto two separate physical authenticators. Combined per-window code space: `10^8 × 10^8 = 10^16`.
- **Fail-Anywhere-Restart Challenge Protocol:**
  1. Client calls `POST /api/v1/auth/challenge` with `{username, action, targets?, artifact?, reason?, command_id?}`.
  2. Server computes the canonical **action digest**:
     ```text
     canonical = trim(action) + "\x00" + join(sort(trimmed_targets), ",") + "\x00" + trim(artifact) + "\x00" + trim(reason)
     action_digest = lowercase_hex(SHA-256(canonical))
     ```
  3. Server issues a random 128-bit hex `challenge_id` bound to `(username, action, target_scope, action_digest, client_ip)` with `challengeTTL = 60s` (`maxChallenges = 4096`). Does **not** reveal whether `username` exists.
  4. Client submits `(challenge_id, username, totp1, totp2)` to the target endpoint.
  5. Server **immediately deletes `challenge_id`** before evaluating credentials (Fail-Anywhere-Restart: no retry, no partial state).
  6. Server evaluates **both** Layer 1 and Layer 2 without short-circuiting (`subtle.ConstantTimeCompare`), checking `step > lastUsedStep` (monotonic single-use consumption within the same 30s window). Default `totp-skew = 0` (strict current step; optional `1` allows `±30s`).
  7. Any failure returns opaque HTTP `401` (`ErrAuthFailed`) without revealing which layer failed, whether the user exists, or whether a code was replayed.
- **Rate limiting & lockout:**
  - Per-user consecutive failures: after `maxFailuresLock = 5` failures, exponential lockout `30s << min(fails - 5, 5)` up to `maxLockout = 15m` (HTTP `429`). Cleared on valid verification.
  - Per-IP auth burst: `20` attempts / minute (`ipBurstLimit`).
  - Global HTTP per-IP rate limit: `300` requests / minute.
- **Read-only sessions vs serious commands:**
  - `POST /api/v1/auth/session` exchanges a verified `session:read` challenge for a `zt_<64-hex>` Bearer token valid for `ReadSessionTTLSec` (default `300s`) and pinned to `client_ip`.
  - **Serious actions NEVER accept a read session token or static API token**; every invocation requires a fresh, action-digest-bound Double 8-Digit TOTP challenge:
    `command:quarantine`, `command:allow`, `command:isolate`, `command:kill`, `command:mass_quarantine`, `command:mass_allow`, `relay:send`, `acl:manage`.
  - **Dual-Control Quorum:** When `mass_command_quorum = 2`, `mass_quarantine` and `mass_allow` enter `status = "pending_quorum"` until a **second distinct** authorized admin verifies their own independent Double-TOTP challenge on `POST /api/v1/commands/approve`.

### 2.6 Default-Deny RBAC Matrix & Audit Chain

| Role | Default Permissions |
|---|---|
| `viewer` | `health:read`, `alerts:read`, `agents:read` |
| `auditor` | `viewer` + `audit:read` |
| `responder` | `viewer` + `command:quarantine`, `command:allow`, `command:isolate`, `command:kill` (requires explicit `--agents` glob scope) |
| `admin` | `auditor` + `responder` + `command:mass_quarantine`, `command:mass_allow`, `relay:send`, `acl:manage` |

Every allow/deny decision is appended to a SHA-256 hash-chained JSONL audit log (`--audit-log`, mode `0600`), starting from `prev_hash = 64 × '0'`, where `entry_hash = hex(SHA-256(json(entry_with_empty_entry_hash)))`.

### 2.7 Remote Agent Control Protocol & Dashboard HTTP API

Remote agents maintain a persistent Ed25519 identity key (`agent-ed25519.key`, `0600`) and hybrid ML-KEM-1024+X25519 key pair (`agent-pq.key`, `0600`). Signed timestamps are accepted within `agentSigWindow = ±120s`.

| Endpoint | Method | Auth / Signature Format | Purpose |
|---|---|---|---|
| `/` | GET | Public (HTML UI, strict CSP) | Embedded Zero-Trust Dashboard UI |
| `/api/v1/pubkey` | GET | Public (`text/plain`) | Dashboard `cau-pqicmp-v1 public-key` |
| `/api/v1/auth/challenge` | POST | Public (rate-limited) | Request single-use action-bound challenge |
| `/api/v1/auth/session` | POST | Double-TOTP (`session:read`) | Mint IP-bound `zt_` read session |
| `/api/v1/auth/logout` | POST | `zt_` Bearer | Revoke current read session |
| `/api/v1/health` | GET | Read session (`health:read`) | Crypto, FEC, ACL, agent, relay, audit status |
| `/api/v1/tunnel` | GET | Read session (`health:read`) | Cloudflare config & onboarding commands |
| `/api/v1/alerts` | GET | Read session (`alerts:read`) | List alerts; if `X-CAU-PQ-PubKey` header (b64 key) is present, returns PQ-sealed `pq_envelope_b64` |
| `/api/v1/alerts/pq` | POST | PQ envelope (+ opt. Bearer) | Ingest single `PQIC` alert envelope |
| `/api/v1/shards/pq` | POST | ICMP+`CAUQ`+`PQIC` (+ opt. Bearer) | Ingest QUIC-FEC shard over HTTPS/CF Tunnel |
| `/api/v1/agents` | GET | Read session (`agents:read`) | List registered remote agents |
| `/api/v1/agents/register` | POST | Ed25519 over `"register\|<id>\|<ts>"` (+ opt. `enroll_token` / `X-CAU-Enroll-Token`) | Register agent & TOFU-pin Ed25519 + PQ keys (`409` on key mismatch) |
| `/api/v1/agents/poll` | POST | Ed25519 over `"poll\|<id>\|<ts>"` | Pull pending serious commands sealed to agent's PQ pubkey (`aad = "cau-agent-commands-v1\|<id>"`) |
| `/api/v1/agents/ack` | POST | Ed25519 over `"ack\|<id>\|<cmd_id>\|<status>\|<ts>"` | Report command execution receipt |
| `/api/v1/agents/group`, `status`, `revoke` | POST | Double-TOTP (`acl:manage`) | Reassign group, suspend/isolate/activate, or revoke agent |
| `/api/v1/commands` | GET / POST | GET: `agents:read`; POST: Double-TOTP + ACL | List or submit serious command (`202 Accepted`) |
| `/api/v1/commands/approve`, `cancel` | POST | Double-TOTP | Second-admin quorum approval or command cancellation |
| `/api/v1/policies`, `policies/delete` | GET / POST | GET: `agents:read`; POST: Double-TOTP | Fleet allow/quarantine policy entries |
| `/api/v1/enroll-tokens`, `revoke` | GET / POST | GET: `acl:manage`; POST: Double-TOTP (`acl:manage`) | Mint (`cau_enroll_<64hex>`, shown once, SHA-256 stored) or revoke agent tokens |
| `/api/v1/acl/users`, `acl/revoke` | GET / POST | GET: `acl:manage`; POST: Double-TOTP (`acl:manage`) | Manage ACL operators (seeds always redacted on GET) |
| `/api/v1/audit` | GET | Read session (`audit:read`) | Query hash-chained audit entries + `chain_valid` |
| `/api/v1/relay` | POST | Double-TOTP (`relay:send`) or ingest Bearer | Relay payload upstream via `MultiChannelSender` |

**HTTP Security Controls:** Every response sets `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Cache-Control: no-store`, `Referrer-Policy: no-referrer`, `Cross-Origin-Opener-Policy: same-origin`, `Cross-Origin-Resource-Policy: same-origin`, `Permissions-Policy: camera=(), microphone=(), geolocation=()`, and `Strict-Transport-Security` when TLS or Cloudflare Tunnel is active. State-changing browser requests enforce same-origin `Origin` CSRF validation. In Cloudflare Tunnel mode, `CF-Connecting-IP` / `X-Forwarded-For` are honored **only** when the TCP peer is inside `TrustedProxyCIDRs` (default `127.0.0.1/32,::1/128`); when `--cf-require-access` is set, `Cf-Access-Jwt-Assertion` is checked for structure, `exp`, `nbf`, and optional `--cf-access-aud`.

---

## 3. Commercial Console ↔ Agent Relay Protocol (`cau-console` / `cau-agent`)

Implemented in `cau-console/internal/fleet/`, `cau-console/internal/api/`, and `cau-console/cmd/cau-agent/`.

### 3.1 Directional & Security Invariants

1. **Pull-only:** The console never dials an agent. Every heartbeat, incident batch, policy fetch, content report, and command pull is initiated outbound by `cau-agent`.
2. **Identity & Credential Separation:** At enrollment (`POST /api/v1/agents/enroll`, closed by default until `auth.allow_agent_enrollment` is enabled), the console generates a random `agent_id` (`ag-<20 lowercase hex chars>`) and a 256-bit hex secret (`64 hex chars`), returned **once**. The console stores only `SHA-256(secret)` in its state store; a stolen state file cannot forge heartbeats.
3. **Request size cap:** All HTTP bodies are capped at `MaxBodyBytes = 8 MiB`.
4. **TLS enforcement:** Non-loopback bind addresses without TLS are refused at startup (`config.Validate`).

### 3.2 Canonical HMAC-SHA256 Signing (`cau-agent-req/v1` & payload `cau-agent/v1`)

Agents sign every outbound HTTP request using `cau-agent-req/v1` headers (`X-CAU-Agent-ID`, `X-CAU-Agent-Timestamp`, `X-CAU-Agent-Nonce`, `X-CAU-Agent-Sig`; raw `X-CAU-Agent` is explicitly deleted by `fleet.SignHTTPRequest`):

```text
canonical =
  "cau-agent-req/v1\n"
  + UPPER(method) + "\n"
  + request_uri + "\n"
  + agent_id + "\n"
  + timestamp_rfc3339nano_utc + "\n"
  + nonce_hex_128bit + "\n"
  + lowercase_hex(SHA-256(body_bytes)) + "\n"

X-CAU-Agent-Sig = lowercase_hex(HMAC-SHA256(key = agent_secret, msg = canonical))
```

Request-header signatures enforce `5m` clock skew (`ReqSignSkew`) and `10m` per-agent nonce replay rejection (`ReqNonceTTL`). In addition, JSON push envelopes carry payload-level HMAC-SHA256 (`cau-agent/v1`) over:

```text
canonical =
  "cau-agent/v1\n"
  "id="       + agent_id + "\n"
  "seq="      + decimal(seq) + "\n"
  "reported=" + reported_at.UTC().Format(RFC3339Nano) + "\n"
  [ "nonce="  + nonce + "\n" ]          # omitted when nonce is empty
  + payload_bytes + "\n"

signature = lowercase_hex(HMAC-SHA256(key = agent_secret, msg = canonical))
```

- For **`POST /api/v1/agent/heartbeat`**, `payload_bytes` is the canonical JSON encoding of `heartbeat.evidence` (`fleet.Sign`).
- For **`POST /api/v1/agent/incidents`**, `payload_bytes` is the raw `payload` JSON bytes exactly as received on the wire (`fleet.VerifyPayload`), preventing re-marshaling drift.
- Verification uses constant-time `hmac.Equal` (`fleet.VerifyPayload`).

### 3.3 Dual Replay Protection

Every heartbeat MUST satisfy **both** replay checks:

| Check | Rule | Rejection Status |
|---|---|---|
| Sequence floor | `seq >= 1` and `seq > agent.HeartbeatSeq` | `400 Bad Request` (`seq == 0`) / `409 Conflict` (`seq <= HeartbeatSeq`) |
| Future clock skew | `reported_at <= server_now + 10m` (`FutureSkew`) | `400 Bad Request` |
| Backdated clock replay | `reported_at >= agent.LastSeenAt - 10m` | `409 Conflict` |
| Credential / signature | Valid `X-CAU-Agent` + matching HMAC-SHA256 | `401 Unauthorized` |
| Revoked agent | `agent.State != "revoked"` | `403 Forbidden` |

### 3.4 Agent Wire Endpoints

| Method | Endpoint | Request Envelope | Response |
|---|---|---|---|
| `POST` | `/api/v1/agent/heartbeat` | `{agent_id, seq, reported_at, nonce?, signature, heartbeat: {hostname?, platform?, engine_version?, kernel_sensor?, labels?, policy_revision?, content_revision?, evidence, commands?}}` | `{accepted: true, server_time, nonce?, commands?: [...], policy_revision, content_revision}` |
| `POST` | `/api/v1/agent/incidents` | `{agent_id, seq, reported_at, nonce?, signature, payload: <incidents.Report JSON>}` | `{accepted, updated, received}` |
| `GET` | `/api/v1/agent/policy` | `{agent_id, seq, reported_at, nonce?}` | `{agent_id, policy_revision, revisions: [...], conflicts: [...]}` (conflicts reported, never silently resolved) |
| `POST` | `/api/v1/agent/content` | `{agent_id, ..., revision, digest}` | `{state, published_revision?, published_digest?, download?}` |
| `POST` | `/api/v1/agent/model` | `{agent_id, ..., name, version, digest}` | `{recorded: true, published_name?, published_digest?, published_path?}` |

**Allowed Console Controls (`fleet.Controls`):** Any control outside this fixed allowlist is rejected at queue time (`POST /api/v1/commands` → `202 Accepted` with `state: "queued"`, default `CommandTTL = 24h`):
`scan.start`, `scan.stop`, `quarantine.add`, `quarantine.restore`, `net.block`, `net.unblock`, `process.stop`, `process.kill`, `host.isolate`, `host.unisolate`, `content.update`, `policy.apply`, `report.collect`.

Command lifecycle: `queued` → `delivered` (claimed on heartbeat) → `done` | `failed` | `refused` (reported via `heartbeat.commands[]`) or `expired` (`SweepExpired`).

### 3.5 Operator HTTP Auth & Console Audit Hash Chain (`cau-audit/v1`)

- **Operator auth:** `Authorization: Bearer <token>` only. Passwords hashed with PBKDF2-SHA256 (`600,000` iterations, 16B random salt, 32B key; minimum length 12 chars). Sessions last `12h` (human) or `30d` (agent), sliding within 1 hour of expiry, stored as `SHA-256(token)`. API keys carry 256 bits of entropy, are returned once on creation, and are gated by the `api.keys` licence capability.
- **Anti-enumeration:** Cross-tenant resources return `404 Not Found` (never `403`); all login failures return `401 credential is not accepted`.
- **Error shape:** `{"error":"...","detail":"...","code":"...","request_id":"<16-hex>"}`.
- **Console Audit Hash Chain (`cau-audit/v1`):** One append-only chain per tenant, anchored at `prev = "genesis"`. Each entry's digest is `lowercase_hex(SHA-256(canonical))`:
  ```text
  cau-audit/v1\n
  seq=<uint64>\n
  tenant=<tenant_id>\n
  at=<RFC3339Nano UTC>\n
  actor=<actor>\n
  actor_kind=<human|apikey|platform|agent|system|anonymous>\n
  action=<fixed_verb>\n
  subject=<subject>\n
  subject_kind=<agent|user|policy|incident|tenant|apikey|session|content|model|console>\n
  outcome=<succeeded|failed|refused|partial>\n
  detail=<detail>\n
  [fields:\n<sorted_key>=<value>\n...]
  prev=<previous_digest_or_genesis>\n
  ```
  Verified end-to-end on disk via `GET /api/v1/audit/verify` and on startup (`audit.verify_on_start = true`).

---

## 4. SIEM & Collector Forwarding Protocols (Free)

Implemented in `cau/internal/forward/` (`sink.go`, `wazuh/`, `collector/`). Always free and MIT. Forwarding failures **never** alter `cau scan` exit codes or stall `cau defend` detection.

### 4.1 Bounded Async Queue (`forward.Sink`)

| Parameter | Default | Behaviour |
|---|---|---|
| `Queue` | `4096` events (`--forward-queue`) | Non-blocking `Offer()`; when full, evicts oldest entry and increments `Dropped` |
| `Batch` | `100` events | Matches Wazuh `/events` max batch size |
| `Flush` | `5s` | Ensures single incidents on quiet hosts ship promptly |
| `Retries` | `3` per round | Exponential backoff `2s` → `4s` → `8s`, round cooldown capped at `MaxBackoff = 60s` |
| `Timeout` | `60s` per send round | Hard-cancelled on daemon shutdown grace expiry |

### 4.2 Wazuh Manager REST API (`internal/forward/wazuh`)

1. **Transport:** HTTPS with TLS 1.2+ (`DefaultTimeout = 10s`). Plain `http://` is refused unless `--wazuh-insecure` / `siem-insecure = true`.
2. **SPKI Public-Key Pinning (`siem-cert-pin`):** Optional SHA-256 digest over DER `SubjectPublicKeyInfo` (`sha256/<base64>` or 64-char hex; comma-separated for zero-downtime key rotation). Verified **in addition to** normal certificate-chain validation; any certificate in the presented chain may match. On mismatch, the observed pin is logged. Pinning + `--wazuh-insecure` is rejected as a configuration error.
3. **Authentication:** `POST <base>/security/user/authenticate` with `Authorization: Basic base64(user:pass)`. Extracts `data.token` (short-lived JWT). Password is sourced from `--wazuh-password-env` (default `WAZUH_PASSWORD`).
4. **Event delivery:** `POST <base>/events` with `Authorization: Bearer <jwt>`, `Content-Type: application/json`, and body `{"events": ["<serialized OCSF Detection Finding JSON>", ...]}` (max `MaxEventsPerRequest = 100` per POST).

### 4.3 Generic SIEM Sink Collector (`internal/forward/collector`, `--sink-url`)

Delivering the exact bytes produced by `--format <fmt>` to a remote collector:

| URL Scheme | Allowed Formats | Wire Framing / HTTP Body | Constraints |
|---|---|---|---|
| `udp://host:port` | `ecs`, `cef`, `leef`, `gelf`, `syslog`, `syslog-ecs`, `syslog-cef`, `syslog-leef` | 1 event per UDP datagram | `MaxDatagram = 8192` bytes (larger events counted as oversize, never truncated) |
| `tcp://host:port` | Same stream formats | `syslog*`: RFC 6587 octet counting (`<len> <frame>`); `gelf`: NUL (`\x00`) terminated; `ecs`/`cef`/`leef`: `\n` delimited | Cleartext (reported on status line) |
| `tls://host:port` | Same stream formats | Same framing over TLS 1.2+ (RFC 5425 for syslog) | Custom CA via `--sink-ca` |
| `https://host/path` (`http://` requires `--sink-insecure`) | Stream formats + `otlp` | `otlp`: single `application/json` `ExportLogsServiceRequest`; `gelf`: 1 POST per event (`application/json`); `ecs` + `--sink-index`: OpenSearch/Elasticsearch `_bulk` NDJSON (`{"create":{"_index":"..."}}`, max `500` docs/request, per-item 2xx/429/5xx/4xx accounting); others: NDJSON (`application/x-ndjson` or `text/plain`) | HTTP redirects refused (`ErrUseLastResponse`); auth header from `--sink-auth-env` |

*(Note: `stix` is a bundle for TAXII servers and is rejected by `--sink-url`; write with `--format stix --output`.)*

---

## 5. Cross-Host Telemetry Ingestion Protocol (`--ingest`)

Implemented in `cau/internal/ingest/`. Allows `cau defend` to correlate evidence from peer CAU hosts, firewalls, and IDSes without a central console.

- **Discovery & framing:** Reads single files or directories (1 level deep, extensions `.json`, `.jsonl`, `.log`, `.ndjson`), skipping non-regular files via `safefs.Open` (cannot block on FIFOs).
- **Cursor & rotation tracking:** Remembers `(os.FileInfo, byte_offset, SHA-256(last 512B))` per file. If inode changes, file shrinks, or the 512-byte tail digest changes, the cursor resets cleanly.
- **Budgets:** `DefaultMaxBytes = 8 MiB` per file per pass, `DefaultMaxEvents = 4096` signals per pass (round-robin fairness across files), `maxLineBytes = 1 MiB`, `DefaultMaxAge = 24h` (`--ingest-max-age`).
- **Three accepted JSON line schemas:**
  1. **CAU Incident (bare or OCSF envelope):** `{"incident": {...}}` or OCSF `{"unmapped": {"incident": {...}, "agent_host": "..."}}`. Preserves scores and tags class as `<orig_layer>/<class>`.
  2. **Generic OCSF (`class_uid` present):** Maps `severity`/`severity_id` (Critical/Fatal→9, High→7, Medium→4, Low→2, Info→1; forced to `1` if `is_alert: false`), extracts ATT&CK UIDs, `src_endpoint.ip`/`dst_endpoint.ip` as linkable peers, and file paths.
  3. **Plain JSON Event:** `{"host","source","class","score","technique","detail","message","file","files","pid","peer","peers","live","definitive","advisory"}` (default score `4` when omitted; class prefixed `external.`).
- **Security invariant:** Every ingested signal is forced to `Layer = LayerExternal` with a non-empty `Host` (fallback: filename stem, then `"unknown-sensor"`). Cross-host signals join **only** on linkable peer IPs and **never** direct a local host response (`correlate.PlanFor` ignores remote signals for process/file/block actions).

---

## 6. Supply-Chain, Update, Integrity & Model Protocols

### 6.1 Release & Update Signature Formats (`Ed25519` and `cau-hybrid-v1`)

Implemented in `cau/internal/release/`. Used by `cau verify-self`, `cau update`, `cau bundle`, and `cau model`.

**Classical Ed25519 bare forms:**
- Public key: `64` hex chars (`32` bytes)
- Private key: `64` hex chars (`32`-byte seed) or `128` hex chars (`seed || pub`)
- Signature: `128` hex chars or `64` raw bytes

**Hybrid Post-Quantum text form (`cau-hybrid-v1`: Ed25519 + NIST FIPS 204 ML-DSA-65):**
Strict 3-line UTF-8 text object (max `16 KiB`, exact line order, lowercase hex only, no trailing lines):
```text
cau-hybrid-v1 <public-key|private-key|signature>
ed25519: <lowercase-hex>
ml-dsa-65: <lowercase-hex>
```

| Kind | `ed25519` size | `ml-dsa-65` size | Exact File Size (LF) |
|---|---:|---:|---:|
| `public-key` | 32 B (`64` hex) | 1952 B (`3904` hex) | `4015` bytes |
| `private-key` | 32 B seed (`64` hex) | 32 B seed (`64` hex) | `175` bytes |
| `signature` | 64 B (`128` hex) | 3309 B (`6618` hex) | `6792` bytes |

**Domain separation (FIPS 204 `Context` string for ML-DSA-65):**
- `cau-v1-release-checksums` — `SHA256SUMS` (`cau verify-self`, `cau bundle checksums`)
- `cau-v1-update-manifest` — `manifest.json` (`cau update`, `cau bundle update`)
- `cau-v1-model-registry` — canonical model registry JSON (`cau model`)

**Fail-closed verification rules (never negotiated with the artifact):**
- **Hybrid trusted key:** Requires **both** valid Ed25519 AND valid ML-DSA-65 over the same bytes and domain. An Ed25519-only signature is rejected (anti-downgrade). A binary built without `crypto/mldsa` (Go < 1.27 or `nomldsa`) returns `ErrPQUnavailable` and never falls back to Ed25519.
- **Ed25519-only trusted key:** Verifies the Ed25519 half; accepts a well-formed hybrid signature on its Ed25519 half while reporting `PQUnchecked = true` so the operator knows ML-DSA-65 was not verified.

### 6.2 Signed Update Bundle (`cau update`)

A bundle consists of three files (from `--url` HTTPS or `--from` local directory; caps: `256 MiB` payload, `1 MiB` manifest/sig):
1. `hashes.txt` — signature database payload.
2. `manifest.json` — `{"schema":1,"db_version":"...","min_engine_version":"...","sha256":"<64-hex>","created":"<RFC3339 UTC>"}`.
3. `manifest.json.sig` — detached Ed25519 or `cau-hybrid-v1` signature over exact `manifest.json` bytes (`DomainUpdateManifest`).

**Verification & apply order (fail-closed):**
1. Verify detached signature against pinned key (`--pubkey` / `$CAU_UPDATE_PUBKEY` / build-pinned key).
2. Parse `manifest.json` (`schema == 1`), verify `SHA-256(hashes.txt) == manifest.sha256`, verify `running_version >= min_engine_version`.
3. Anti-rollback check against `<db>.manifest`: refuse if `bundle.created < installed.created` (or missing timestamp against a dated install) unless `--allow-downgrade`.
4. Atomically write backup `<db>.bak`, atomically replace `<db>` (`temp` + `chmod 0644` + `fsync` + `rename` + dir `fsync`), and write `<db>.manifest`.

### 6.3 Signed Integrity Baseline (`cau selftest`, `cau-selftest/v3`)

Stored as `integrity.json` (`schema: 3`). Covers regular files and sorted directory trees (symlinks bound by `SHA-256("symlink\x00" + target)`), plus signed configuration pins (`siem`, `siem-cert`).

**Canonical `SigningBytes()` signed by Ed25519 (excludes `created_at` and `signature`):**
```text
cau-selftest/v3\n
<name>|<path>|<sha256>|<is_dir>\n     # entries sorted by Name
...
pin|<pin_name>|<pin_value>\n          # emitted only when Pins is non-empty, sorted by key
```
*(Legacy schema 2 omitted `<path>`; `VerifyPathSignature` rejects schema < 3 where path authentication is required.)* When `SELFTEST_PUBKEY` is linked at build time (`make build SELFTEST_PUBKEY=...`), an unsigned manifest is rejected (`ErrUnsigned`), preventing downgrade to an unsigned baseline.

### 6.4 Signed Model Registry (`cau model`, `schema_version: "1"`)

Strict JSON (`DisallowUnknownFields`) signed with `DomainModelRegistry` over compact `json.Marshal(Registry)` bytes. Every model entry MUST declare relative (non-escaping) paths and SHA-256 digests for the model artifact, its SBOM (`sbom` / `sbom_sha256`), and its model card (`card` / `card_sha256`).

---

## 7. Inference Sidecar Protocol (`internal/sidecar`)

The detection core never links or executes ML runtimes (enforced by `TestNoInferenceInTheEngine`). Instead, `cau model score` delegates inference over a local **Unix domain socket** using length-prefixed JSON frames:

```text
┌───────────────────────────┬────────────────────────────────────────┐
│ uint32 big-endian length  │ UTF-8 JSON payload (length <= 8 MiB)   │
│ (4 bytes)                 │                                        │
└───────────────────────────┴────────────────────────────────────────┘
```

- **Request:** `{"model":"<name@version>","bytes":"<base64>","options":{...}}`
- **Response:** `{"ok":true,"scores":{"malicious":0.91},"labels":{...},"model":"...","version":"...","error":"...","duration_ms":12}`
- **Bounds:** `MaxFrameBytes = 8 MiB`, client `DefaultTimeout = 30s` (deadline begins after connect), server `ServeTimeout = 5m`, `maxConcurrent = 8` simultaneous connections.

---

## 8. Model Context Protocol (`cau-mcp`)

Exposes the read-only detection engine over JSON-RPC 2.0 (see [docs/mcp.md](mcp.md) for full tool schemas):
- **stdio transport (default):** Newline-delimited JSON-RPC 2.0 on stdin/stdout; all diagnostics on stderr.
- **Streamable HTTP transport (`--http <addr>`):**
  - Endpoint: `POST /mcp` (`Content-Type: application/json`, `maxHTTPBody = 4 MiB`, serialized execution via `callMu`). Notifications (no `id`) return `202 Accepted`.
  - `DELETE /mcp` returns `204 No Content` (stateless). `GET /mcp` returns `405 Method Not Allowed` (no server-initiated SSE stream).
  - **DNS-rebinding / CSRF protection:** Any request with an `Origin` header whose hostname is not `localhost` or a loopback IP is rejected with `403 Forbidden`. Clients without an `Origin` header (SDKs, agents) are allowed.
  - **HTTP authentication:** `--token <token>` or `$CAU_MCP_TOKEN` (flag wins) configures a bearer token; when configured, every HTTP request must present `Authorization: Bearer <token>` (constant-time compare) or it is `401`. Binding a non-loopback address without a token is refused at startup. The mutating `add_signature` tool additionally requires a configured, validly presented token over HTTP even on loopback. The stdio transport is unaffected (its trust boundary is the parent process).
- **Path sandbox:** File tools require explicit `--root <dir>` allowlists, resolve symlinks before containment checks, cap files at `--max-bytes` (`256 MiB`) and directories at `--max-files` (`10000`), forbid YARA `include` in `yara_test_rule`, and bound all returned lists (`50` items) and strings (`256` runes, control/bidi escaped).

---

## 9. Roadmap Protocols (Not Yet Shipped)

To maintain complete transparency between shipped wire protocols and design work in [PLAN.md](../PLAN.md), the following protocols are **planned architecture** and are **not** yet implemented in the binary:

- **Garlic-routed telemetry (`internal/garlic`):** Multi-hop I2P-style clove bundling with size-class padding, timing jitter, dual per-sink E2E encryption, and hop-layer separation.
- **5-Rung Server Transport Ladder:** Automated failover across L2 fleet egress diversity (Rung 0), direct QUIC/443 (Rung 1), HTTP/2-TCP/443 (Rung 2), corporate proxy/MASQUE (Rung 3), Echo-lane (Rung 3.5), emergency BMC/Redfish band (Rung 4), and encrypted monotonic-receipt local spool (Rung 5).
- **Hardware-anchored monotonic receipts:** Binding `cau hwid` / TPM monotonic counters into replay-proof telemetry receipts.

Today's shipped out-of-band post-quantum alert transport is **`cau pq-icmp`** (Section 2 above).
