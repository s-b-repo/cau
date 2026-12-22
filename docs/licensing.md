# CAU Licensing Architecture & License Protocol Specification (Public Reference)

This specification defines **both** the public free-vs-paid licensing boundary
of the CAU product line and the exact cryptographic wire format of the
`cau-console-licence/v1` offline license protocol. It is published openly so
any user, auditor, procurement team, or third-party integrator can verify what
stays free forever, what the commercial console checks, and how offline
verification works without any phone-home telemetry.

---

## 1. The Structural Boundary (Free vs. Licensed)

The CAU ecosystem is split across three repositories along a **structural,
per-persona boundary** — never by withholding detection or host response:

| Repository | Licence | What Lives Here | License Check in Code? |
|---|---|---|---|
| `cau/` | **MIT** | Detection engine (all 15 detectors + fusion), CLI, `cau defend` resident agent, all on-host prevention/response (quarantine, restore, block, kill, canaries), SIEM forwarders (Wazuh, syslog, CEF/LEEF/GELF/ECS, OpenSearch `_bulk`, OTLP), `cau-mcp`, `cau pq-icmp` post-quantum transport & Zero-Trust Dashboard, evaluation harness, signed updates, SBOM | **None. Zero license code, zero metering, zero phone-home — forever.** |
| `cau-kernel/` | **MIT** | Linux kernel sensor and BPF-LSM exec guard | **None.** |
| `cau-console/` | **Proprietary** | Commercial multi-agent management console (`cau-console`) and its agent relay (`cau-agent`): fleet inventory, central policy distribution & staged rollouts, cross-host incident correlation timelines, multi-tenancy, RBAC/SSO, control queue, model registry, backup/restore, audit chain | **Single-point local Ed25519 gate (`internal/licence`) in `cau-console` only.** |

### Standing Invariants

1. **Detection and on-host prevention are free, MIT, and unmetered forever.**
   A single `cau` agent detects *and* responds (quarantine, restore, firewall
   block, kernel exec block, process freeze/kill, canary checks) and forwards
   to your SIEM with no license, no account, and no cap.
2. **A license check in `cau` or `cau-kernel` is a bug.** License enforcement
   exists exclusively inside `cau-console`.
3. **The console adds zero hidden detection capability.** Every policy setting,
   control command, and content/model reference managed by `cau-console` drives
   capabilities the free `cau` binary already performs standalone.
4. **Zero phone-home.** `cau-console` verifies its signed license file strictly
   locally against a vendor Ed25519 public key. There is no activation server,
   no license beacon, and air-gapped consoles operate identically to connected
   ones.
5. **Fail-closed, never silent downgrade.** An absent capability is refused
   with HTTP `402 Payment Required` and a readable reason. Removing or
   bypassing the refusal gate is a breach of the commercial license (see
   `cau-console/LICENSE` §4d).

---

## 2. Cryptographic License Protocol (`cau-console-licence/v1`)

Implemented in `cau-console/internal/licence/licence.go`.

### 2.1 License Document Format (`licence.json`)

A license is a UTF-8 JSON file (recommended permissions `0600`, read-only to
the console service):

```json
{
  "tenant_id": "ten-a1b2c3d4e5",
  "plan": "enterprise",
  "tenant_name": "Northwind SOC",
  "contact": "soc@northwind.example",
  "issued_at": "2026-12-01T00:00:00Z",
  "expires_at": "2027-12-01T00:00:00Z",
  "seats": 500,
  "capabilities": [
    "fleet.inventory",
    "fleet.controls",
    "incidents.timeline",
    "incidents.cross_host",
    "policy.distribution",
    "policy.rollout",
    "content.distribution",
    "model.registry",
    "api.keys",
    "auth.sso",
    "audit.export",
    "tenants.pivot",
    "ops.backup_restore",
    "ops.metrics"
  ],
  "notes": "Annual enterprise deployment",
  "signature": "<128-char hex Ed25519 signature over SigningBytes()>"
}
```

| Field | Type | Required | Semantics |
|---|---|:-:|---|
| `tenant_id` | string | Yes | Target tenant identifier; licenses are non-transferable between tenants |
| `plan` | string | Yes | Contracted plan (`trial`, `basic`, `enterprise`) |
| `tenant_name` | string | No | Human-readable customer/tenant display name |
| `contact` | string | No | Escalation/renewal contact address |
| `issued_at` | RFC 3339 timestamp | Yes | Issuance instant (UTC); checked against `FutureSkew` (`24h`) |
| `expires_at` | RFC 3339 timestamp | Yes | Hard expiration instant (UTC); checked on load and on every capability check |
| `seats` | integer | No | Maximum enrolled agents (`0` = unmetered/unlimited) |
| `capabilities` | string array | No | Explicit capability allowlist carried by this license (written out verbatim so customer carve-outs are signed documents, not code branches) |
| `notes` | string | No | Operator-facing license note |
| `signature` | hex string | Yes | 64-byte Ed25519 signature over `SigningBytes()` (128 hex chars; optional `0x` prefix accepted) |

### 2.2 Canonical `SigningBytes()` Specification

To prevent JSON whitespace, key-order, or unknown-field ambiguity, the Ed25519
signature is computed over a deterministic, line-oriented UTF-8 canonical
serialization (`Licence.SigningBytes()`), **excluding** the `signature` field:

```text
cau-console-licence/v1\n
tenant=<tenant_id>\n
plan=<plan>\n
name=<tenant_name>\n
contact=<contact>\n
issued=<issued_at in UTC RFC3339Nano>\n
[expires=<expires_at in UTC RFC3339Nano>\n]
seats=<base-10 integer>\n
[capability=<capabilities[0]>\n]
[capability=<capabilities[1]>\n]
...
[notes=<notes>\n]
```

**Normative serialization rules:**
1. Line endings MUST be LF (`\n`, `0x0A`).
2. `name=` and `contact=` are always emitted (empty string after `=` if omitted in JSON).
3. `expires=` is omitted **only** when `expires_at` is the Go zero `time.Time`.
4. Timestamps are converted to UTC and formatted with Go `time.RFC3339Nano` (e.g. `2026-12-01T00:00:00Z`).
5. `capability=` lines are emitted in the exact order they appear in the JSON `capabilities` array.
6. `notes=` is emitted only when `notes` is non-empty.
7. Modifying any single byte of any signed field invalidates the Ed25519 signature.

### 2.3 Support Digest (`Licence.Digest()`)

Every license produces a deterministic 64-bit fingerprint for support tickets
and audit correlation without sharing the license file:

```text
digest = lowercase_hex(SHA-256(SigningBytes())[0:8])   # 16 hex characters
```

### 2.4 Trust Anchor & Verification Algorithm (`Licence.Verify`)

A license **never** carries its own public key. Verification uses strictly the
vendor's 32-byte Ed25519 public key supplied at console startup (`--vendor-key`,
parsed by `licence.DecodeKey` from 64 hex chars with optional `0x` prefix, or
standard base64).

Verification proceeds in exact order:
1. Require non-empty `tenant_id` and `plan` (else `ErrBadFile`).
2. Decode `signature` from hex (else `ErrBadSig`).
3. Require `len(vendor_pub) == 32` (else `ErrBadKey`).
4. Verify `ed25519.Verify(vendor_pub, SigningBytes(), sig)` (else `ErrBadSig`).
5. If `issued_at` is non-zero and `issued_at > now + 24h` (`FutureSkew`), fail with `ErrNotYet`.
6. If `expires_at` is non-zero and `expires_at < now`, fail with `ErrExpired`.

---

## 3. Runtime Enforcement (`licence.Gate`)

`licence.Gate` is the single enforcement point queried by the console's API
middleware (`require(perm, cap...)`) and enrollment handler.

### 3.1 Trial Mode, Fail-Closed Verification & Grace Period

| Startup Condition | Effective Mode | Banner & `/api/v1/licence` Reporting |
|---|---|---|
| No `--licence` file present | **Trial** (`_trial`, 25 seats, 30 days from start, trial capabilities) | `edition trial (trial — no licence file)`, `is_trial: true`, `state: "trial"` |
| `--licence` present, bad JSON / bad signature / missing `--vendor-key` / past expiry + grace | **Fail-closed (`invalid` / `expired`)** — never silently downgrades to trial | `licence REFUSED: <reason>` in banner; `is_trial: false`, `state: "invalid"` (or `"expired"`), `load_error: "<reason>"` on `GET /api/v1/licence` |
| Valid signed `--licence` past `expires_at` within **30-day offline grace period** | **Grace** (licensed capabilities continue with warning for renewal delivery in air-gapped environments) | Renewal warning in banner and `GET /api/v1/licence` (`state: "grace"`, `in_grace: true`, `grace_ends_at`, `grace_days_left`, `warning`) |
| Valid signed `--licence` + matching `--vendor-key` | **Licensed** (exact plan, seats, capabilities, expiry from signed file) | `edition <plan> (licensed)`, `is_trial: false`, `state: "active"` (or `"expiring_soon"`), `days_left`, `key_id` |

Note: `cau-console` enforces exact contract plan keys `trial`, `basic`, and
`enterprise` (commercial volume-band labels such as Starter/Growth/Scale in the
draft [`pricing.toml`](../pricing.toml) are pricing tiers under owner review,
not separate code branches).

### 3.2 Plans, Capabilities & Endpoint Gates

Capability definitions live in `cau-console/internal/tenants/tenants.go`:

| Capability | `trial` | `basic` | `enterprise` | Enforced At / Governs |
|---|:--:|:--:|:--:|---|
| `fleet.inventory` | ✓ | ✓ | ✓ | Fleet roster & liveness views |
| `fleet.controls` | ✓ | ✓ | ✓ | `POST /api/v1/commands`, `POST /api/v1/incidents/:id/respond` |
| `incidents.timeline` | ✓ | ✓ | ✓ | Single-host & timeline incident views |
| `incidents.cross_host` | ✓ | ✓ | ✓ | Cross-host incident correlation links |
| `mdr.operations` | ✓ | | ✓ | MDR case queue, SLA tracking & playbooks |
| `policy.distribution` | ✓ | ✓ | ✓ | Policy revisions & agent pull distribution |
| `policy.rollout` | | | ✓ | `POST /api/v1/rollouts`, `POST /api/v1/policies/:name/rollouts` |
| `content.distribution` | ✓ | ✓ | ✓ | Detection content bundle references & drift |
| `model.registry` | | ✓ | ✓ | `POST /api/v1/models/:id/promote` |
| `api.keys` | | ✓ | ✓ | `POST /api/v1/keys` |
| `auth.sso` | | | ✓ | Enterprise SSO integration |
| `audit.export` | ✓ | ✓ | ✓ | Audit log export & verification |
| `tenants.pivot` | | | ✓ | Platform-operator cross-tenant pivoting (`_platform`) |
| `ops.backup_restore` | | | ✓ | Console state backup & restore drills |
| `ops.metrics` | | ✓ | ✓ | Operational console metrics |

- **Capability refusal:** Missing capability or expired license returns HTTP **`402 Payment Required`** with the standard error JSON (`{"error":"...","code":"...","request_id":"..."}`) and records an `auth.forbidden` (`refused`) audit entry.
- **Seat enforcement:** Checked at `POST /api/v1/agents/enroll` via `Gate.Seats(enrolled)`: when `seats > 0` and `enrolled >= seats`, enrollment fails closed with `ErrSeats` and is recorded in the audit chain. `seats == 0` means unmetered.
- **Audit retention:** Bound to the plan (`basic`/`trial`: `90d` default; `enterprise`: `365d` default) via `config.RetentionFor(plan)`.

---

## 4. Offline Provisioning, Minting & Renewal

1. **Vendor key custody:** The vendor Ed25519 private key stays permanently off
   customer hardware. Only the 32-byte public key is distributed (`--vendor-key`
   or embedded in a commercial build).
2. **Minting (vendor side):**
   ```go
   l := licence.Licence{
       TenantID:     "ten-a1b2c3d4e5",
       Plan:         "enterprise",
       TenantName:   "Northwind SOC",
       Contact:      "soc@northwind.example",
       IssuedAt:     time.Now().UTC(),
       ExpiresAt:    time.Now().UTC().AddDate(1, 0, 0),
       Seats:        500,
       Capabilities: []string{"fleet.inventory", "fleet.controls", /* ... */},
   }
   l.Signature = hex.EncodeToString(ed25519.Sign(vendorPriv, l.SigningBytes()))
   ```
3. **Installing on the console host (including air-gapped networks):**
   Place the signed JSON at `/etc/cau-console/licence.json` (`chmod 0600`,
   owned by `cau-console`), place the vendor public key at
   `/etc/cau-console/vendor.pub` (`0644`), and pass `--licence` + `--vendor-key`
   at startup.
4. **Verifying after install or renewal:**
   - Check the startup banner for `edition <plan> (licensed)` and absence of `licence REFUSED:`.
   - Call `GET /api/v1/licence` with an authenticated operator token and confirm `is_trial: false`, `load_error: ""`, `digest`, `seats`, and `days_left`.
5. **Commercial tiers, volume bands & offline renewal terms:**
   See [docs/pricing.md](pricing.md) and its machine-readable source of truth
   [`pricing.toml`](../pricing.toml) (annual per-managed-agent volume bands,
   included tenants, air-gapped delivery via portal/email/physical media, and
   the commercial 30-day renewal notice / air-gapped grace policy).
