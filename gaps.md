# Audit findings

## Superseding note — 2026-12-17 (v0.8.0 Linux EDR/NDR/SDR/XDR & F1–F12 closure)

All Linux EDR, NDR, SDR, and XDR readiness gaps and red-team evasion findings
**F1–F12** are closed in **v0.8.0** (verified by `redteam_regression_test.go`,
`make lint regex-audit lint-rules coverage-gate eval check-cross`, and full
race/non-race unit suites). See `CHANGELOG.md` `[0.8.0]` for the full list of
closed gaps.

## Superseding note — 2026-12-13 (S1/S2/S3/S4 four-subagent audit)

Findings **S1–S4** from the 2026-12-13 four-subagent audit are **fixed in this
change set** (status per area; the historical findings below are unchanged):

- **S1 — scanner:** `linuxpkg` xz/zstd decoding is wired (in-tree LZMA, vendored
  zstd) with truncation honesty (caps + warnings, never silent empty-inspect);
  XOR-peeler and detector-count documentation corrected to match the engine.
- **S2 — MCP/console protocol:** MCP authentication hardened; console audit race,
  config/TLS wiring, must-change-password, licence anchoring and agent signature
  v2 fixed (see `cau-console/CHANGELOG.md` [Unreleased]).
- **S3 — defend/response:** boot-scan containment, netblock absolute-path
  handling, redirect guards and fail-closed updater behaviour.
- **S4 — supply chain & docs:** CI actions/containers/Go toolchain pinned
  (SHA/digest/1.24.1), Debian orig tarball generated-and-verified instead of
  curl-fetched, RPM packaging job added, `sign-release.sh` signs with a trusted
  (built-from-source) engine, Makefile/env hardening, redteam/audit script
  portability and fail-closed checksum checks. See `CHANGELOG.md` [Unreleased].

### `.cau-board` key rotation runbook (integrator-executed)

The PQ-ICMP dashboard/ACL keys under `.cau-board` (machine-local state, never
committed) are rotated by the integrator personally — no fixer or CI job touches
them. Verified against `docs/GUIDE.md` §6.2 and the `cau pq-icmp` flags in
`cmd_pqicmp.go` (`keygen --out`, `acl init --file --quorum`, `acl add-user
--file --user --role --agents --cidrs`, `acl revoke --file --user`,
`dashboard --key --acl`). **Back up first:** `keygen` and `acl init` overwrite
their outputs silently (`os.WriteFile` truncates), so rotate into *new* paths
and cut over deliberately:

1. Back up the live `dashboard.key`/`dashboard.pub`/`acl.json` (0600) offline.
2. Stop the dashboard service.
3. Generate the new keypair to a fresh prefix:
   `cau pq-icmp keygen --out <board>/dashboard-v2/dashboard`
   (writes `.key` 0600 / `.pub` 0644 — the `.pub` stays distinct from the key).
4. Initialise the new ACL at a fresh path (never over the live file until the
   cut-over step): `cau pq-icmp acl init --file <board>/acl-v2.json --quorum 2`.
5. Re-enroll every operator with `acl add-user` (same `--user/--role/--agents/
   --cidrs` as before). This mints **new** TOTP seeds: each user must re-enroll
   Layer 1 and Layer 2 on two separate authenticator devices from the new
   `otpauth://` URIs, verify codes, then shred the enrollment output — old
   authenticator entries stop working at cut-over. Revoke leavers with
   `acl revoke --file <board>/acl-v2.json --user <name>`.
6. Distribute only the new `dashboard.pub` **and its SHA-256 fingerprint** to
   each agent out-of-band; re-onboard agents with
   `deploy-agent.sh --pubkey ./dashboard.pub --pubkey-sha256 <64-hex>` (never
   `--pubkey` alone), then restart agents so they pin the new key.
7. Point the dashboard unit at the new `--key`/`--acl` paths, start it, and
   run one `pq-icmp send`/`fetch` round-trip with a test operator code before
   deleting the backups (retain the old key/ACL offline until cut-over is
   proven; only then shred them).


The findings below began as the original static audit snapshot, ordered by
severity. **Status: re-verified against the tree on 2026-12-01.** Every finding
now carries its state and, where it is closed, where the fix lives — so this
file records what was wrong and what closed it, rather than briefing its next
reader on bugs that no longer exist. The re-verification is reading the code
each finding names (and its test), not re-running the original conditions.

**Result of the 2026-12-01 re-verification: every finding below is Fixed.**
Where a fix made a design choice rather than a removal, the note says so. Three
notes on the re-verification itself:

- Three findings were verified fixed only after a second look: the `/etc`
  quarantine guard (`Quarantinable` now cleans the path, and
  `resolveQuarantinePath` re-checks both the named and the resolved path), the
  eval `--no-encchain` conflation (gating lives in one shared flag set,
  `cmd_eval_detectors.go`), and the symlink-reached auto-quarantine refusal
  (the response path resolves symlinks before asking the vault to act).
- Two tests in the root package failed on every full-suite run in this
  environment and passed on a pristine checkout: both were the test's host
  assumption, not the engine's. `TestNoKernelEventLogIsNotAnError` asserted
  "no log discovered" on a host that has run cau-kernel — the real
  `/run/cau/kernel-events.jsonl` answered; it now empties the standard-path
  list for the run, and a new test pins the fallback that made the host path
  correct to read. `TestChmodIsScannedAgain` asserted a moved stamp from a
  write and a chmod that tmpfs stamps into the same kernel jiffy; it now
  waits past the racy window so the two changes land on different ticks —
  the daemon always covered the same-tick case with the racy window, which is
  why this was a test-claim problem, not a missed-detection one.
- No crashers from `make fuzz`: all 38 fuzz targets in the tree ran the
  full budget with nothing failing and nothing new committed to
  `testdata/fuzz`.

## Follow-up verification

- Linux quarantine pins the source directory and moves the entry into private
  staging before verifying and deleting it. Regression tests cover source
  replacement, rollback when the source name is free, and preservation when the
  name has been reused. [Implementation](internal/quarantine/source_staged.go), [Regression tests](internal/quarantine/source_staged_test.go)
- TAXII persists a continuation at a page boundary and advances the timestamp
  after the last page. The CLI test exercises both runs and verifies the
  resulting signature database. [Implementation](internal/intake/taxii.go), [CLI regression test](cmd_intake_test.go)
- Process scan reports truncated command-line feed matching. Remote
  evidence expiry also invalidates network findings derived from the stale
  watchlist. [Process scan](internal/procscan/procscan.go), [Expiry regression test](cmd_defend_expiry_test.go)

## P1 — High

### Quarantine can unlink a different file after a path race — **Fixed**

The vault read the file through a no-follow helper and later unlinked it by
pathname; an attacker controlling the parent could swap the name between the
two steps. Fixed by the follow-up above: the source directory is pinned and the
entry moves into per-removal staging before it is deleted, and
`resolveQuarantinePath` resolves symlinks and refuses system configuration
before anything is moved. [source_staged.go](internal/quarantine/source_staged.go),
[quarantine.go](internal/quarantine/quarantine.go)

## P2 — Material

### ASCII85 peeling allocates well beyond the configured output budget — **Fixed**

`ascii85Layer` sized its output from the input length before any budget check.
The size is now computed through `ascii85Size` and checked against the output
budget before the allocation, with the invariant recorded on the line.
[internal/peeler/bases.go](internal/peeler/bases.go)

### The packaged update unit always fails its self-verification preflight — **Fixed**

`verify-self` ran without `--name`, so it judged the installed binary as `cau`
against versioned release names. The unit now passes
`--name ${CAU_UPDATE_NAME}`. [packaging/systemd/cau-update.service](packaging/systemd/cau-update.service)

### Debian, Kali, and Arch release packages are outside the signed checksum manifest — **Fixed**

Package assets were attached to the release after `SHA256SUMS` was signed. The
packaging workflow now stages package bytes before the release manifest is
signed, so every published package carries an authenticated digest.
[.github/workflows/package.yml](.github/workflows/package.yml)

### `bundle checksums` can silently omit an input file — **Fixed**

Digests were keyed by basename, so two inputs sharing a name silently collapsed
into one manifest entry. The command now refuses a name collision before
writing and re-checks that the recorded count equals the argument count.
[cmd_bundle.go](cmd_bundle.go)

### Auto-quarantine does not quarantine a file reached through a symlink — **Fixed**

The response path resolves the symlink before asking the vault to act, so the
vault reads the file the scan flagged rather than refusing the link.
[cmd_defend.go](cmd_defend.go), [internal/quarantine/quarantine.go](internal/quarantine/quarantine.go)

### Canary manifest edits can clear the canary tamper alert — **Fixed**

`ReadManifest` accepted any version-1 document, including an empty `canaries`
list that silently cleared the tamper state. It now validates the baseline
against what a `Plant` could have written.
[internal/canary/canary.go](internal/canary/canary.go)

### Canary checks ignore modification-time changes — **Fixed**

The checker compared digest and mode only. It now compares the recorded
modification time and reports a timestamp-only change as its own class.
[internal/canary/canary.go](internal/canary/canary.go)

### Canary manifest writes follow symlinks and do not enforce mode 0600 on existing files — **Fixed**

Writes create with `O_EXCL` (no symlink following) or write a temporary file
and rename it into place, and the rename target's mode is enforced.
[internal/canary/canary.go](internal/canary/canary.go)

### Malformed CHM directory entries silently stop enumeration — **Fixed**

The walk now returns a truncation flag and the detector records it, so a
crafted directory cannot hide later names while looking fully enumerated.
[scanner/chm/chm.go](scanner/chm/chm.go)

### Network socket limits are enforced after all namespace tables are allocated — **Fixed**

A row budget is charged while the per-namespace tables are read, so reading
stops at the advertised cap instead of allocating every table first.
[internal/netscan/proc.go](internal/netscan/proc.go)

### The per-process FD cap is applied after the full `/proc/<pid>/fd` listing is read — **Fixed**

The descriptor directory is paged a cap at a time rather than listed whole.
[internal/netscan/proc.go](internal/netscan/proc.go)

### Eval's encoded-executable selection and fusion results are inconsistent — **Fixed**

Every harness subcommand shares one detector flag set, so `--no-encchain`
gates the standalone detector and the fusion engine identically.
[cmd_eval_detectors.go](cmd_eval_detectors.go)

### `cluster` reports success after incomplete directory walks — **Fixed**

Walk errors are collected and reported (`walk_errors` in the JSON) instead of
being discarded. [cmd_static.go](cmd_static.go)

### `hash` can exit successfully with a missing or inconsistent SHA-256 — **Fixed**

One read feeds both the digest and the structural analysis, and a read failure
records the error and counts the failure. [cmd_static.go](cmd_static.go)

### Installed-package script audits silently truncate at 1 MiB — **Fixed**

`readScript` reads one byte past the limit to tell a truncated script from a
whole one and carries the truncation in its note.
[cmd_installed.go](cmd_installed.go)

### `selftest` resource override flags do not affect verification — **Fixed**

The resolved resources are passed to the verifier, so an override path is
actually verified. [cmd_selftest.go](cmd_selftest.go)

### A clean Arch package install lacks the `cau` account required by its units — **Fixed**

The package installs a sysusers.d snippet, which systemd applies at install
time. [packaging/arch/PKGBUILD](packaging/arch/PKGBUILD)

### The `/etc` quarantine exclusion checks an unnormalised path string — **Fixed**

The guard cleans the path first, and the vault re-checks both the named and
the resolved path, so `/tmp/../etc/...` cannot smuggle system configuration past
it. [internal/correlate/correlate.go](internal/correlate/correlate.go),
[internal/quarantine/quarantine.go](internal/quarantine/quarantine.go)

### An incomplete YARA scan can still produce a clean verdict — **Fixed**

A pass that errored or timed out flips a clean verdict to ERROR (matches found
before the failure keep their verdict), and the report says the file is only
partly scanned. [scanner/engine.go](scanner/engine.go)

### Large-file hashes and YARA results can describe different file contents — **Fixed**

The descriptor is re-hashed and re-statted after the detectors run; a changed
file marks the report an error while keeping the matches, and the same-version
check decides. [scanner/engine.go](scanner/engine.go)

### The signed selftest baseline does not authenticate resource paths — **Fixed**

Manifest schema 3 signs each entry's path beside its digest, and a legacy
manifest is refused with `ErrUnsignedPaths` rather than trusted.
[internal/selftest/selftest.go](internal/selftest/selftest.go)

### A truncated TAXII page can advance the saved cursor past objects not ingested — **Fixed**

By design choice: a page that would exceed the object cap is refused with an
error naming the bound, rather than truncating and saving a response-level
cursor that would skip the remainder.
[internal/intake/taxii.go](internal/intake/taxii.go)

### Feed text matching silently ignores indicators after fixed candidate limits — **Fixed**

The scan reads one match past each cap, so a body with more candidates than
the cap reports truncation instead of silently stopping.
[internal/intel/intel.go](internal/intel/intel.go)

### Abuse feeds larger than 128 MiB are accepted as complete after truncation — **Fixed**

An oversized feed is refused with an error rather than saved as a truncated
one. [internal/intel/intel.go](internal/intel/intel.go)

### A provenance write failure can permanently lose intake provenance — **Fixed**

Provenance records are appended before the signatures are committed, so a
failed append leaves nothing half-committed and a retry regenerates the
records. [cmd_intake.go](cmd_intake.go)

### Persistence scans can report "no detections" after paths fail to read — **Fixed**

Unreadable paths are tracked and reported, so an inaccessible tree cannot look
like a clean one. [internal/persist/persist.go](internal/persist/persist.go)

### ZIP member limits are applied after the central directory is materialized — **Fixed**

A bounded pre-count decides on the real directory records and refuses a bomb
profile before the standard reader materialises the entry list.
[scanner/archive/archive.go](scanner/archive/archive.go)

### Import clustering can do quadratic work for identical signatures — **Fixed**

One representative per exact-imphash group enters the pair enumeration, so a
large set of identical binaries no longer costs every pair inside every shared
bucket. [scanner/static/cluster.go](scanner/static/cluster.go)

### LNK ExtraData blocks after the 64th are silently ignored — **Fixed**

The parse records "ExtraData block cap reached" as a warning, so path-bearing
blocks past the cap are marked not-inspected.
[scanner/lnk/lnk.go](scanner/lnk/lnk.go)

### ISO directory subtrees beyond the queue cap disappear without an incomplete result — **Fixed**

The walk records a warning when the queue cap drops a subtree.
[scanner/iso/iso9660.go](scanner/iso/iso9660.go)

### Ingest drops events after reaching `MaxEvents` but advances past them — **Fixed**

The offset advances only through the lines actually emitted, and the partial
line is re-read next pass. [internal/ingest/ingest.go](internal/ingest/ingest.go)

### Replaced ingest files can skip their new prefix — **Fixed**

Cursors are keyed by file identity and a tail digest at the saved offset, so a
replacement is detected even when the new file is at least as large.
[internal/ingest/ingest.go](internal/ingest/ingest.go)

### An overlong JSONL record blocks all later records in that file — **Fixed**

An over-long line is skipped with a warning and the cursor advances past it,
so later records are still ingested. [internal/ingest/ingest.go](internal/ingest/ingest.go)

### Informational external telemetry can corroborate a local response — **Fixed**

`is_alert` is honoured, and a corroborating external layer must clear the
minimum corroborating score before it can help confirm a local signal.
[internal/ingest/ingest.go](internal/ingest/ingest.go),
[internal/correlate/correlate.go](internal/correlate/correlate.go)

### Inotify watch failures leave silent real-time coverage gaps — **Fixed**

Watch-limit exhaustion and unreadable subtrees set `Truncated`, which the
startup path surfaces instead of relying on later sweeps.
[internal/watch/watch_linux.go](internal/watch/watch_linux.go)

### MCP stdio accepts unbounded request lines — **Fixed**

The reader bounds one request line and discards the remainder, so a
newline-free request cannot grow the buffer in proportion to the input.
[internal/mcp/server.go](internal/mcp/server.go)

### UEFI firmware inventory caps silently omit later structures — **Fixed**

The volume, file and decompression caps are reported through `NotInspected`,
so "stopped at a cap" is never rendered as an empty result.
[scanner/uefi/uefi.go](scanner/uefi/uefi.go)

### MBR logical-partition boot sectors are not scanned — **Fixed**

The extended boot record chain is walked, and logical partition boot sectors
are scanned. [internal/bootscan/disk.go](internal/bootscan/disk.go)

### Backup-only GPT recovery does not report invalid partition-entry integrity — **Fixed**

The recovery path emits `gpt.entries-crc-invalid` for a bad or unreadable
backup entry array. [internal/bootscan/disk.go](internal/bootscan/disk.go)

### Invalid PE certificate-table offsets can make an EFI binary look signed — **Fixed**

The certificate-directory range is bounds-checked against the file and the
header inside it is read before anything is claimed.
[internal/bootscan/esp.go](internal/bootscan/esp.go)

### Old kernel-guard events can be attached to a reused PID and trigger a response — **Fixed**

Events carry the process's kernel start time, and a conclusive match requires
it; an event without one (an older guard's log) is reported as context with a
score of 0, so it cannot stop a process.
[internal/procscan/kernel.go](internal/procscan/kernel.go)

### A process can be stopped when its shell input and output use different peers — **Fixed**

Both descriptors must name the same peer; a shell wired to two different peers
returns no peer plus the two endpoints.
[internal/procscan/netshell.go](internal/procscan/netshell.go)

## P3 — Lower impact

### Eval report, diff, and gate accept unknown output formats as text — **Fixed**

Every subcommand validates `--format` strictly and exits usage otherwise.
[cmd_eval.go](cmd_eval.go)

### Arch `.SRCINFO` omits the `logrotate` optional dependency — **Fixed**

The generated `.SRCINFO` carries the optdepends entry.
[packaging/arch/.SRCINFO](packaging/arch/.SRCINFO)

### Network scan undercounts unreadable processes — **Fixed**

The partial flags from the executable, namespace and FD reads are combined,
so an earlier failure survives a later successful read.
[internal/netscan/proc.go](internal/netscan/proc.go)

### Repeated feed updates grow duplicate CIDRs and slow IP matching — **Fixed**

CIDRs are added through a containment-aware insert, so re-applying an
overlapping feed does not grow the cache with duplicates.
[internal/intel/intel.go](internal/intel/intel.go)

### Directory scans retain all per-file results until the walk finishes — **Fixed**

The streaming entry point (`ScanDirectoryEach`) waits on at most a
worker-sized queue of results; the slice-returning `ScanDirectory` is the
caller's opt-in wrapper. [scanner/engine.go](scanner/engine.go)

### Fuzzy matching performs a full database pass for every file — **Fixed**

The database is indexed by the bound that decides scoreability, so a lookup
touches only the buckets a digest can match.
[scanner/static/fuzzy.go](scanner/static/fuzzy.go)

### Streaming hashes launch and join three goroutines for every 1 MiB chunk — **Fixed**

One worker goroutine hashes into the three hashes over a recycled buffer pool.
[scanner/scanner.go](scanner/scanner.go)

### PDF name detection counts tokens inside strings, comments, and stream data — **Fixed**

The name walk tracks lexical context, so a `/Name` inside a string, comment or
stream is not reported as an active object.
[scanner/pdf/pdf.go](scanner/pdf/pdf.go)

### Concurrent ingest collections can emit the same records more than once — **Fixed**

The offset read, seek and parse are one critical section.
[internal/ingest/ingest.go](internal/ingest/ingest.go)

### Process-scan command lines, environments, and maps are silently truncated — **Fixed**

A read that reaches its byte limit reports truncation in its note, and the
caps are stated beside the field.
[internal/procscan/read.go](internal/procscan/read.go)

### EFI `BootOrder` truncation is not marked partial — **Fixed**

The order list sets `BootEntriesPartial`, matching the enumeration cap's
behaviour. [internal/bootscan/efi.go](internal/bootscan/efi.go)

### EFI signature lists accept a partial trailing signature entry — **Fixed**

A list ending in a partial entry is marked unparsed rather than counted whole.
[internal/bootscan/efi.go](internal/bootscan/efi.go)

### MCP stdio discards response-write errors — **Fixed**

The write returns the encoder's error, so a broken output pipe stops dispatch
and reaches the caller as the documented I/O error.
[internal/mcp/server.go](internal/mcp/server.go)

### Shared sockets are attributed to only one process — **Fixed**

The row names its other holders, and the holder count is bounded with a
truncation flag. [internal/netscan/proc.go](internal/netscan/proc.go)

### Beacon cadence can merge different processes using the same executable and peer — **Fixed**

The track key carries the PID (or is explicitly unattributed), so observations
from separate processes cannot combine into one cadence.
[internal/netscan/beacon.go](internal/netscan/beacon.go)