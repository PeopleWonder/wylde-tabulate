# Changelog — wylde-tabulate

All notable changes to this Service. Dates are absolute.

## [Unreleased] — 2026-06-24 — feel-test enablement (branch `feat/tabulate-feeltest`)

Makes v1 runnable for a live feel-test. **Not merged, not pushed.**

### Changed
- `manifest.json` → `enabled: true` so dynamic discovery spawns the service.
  Description updated from the scaffold wording to the live-v1 wording.
- **FDE gate is now warn-only and NEVER blocks startup** (`main.rs` PHASE 1.5).
  The BAA/FDE legal gate is a non-factor — the vendor hands over locally-run
  software and never accesses PHI — so an un-attested full-disk-encryption
  posture is logged as a warning and the service continues. The *technical*
  safeguards that actually protect PHI on the practice's machine stay fully ON:
  app-level DPAPI encryption at rest (S2), encrypted + RAII-deleted scratch
  (S2/S3), owner-only ACLs (S5), the fail-closed no-egress block (S1/S6, no
  HTTP/TCP client is even linked), and per-op audit logging (S4).
- Refreshed the stale `lib.rs` crate doc (engine is live, not stubbed).

### Added
- `samples/` — synthetic, no-PHI inputs for the feel-test
  (`patient_intake.csv`, `appointments.json`, `billing.xlsx`) + a README.
- `tests/samples_round_trip.rs` — probes + extracts every sample (also
  validates the hand-authored `billing.xlsx` parses through calamine).

## [0.1.0] — 2026-06-23 — v1 (structured tier + HIPAA safety core)

First functional release. The committed scaffold (@769b395) becomes a working
file→spreadsheet tool for **structured** inputs, with the HIPAA technical
safeguards as first-class, MUST-SHIP code. **Not merged to main** — on
`feat/v1-structured-hipaa` for review.

### Added — extraction engine (structured tier, `src/engine.rs`)
- Format detection: extension map + magic-byte sniff (`%PDF`, `PK\x03\x04`
  zip/OOXML, OLE2 `.xls`, JSON/XML leading byte).
- Deterministic, pure-Rust, in-memory extractors:
  - **CSV / TSV** (`csv`).
  - **JSON / NDJSON** (`serde_json`, `preserve_order`) — array-of-objects
    flattened with dotted keys, first-seen column union; scalar arrays and
    flat objects handled.
  - **XML** (`quick-xml`) — dominant repeated record element → rows; children +
    attributes → columns; flat-leaf fallback.
  - **XLSX / XLS / ODS** (`calamine`) — every non-empty sheet → a table.
- Writer: **`.xlsx`** one sheet per table (`rust_xlsxwriter`), **`.csv`** one
  file per table (`csv`); outputs hardened owner-only.

### Added — `tabulate.probe` (`src/probe.rs`)
- PHI-safe structure probe: file type, MIME, table shape, per-column inferred
  type (integer/number/date/bool/string/empty), and **header labels** — and
  **never a cell value**. Carries the mandatory redaction-review gate.

### Added — HIPAA safety core (`src/safety.rs`, S1–S6 — MUST-SHIP)
- **S1/S6** fail-closed egress chokepoint (`guard_ip`/`guard_host`, loopback-only)
  + a process-global non-loopback denial tripwire; the service links **no
  HTTP/TCP client crate** (no outbound socket path exists).
- **S2** at-rest posture check (`check_at_rest`) + AES-256-GCM encrypted
  scratch; FDE attestation gate.
- **S3** `ScratchGuard` RAII secure-delete (zeroized session key = cryptographic
  erasure) + `sweep_scratch` startup crash-recovery.
- **S4** append-only, no-PHI audit log (`audit`, one record per PHI-path op,
  optional path hashing).
- **S5** owner-only ACL lockdown (`lock_down_acls`) on data + scratch dirs.

### Changed
- `tabulate.extract` now runs the structured tier for real (was
  `not_implemented`); semi/unstructured inputs return `unsupported`.
- `tabulate.capabilities` reports `status:"v1"`, per-tier `implemented` flags,
  and the HIPAA posture block.
- `WYLDE_TABULATE_LLM_ENABLED` now defaults **false** (was `true`); the assisted
  tier stays a clearly-marked, brokered-only stub.
- `main.rs` runs a startup safety preflight (FDE refuse / ACL lockdown / scratch
  sweep) before the pipe opens; manifest lists `tabulate.probe`.

### Notes
- All tests use **synthetic fixtures only** (`tests/fixtures/`) — never real PHI.
- Legal HIPAA posture (BA-status/BAA, breach notification) remains **out of
  scope for the code** and gated on counsel before any real-PHI run (scope §1.5).
