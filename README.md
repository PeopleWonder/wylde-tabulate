# wylde-tabulate

> **Designed for HIPAA compliance. Scrutiny is not only welcome, but desired.
> This is not a guarantee and any use of this software is at your own risk.**
>
> The design intent is to make PHI handling *auditable*: extraction runs
> **100% locally with no outbound-socket path** (S1/S6), disk intermediates
> pass only through an **encrypted, RAII-deleted scratch** whose per-session
> key is **zeroized on drop** (S2/S3), every PHI-path call is **audit-logged
> exactly once with no cell content** (S4), and `tabulate.probe` characterizes
> a document's structure **without reading a single cell value**. The S1–S6
> controls are documented and unit-tested below. None of this certifies the
> software or warrants any outcome — read the code, run the tests, and satisfy
> the compliance gate before touching real patient data.

A standalone **Wylde Service**: a user hands in a file and gets back a
**spreadsheet** (`.xlsx` / `.csv`) with the data extracted into it.

It is a removable sibling: **Core works with or without it**. Dropped into
the (git-ignored) `Wylde-release/Services/wylde-tabulate/` bucket, it is
discovered, spawned, heart-beat and stopped by the lifecycle daemon's
out-of-tree runtime foundation — no edit to Core is needed to install it.

> ## ⛔ HIPAA / PHI — READ FIRST
> This is built for a **chiropractic practice**; inputs contain **PHI**. The
> entire pipeline is designed to process PHI **100% locally, with zero network
> egress, fail-closed**, and the developer never sees patient data. **Do NOT
> run it against real patient data until the §1.5/§1.6 compliance gate in
> `outputs/wylde-tabulate-service-scope.md` is satisfied** — in particular the
> BA-status/BAA question must be confirmed with counsel, and the S1–S6
> acceptance criteria demonstrated on the target machine. The *legal* side of
> HIPAA is out of scope for this code.

## Status — v1 (structured tier live)

| Area | State |
|------|-------|
| **Structured extractor** (CSV/TSV, JSON/NDJSON, XML, XLSX/XLS/ODS) | ✅ built |
| **Spreadsheet writer** (`.xlsx` sheet-per-table, `.csv` file-per-table) | ✅ built |
| **`tabulate.probe`** (PHI-safe structure probe, no cell values) | ✅ built |
| **HIPAA safety core** (S1–S6, `src/safety.rs`) | ✅ built (MUST-SHIP) |
| **Semi-structured tier** (PDF text / DOCX tables) | ⏳ stub → `unsupported` |
| **Unstructured tier** (OCR + brokered LLM) | ⏳ stub → `unsupported` |
| **Assisted/LLM** (`WYLDE_TABULATE_LLM_ENABLED`) | off by default; stub |

`manifest.json` ships **`enabled:false`** so the daemon does not auto-spawn the
service before the compliance gate is cleared.

## License

GPL-3.0-or-later. This code links the GPLv3 Wylde Core (`wylde-shared`), so
it inherits the copyleft. See `LICENSE`.

## Surface — action-verb pipe `\\.\pipe\wylde-tabulate`

| Action                   | Purpose                                                              |
|--------------------------|----------------------------------------------------------------------|
| `tabulate.extract`       | File → spreadsheet. **Structured tier live**; other tiers `unsupported`. |
| `tabulate.probe`         | **PHI-safe** structure probe: type, table shape, column types + header labels — **never a cell value** — with a mandatory redaction-review gate. |
| `tabulate.capabilities`  | Tiers / input types / output formats / LLM flag / **HIPAA posture flags**. |
| `tabulate.formats`       | Accepted input extensions (+ deferred) and output formats.           |

The runtime action contract is written to
`<WYLDE_ROOT>/data/contracts/actions/wylde-tabulate.json` on boot; a static
copy lives at `contracts/actions/wylde-tabulate.json`.

Every PHI-path call (`extract` / `probe`) is **audit-logged exactly once** (S4),
processes any disk intermediates only through an **encrypted, RAII-deleted
scratch** (S2/S3), and has **no outbound socket path at all** (S1/S6).

## HIPAA safety core (`src/safety.rs`, S1–S6)

| # | Safeguard | How v1 satisfies it | How it's verified |
|---|-----------|---------------------|-------------------|
| **S1/S6** | Fail-closed network block; zero telemetry | The service links **no HTTP/TCP client crate** — there is no code path that can open an outbound socket. `safety::guard_ip/guard_host` is the only sanctioned egress chokepoint and permits **loopback only**, recording + denying anything else. | `source_links_no_http_or_tcp_client` scans the source for any client API / the raw Ollama port; `structured_extraction_attempts_zero_egress` asserts a full extraction attempts **0** egress and that an injected attempt hard-fails with `egress_blocked`. **Headline demo:** run an extraction with the network adapter disabled. |
| **S2** | Encryption at rest | App-level **DPAPI** (via `wylde-shared::encryption`) is the always-on control for intermediates + audit; volume **BitLocker** is an operator attestation gathered at handoff (`WYLDE_TABULATE_FDE_CONFIRMED`). Scratch intermediates are **AES-256-GCM** encrypted. | `check_at_rest` refuses startup when `WYLDE_TABULATE_REQUIRE_FDE` is set but FDE is not attested; scratch round-trip test proves ciphertext ≠ plaintext. |
| **S3** | Guaranteed deletion of temp files | `ScratchGuard` is an RAII drop-guard: the per-session AES key is **zeroized on drop** (cryptographic erasure), files are best-effort overwritten + unlinked. `sweep_scratch` clears crash orphans at startup. v1's structured tier is **in-memory** and writes no intermediates. | `scratch_session_is_gone_after_use` (success + forced-error paths); `startup_sweep_clears_orphans`. |
| **S4** | Audit logging of PHI-path access | One append-only JSONL record per `extract`/`probe`: timestamp, principal, input ref (path or **hash**), byte count, tier, `llm_used`, output path, outcome. **No cell content, ever.** | `audit_is_append_only_one_line_per_op_and_phi_free` asserts one line per op + a fixed schema (no value can ride along). |
| **S5** | Access control | Local-only named pipe; **owner-only DACL** on data + scratch dirs (`secure_file::harden_perms`); assisted tier gated by env. | Startup `lock_down_acls`; shared crate's own single-ACE DACL test. |

## How the GUI invokes it

Primary path: the harness / a GUI action calls
`ipc::call_action("wylde-tabulate", "tabulate.extract", {input_path, output_format})`
and then presents the output for the **mandatory human-validation step** —
the practice reviews the spreadsheet against the source before it is treated as
authoritative (`needs_validation: true` is always returned, §1.4). `tabulate.probe`
is offered as a separate "characterize this document (safe to share)" action.

## Configuration (env)

| Var                                | Default                 | Meaning                                          |
|------------------------------------|-------------------------|--------------------------------------------------|
| `WYLDE_TABULATE_DATA_DIR`          | injected by the daemon¹ | Output dir. **Must sit on a BitLocker volume.**  |
| `WYLDE_TABULATE_SCRATCH_DIR`       | `<data>/.scratch`       | Encrypted scratch root for intermediates.        |
| `WYLDE_TABULATE_LLM_ENABLED`       | `false`                 | Allow the brokered-LLM (assisted) tier (stub in v1). |
| `WYLDE_TABULATE_LLM_MODEL`         | (broker picks resident) | Model for `ollama.chat` structuring (unused in v1). |
| `WYLDE_TABULATE_AUDIT_HASH_PATHS`  | `false`                 | Hash input paths in the audit log (filename can be sensitive). |
| `WYLDE_TABULATE_REQUIRE_FDE`       | `false`                 | Hard-refuse startup unless FDE is attested.      |
| `WYLDE_TABULATE_FDE_CONFIRMED`     | `false`                 | Operator attestation that the volume is BitLocker-encrypted. |
| `WYLDE_TABULATE_EXTRACT_TIMEOUT_S` | `300`                   | Per-call extraction deadline.                    |

¹ The daemon injects `WYLDE_TABULATE_DATA_DIR` from Core-owned
`service_paths.json` (default sibling-to-Core `WyldeData/tabulate/`). With no
daemon, it falls back to `<WYLDE_ROOT>/data/tabulate`.

## Multi-table output policy

- **`.xlsx`** — one workbook, **one sheet per detected table** (sheet names
  sanitised for Excel).
- **`.csv`** — the first table is written to `output_path`; each additional
  table is written to a sibling `<stem>.<sheet>.csv`, listed in `extra_outputs`.

## Build

```
cargo build --release
cargo test            # 35 unit + 12 integration, synthetic fixtures only
```

Or, from Core, `cargo xtask build-all` builds this sibling and stages the
binary beside `manifest.json` for the daemon to spawn.

## Tests + fixtures

All tests run against **synthetic / redacted fixtures only** (`tests/fixtures/`) —
never real PHI (scope §1.3a). They cover the structured extractors, the probe's
no-cell-values guarantee, and the S1–S6 safety behaviours.
