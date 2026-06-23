# wylde-tabulate

A standalone **Wylde Service**: a user hands in a file and gets back a
**spreadsheet** (`.xlsx` / `.csv`) with the data extracted into it.

It is a removable sibling: **Core works with or without it**. Dropped into
the (git-ignored) `Wylde-release/Services/wylde-tabulate/` bucket, it is
discovered, spawned, heart-beat and stopped by the lifecycle daemon's
out-of-tree runtime foundation — no edit to Core is needed to install it.

> **Status: SCAFFOLD.** The action surface, discovery, capability
> declaration and tier dispatch are wired and tested, but the extraction
> engine is **stubbed** — `tabulate.extract` returns `not_implemented`. The
> v1 input scope is still being decided. The design, the tiered handling
> plan, and the open questions live in
> `outputs/wylde-tabulate-service-scope.md`. `manifest.json` ships
> `enabled:false` so the daemon does not auto-spawn a stub.

## License

GPL-3.0-or-later. This code links the GPLv3 Wylde Core (`wylde-shared`), so
it inherits the copyleft. See `LICENSE`.

## Surface — action-verb pipe `\\.\pipe\wylde-tabulate`

| Action                   | Purpose                                                  |
|--------------------------|----------------------------------------------------------|
| `tabulate.extract`       | File -> spreadsheet. **Stubbed** (`not_implemented`).    |
| `tabulate.capabilities`  | Declare tiers / input types / output formats / LLM flag. |
| `tabulate.formats`       | List accepted input extensions + output formats.         |

The runtime action contract is written to
`<WYLDE_ROOT>/data/contracts/actions/wylde-tabulate.json` on boot; a static
copy lives at `contracts/actions/wylde-tabulate.json`.

## Tiered handling (planned — see scope doc §3)

| Tier             | Inputs                                   | Approach (all-Rust)                         | LLM?       |
|------------------|------------------------------------------|---------------------------------------------|------------|
| Structured       | CSV/TSV, JSON/NDJSON, XML, XLSX/XLS/ODS   | `csv`, `serde_json`, `quick-xml`, `calamine`| no         |
| Semi-structured  | PDF (text layer), DOCX embedded tables   | `pdf-extract`/`lopdf`, `zip`+`quick-xml`    | fallback   |
| Unstructured     | prose/txt, scanned PDF, images           | `ocrs` (pure-Rust OCR) + brokered LLM       | yes        |

Output is emitted with `rust_xlsxwriter` (`.xlsx`, one sheet per table) or
the `csv` crate (`.csv`). **LLM-assisted structuring goes through the
`wylde-ollama` broker pipe (`ollama.chat`), never direct Ollama** — see
`src/inference.rs`.

## How the GUI invokes it

Primary path: the harness / a GUI action calls
`ipc::call_action("wylde-tabulate", "tabulate.extract", {input_path, output_format})`
and offers the returned `output_path` for download/open. An optional
loopback drop-zone iframe UI (the `wylde-images` precedent) is a later
phase; it is not built here.

## Configuration (env)

| Var                              | Default                      | Meaning                                  |
|----------------------------------|------------------------------|------------------------------------------|
| `WYLDE_TABULATE_DATA_DIR`        | injected by the daemon¹      | Output dir + scratch root.               |
| `WYLDE_TABULATE_LLM_ENABLED`     | `true`                       | Allow the brokered-LLM (assisted) tier.  |
| `WYLDE_TABULATE_LLM_MODEL`       | (broker picks resident)      | Model for `ollama.chat` structuring.     |
| `WYLDE_TABULATE_EXTRACT_TIMEOUT_S`| `300`                       | Per-call extraction deadline.            |

¹ The daemon injects `WYLDE_TABULATE_DATA_DIR` from Core-owned
`service_paths.json` (default sibling-to-Core `WyldeData/tabulate/`). With
no daemon, it falls back to `<WYLDE_ROOT>/data/tabulate`.

## Build

```
cargo build --release
```

Or, from Core, `cargo xtask build-all` builds this sibling and stages the
binary beside `manifest.json` for the daemon to spawn.
