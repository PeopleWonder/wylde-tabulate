//! Extraction engine — tier detection + per-tier extractors.
//!
//! ┌─────────────────────────────────────────────────────────────────────┐
//! │ EVERYTHING IN THIS MODULE IS A STUB.                                 │
//! │ The real parsers are deferred until the v1 input scope is locked     │
//! │ (which file types ship in v1; deterministic-only vs LLM-assisted).   │
//! │ See outputs/wylde-tabulate-service-scope.md §3 (tiered design) and   │
//! │ §6 (open questions). Each `extract_*` below names the all-Rust crate │
//! │ it will use and returns `not_implemented` for now.                   │
//! └─────────────────────────────────────────────────────────────────────┘
//!
//! Flow once built:
//!   detect_tier(path/ext/sniff) -> dispatch to the tier extractor ->
//!   produce a `Vec<Table>` -> the writer (xlsx via rust_xlsxwriter, or csv
//!   via the csv crate) serialises it to `output_path`.

use std::path::Path;

use serde::{Deserialize, Serialize};

/// The three handling tiers. The dispatcher picks one from the input type
/// (or honours an explicit caller `mode`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Tier {
    /// CSV/TSV, JSON/NDJSON, XML, existing XLSX/XLS/ODS reshape.
    /// Pure-Rust deterministic parsers, NO LLM.
    Structured,
    /// PDF with a text layer, Word `.docx` embedded tables.
    /// Pure-Rust deterministic-first; heuristics for table boundaries.
    SemiStructured,
    /// Free text / prose with implied records, or scanned PDFs / images
    /// with no text layer. Needs OCR (pure-Rust `ocrs`) and/or the brokered
    /// LLM (`inference`) to impose structure.
    Unstructured,
}

/// One extracted table -> one worksheet (xlsx) or one file (csv).
/// `rows[0]` is treated as the header when header inference is on.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Table {
    pub name: String,
    pub rows: Vec<Vec<String>>,
    /// Provenance note (e.g. "page 3 grid", "json $.orders[]").
    pub source: String,
}

/// Result of an extraction run, before serialisation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Extraction {
    pub tier: Tier,
    pub tables: Vec<Table>,
    pub warnings: Vec<String>,
    /// True if the brokered LLM tier was used for any part of this run.
    pub llm_used: bool,
}

/// A typed, not-yet-implemented marker so callers (and `service.rs`) can map
/// the stub uniformly onto an IPC `not_implemented` reply.
#[derive(Debug, Clone)]
pub struct NotImplemented {
    pub tier: Tier,
    pub detail: String,
}

/// Classify an input by extension / content sniff into a handling tier.
///
/// STUB: returns `None` (undetermined). Real impl: extension map first, then
/// a magic-byte sniff (e.g. `PK\x03\x04` => zip container => xlsx/docx/ods;
/// `%PDF` => pdf, then text-layer probe to split SemiStructured vs scanned
/// Unstructured).
pub fn detect_tier(_input: &Path) -> Option<Tier> {
    // TODO(scope): implement once v1 input types are locked (§6 OQ-1).
    None
}

/// Tier A — structured deterministic parsers. Pure-Rust, no LLM.
///
/// TODO: csv (CSV/TSV), serde_json (JSON/NDJSON flatten), quick-xml (XML),
/// calamine (read XLSX/XLS/ODS).
pub fn extract_structured(_input: &Path) -> Result<Extraction, NotImplemented> {
    Err(NotImplemented {
        tier: Tier::Structured,
        detail: "structured tier (csv/json/xml/xlsx-read) not built — see scope §3.A".into(),
    })
}

/// Tier B — semi-structured deterministic-first parsers. Pure-Rust.
///
/// TODO: pdf-extract/lopdf (PDF text + table heuristics), zip + quick-xml
/// (docx `<w:tbl>` tables). Messy PDF layouts may escalate to the LLM tier.
pub fn extract_semi_structured(_input: &Path) -> Result<Extraction, NotImplemented> {
    Err(NotImplemented {
        tier: Tier::SemiStructured,
        detail: "semi-structured tier (pdf/docx tables) not built — see scope §3.B".into(),
    })
}

/// Tier C — unstructured. OCR (pure-Rust `ocrs`) for scans + the brokered
/// LLM (`crate::inference`) to impose a row/column structure.
///
/// TODO: ocrs for image/scan text; `inference::structure_to_tables` for
/// prose. ALL inference goes through the `wylde-ollama` broker pipe.
pub fn extract_unstructured(_input: &Path) -> Result<Extraction, NotImplemented> {
    Err(NotImplemented {
        tier: Tier::Unstructured,
        detail: "unstructured tier (ocr + brokered-LLM structuring) not built — see scope §3.C"
            .into(),
    })
}

/// Serialise an `Extraction` to a workbook/csv at `output_path`.
///
/// STUB. TODO: rust_xlsxwriter (one sheet per `Table`) for `.xlsx`; the csv
/// crate (first table, or one file per table) for `.csv`.
pub fn write_spreadsheet(
    _extraction: &Extraction,
    _output_path: &Path,
    _format: &str,
) -> Result<(), NotImplemented> {
    Err(NotImplemented {
        tier: Tier::Structured,
        detail: "spreadsheet writer (rust_xlsxwriter / csv) not built — see scope §3 (Output)"
            .into(),
    })
}
