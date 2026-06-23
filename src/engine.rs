//! Extraction engine — format detection, the v1 **structured** extractors,
//! and the spreadsheet writer.
//!
//! v1 ships the **structured** tier (scope §4.A) end to end, all pure-Rust,
//! all in-memory, with **no network code**:
//!   * CSV / TSV               — `csv`
//!   * JSON / NDJSON           — `serde_json` (nested objects flattened)
//!   * XML                     — `quick-xml` (dominant repeated record element)
//!   * XLSX / XLS / ODS reshape — `calamine`
//! and emits `.xlsx` (one sheet per table, `rust_xlsxwriter`) or `.csv` (one
//! file per table, `csv`).
//!
//! The **semi-structured** (PDF text / DOCX tables) and **unstructured**
//! (OCR / brokered-LLM) tiers remain clearly-marked stubs — they return
//! `unsupported` so a caller knows the input type is real but out of v1 scope
//! (scope §4.B/§4.C, §8.3).

use std::io::Cursor;
use std::path::Path;

use serde::{Deserialize, Serialize};

/// The three handling tiers. The dispatcher picks one from the input type
/// (or honours an explicit caller `mode`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Tier {
    /// CSV/TSV, JSON/NDJSON, XML, existing XLSX/XLS/ODS reshape.
    /// Pure-Rust deterministic parsers, NO LLM. **Live in v1.**
    Structured,
    /// PDF with a text layer, Word `.docx` embedded tables.
    /// Deferred (stub) in v1.
    SemiStructured,
    /// Free text / prose, or scanned PDFs / images. Needs OCR and/or the
    /// brokered LLM. Deferred (stub) in v1.
    Unstructured,
}

impl Tier {
    pub fn as_str(&self) -> &'static str {
        match self {
            Tier::Structured => "structured",
            Tier::SemiStructured => "semi_structured",
            Tier::Unstructured => "unstructured",
        }
    }
}

/// A concrete input format, resolved from extension + magic-byte sniff.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    Csv,
    Tsv,
    Json,
    Ndjson,
    Xml,
    Xlsx,
    Xls,
    Ods,
    Pdf,
    Docx,
    Image,
    Text,
    Unknown,
}

impl Format {
    pub fn tier(self) -> Option<Tier> {
        match self {
            Format::Csv
            | Format::Tsv
            | Format::Json
            | Format::Ndjson
            | Format::Xml
            | Format::Xlsx
            | Format::Xls
            | Format::Ods => Some(Tier::Structured),
            Format::Pdf | Format::Docx => Some(Tier::SemiStructured),
            Format::Image | Format::Text => Some(Tier::Unstructured),
            Format::Unknown => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Format::Csv => "csv",
            Format::Tsv => "tsv",
            Format::Json => "json",
            Format::Ndjson => "ndjson",
            Format::Xml => "xml",
            Format::Xlsx => "xlsx",
            Format::Xls => "xls",
            Format::Ods => "ods",
            Format::Pdf => "pdf",
            Format::Docx => "docx",
            Format::Image => "image",
            Format::Text => "text",
            Format::Unknown => "unknown",
        }
    }
}

/// One extracted table -> one worksheet (xlsx) or one file (csv).
/// `rows[0]` is treated as the header when present.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Table {
    pub name: String,
    pub rows: Vec<Vec<String>>,
    /// Provenance note (e.g. "sheet Patients", "json $[]").
    pub source: String,
}

impl Table {
    pub fn col_count(&self) -> usize {
        self.rows.iter().map(Vec::len).max().unwrap_or(0)
    }
}

/// Result of an extraction run, before serialisation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Extraction {
    pub tier: Tier,
    pub format: String,
    pub tables: Vec<Table>,
    pub warnings: Vec<String>,
    /// True if the brokered LLM tier was used for any part of this run.
    /// Always false in v1.
    pub llm_used: bool,
}

/// Engine error taxonomy, mapped onto the IPC error codes in `service.rs`.
#[derive(Debug, thiserror::Error)]
pub enum EngineError {
    #[error("input not found: {0}")]
    NotFound(String),
    /// The input type is recognised but not handled in v1 (e.g. PDF/DOCX/scan).
    #[error("unsupported in v1: {0}")]
    Unsupported(String),
    #[error("could not parse {fmt} input: {detail}")]
    Parse { fmt: &'static str, detail: String },
    #[error("io error: {0}")]
    Io(String),
}

impl EngineError {
    pub fn code(&self) -> &'static str {
        match self {
            EngineError::NotFound(_) => "not_found",
            EngineError::Unsupported(_) => "unsupported",
            EngineError::Parse { .. } => "parse_error",
            EngineError::Io(_) => "io_error",
        }
    }
}

// ── format detection ────────────────────────────────────────────────────────

/// Classify by extension first, then a magic-byte sniff when the extension is
/// missing or unknown. `name` is the file name (path or inline logical name);
/// `bytes` is a prefix of (or all of) the content.
pub fn detect_format(name: &str, bytes: &[u8]) -> Format {
    if let Some(f) = format_from_ext(name) {
        return f;
    }
    sniff(bytes)
}

fn format_from_ext(name: &str) -> Option<Format> {
    let ext = name.rsplit('.').next().map(str::to_ascii_lowercase)?;
    // No dot in the name => `rsplit` yields the whole string; guard that.
    if !name.contains('.') {
        return None;
    }
    Some(match ext.as_str() {
        "csv" => Format::Csv,
        "tsv" | "tab" => Format::Tsv,
        "json" => Format::Json,
        "ndjson" | "jsonl" => Format::Ndjson,
        "xml" => Format::Xml,
        "xlsx" | "xlsm" => Format::Xlsx,
        "xls" => Format::Xls,
        "ods" => Format::Ods,
        "pdf" => Format::Pdf,
        "docx" => Format::Docx,
        "png" | "jpg" | "jpeg" | "tif" | "tiff" | "bmp" | "gif" => Format::Image,
        "txt" | "text" | "md" => Format::Text,
        _ => return None,
    })
}

/// Magic-byte sniff for extension-less / unknown inputs.
fn sniff(bytes: &[u8]) -> Format {
    if bytes.starts_with(b"%PDF") {
        return Format::Pdf;
    }
    // OOXML / ODS / any zip container. We can't cheaply tell xlsx from docx
    // here, so default the zip case to xlsx (the workbook reader will error
    // cleanly if it's actually a docx, which is a deferred tier anyway).
    if bytes.starts_with(b"PK\x03\x04") {
        return Format::Xlsx;
    }
    if bytes.starts_with(&[0xD0, 0xCF, 0x11, 0xE0]) {
        // OLE2 compound file => legacy .xls.
        return Format::Xls;
    }
    let head = &bytes[..bytes.len().min(256)];
    let trimmed: &[u8] = {
        let mut i = 0;
        while i < head.len() && (head[i] as char).is_whitespace() {
            i += 1;
        }
        &head[i..]
    };
    if trimmed.first() == Some(&b'{') || trimmed.first() == Some(&b'[') {
        return Format::Json;
    }
    if trimmed.first() == Some(&b'<') {
        return Format::Xml;
    }
    if bytes.is_empty() {
        return Format::Unknown;
    }
    Format::Text
}

/// Classify an input path into a handling tier (extension only; the byte
/// sniff needs the content). `None` when the extension is unknown.
pub fn detect_tier(input: &Path) -> Option<Tier> {
    let name = input.to_string_lossy();
    format_from_ext(&name).and_then(Format::tier)
}

// ── the structured tier (v1) ────────────────────────────────────────────────

/// Read the structured input `bytes` (named `name`, format `fmt`) into tables.
/// Pure in-memory; no plaintext intermediate ever touches disk (S3).
pub fn read_structured(fmt: Format, name: &str, bytes: &[u8]) -> Result<Vec<Table>, EngineError> {
    match fmt {
        Format::Csv => read_delimited(bytes, b','),
        Format::Tsv => read_delimited(bytes, b'\t'),
        Format::Json => read_json(bytes),
        Format::Ndjson => read_ndjson(bytes),
        Format::Xml => read_xml(bytes),
        Format::Xlsx | Format::Xls | Format::Ods => read_workbook(bytes),
        other => Err(EngineError::Unsupported(format!(
            "{} is not a structured format ({name})",
            other.as_str()
        ))),
    }
}

/// Full structured extraction for a path input. Reads the file into memory,
/// detects the concrete format, and produces an [`Extraction`].
pub fn extract_structured_path(input: &Path) -> Result<Extraction, EngineError> {
    if !input.exists() {
        return Err(EngineError::NotFound(input.display().to_string()));
    }
    let bytes = std::fs::read(input).map_err(|e| EngineError::Io(e.to_string()))?;
    let name = input.to_string_lossy().to_string();
    extract_structured_bytes(&name, &bytes)
}

/// Full structured extraction for in-memory bytes (inline `input_b64`).
pub fn extract_structured_bytes(name: &str, bytes: &[u8]) -> Result<Extraction, EngineError> {
    let fmt = detect_format(name, bytes);
    match fmt.tier() {
        Some(Tier::Structured) => {
            let tables = read_structured(fmt, name, bytes)?;
            let mut warnings = Vec::new();
            if tables.is_empty() {
                warnings.push("no tables detected in input".to_string());
            }
            Ok(Extraction {
                tier: Tier::Structured,
                format: fmt.as_str().to_string(),
                tables,
                warnings,
                llm_used: false,
            })
        }
        Some(Tier::SemiStructured) => Err(EngineError::Unsupported(format!(
            "{} is a semi-structured input — the PDF-text / DOCX-table tier is \
             deferred (scope §4.B); v1 handles structured inputs only",
            fmt.as_str()
        ))),
        Some(Tier::Unstructured) => Err(EngineError::Unsupported(format!(
            "{} is an unstructured input — the OCR / brokered-LLM tier is \
             deferred (scope §4.C) and WYLDE_TABULATE_LLM_ENABLED defaults off",
            fmt.as_str()
        ))),
        None => Err(EngineError::Unsupported(format!(
            "could not determine a format for {name:?}"
        ))),
    }
}

/// CSV / TSV. Rows are read verbatim (header inference is left to the writer /
/// probe); ragged rows are tolerated.
fn read_delimited(bytes: &[u8], delim: u8) -> Result<Vec<Table>, EngineError> {
    let mut rdr = csv::ReaderBuilder::new()
        .delimiter(delim)
        .has_headers(false)
        .flexible(true)
        .from_reader(bytes);
    let mut rows = Vec::new();
    for rec in rdr.records() {
        let rec = rec.map_err(|e| EngineError::Parse {
            fmt: "csv",
            detail: e.to_string(),
        })?;
        rows.push(rec.iter().map(str::to_string).collect());
    }
    if rows.is_empty() {
        return Ok(vec![]);
    }
    Ok(vec![Table {
        name: "Sheet1".to_string(),
        rows,
        source: "delimited".to_string(),
    }])
}

/// JSON. An array of objects becomes a table (columns = first-seen union of
/// flattened keys); an array of scalars becomes a single `value` column; an
/// object with a single array value tabulates that array; any other object
/// becomes a two-column key/value table.
fn read_json(bytes: &[u8]) -> Result<Vec<Table>, EngineError> {
    let v: serde_json::Value = serde_json::from_slice(bytes).map_err(|e| EngineError::Parse {
        fmt: "json",
        detail: e.to_string(),
    })?;
    Ok(json_value_to_tables(&v, "Sheet1", "json $"))
}

/// NDJSON / JSONL — one JSON value per non-blank line, treated as a record set.
fn read_ndjson(bytes: &[u8]) -> Result<Vec<Table>, EngineError> {
    let text = std::str::from_utf8(bytes).map_err(|e| EngineError::Parse {
        fmt: "ndjson",
        detail: e.to_string(),
    })?;
    let mut records = Vec::new();
    for (i, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let v: serde_json::Value = serde_json::from_str(line).map_err(|e| EngineError::Parse {
            fmt: "ndjson",
            detail: format!("line {}: {e}", i + 1),
        })?;
        records.push(v);
    }
    if records.is_empty() {
        return Ok(vec![]);
    }
    Ok(records_to_tables(&records, "Sheet1", "ndjson"))
}

fn json_value_to_tables(v: &serde_json::Value, name: &str, source: &str) -> Vec<Table> {
    match v {
        serde_json::Value::Array(arr) => records_to_tables(arr, name, source),
        serde_json::Value::Object(map) => {
            // Single array-valued field => tabulate that array under its key.
            if map.len() == 1 {
                if let Some((k, serde_json::Value::Array(arr))) = map.iter().next() {
                    return records_to_tables(arr, k, &format!("{source}.{k}[]"));
                }
            }
            // Otherwise: a flat key/value table.
            let mut rows = vec![vec!["key".to_string(), "value".to_string()]];
            let mut flat = Vec::new();
            flatten("", v, &mut flat);
            for (k, val) in flat {
                rows.push(vec![k, val]);
            }
            vec![Table {
                name: name.to_string(),
                rows,
                source: source.to_string(),
            }]
        }
        _ => vec![Table {
            name: name.to_string(),
            rows: vec![vec!["value".to_string()], vec![scalar_to_string(v)]],
            source: source.to_string(),
        }],
    }
}

/// Turn a slice of JSON records into a single table. Objects are flattened
/// (dotted keys); the header is the first-seen union of keys.
fn records_to_tables(records: &[serde_json::Value], name: &str, source: &str) -> Vec<Table> {
    if records.is_empty() {
        return vec![];
    }
    // Scalars-only array => one "value" column.
    if records.iter().all(|r| !r.is_object() && !r.is_array()) {
        let mut rows = vec![vec!["value".to_string()]];
        for r in records {
            rows.push(vec![scalar_to_string(r)]);
        }
        return vec![Table {
            name: name.to_string(),
            rows,
            source: source.to_string(),
        }];
    }
    // Object records => flatten + union columns.
    let mut columns: Vec<String> = Vec::new();
    let mut flattened: Vec<Vec<(String, String)>> = Vec::with_capacity(records.len());
    for r in records {
        let mut flat = Vec::new();
        flatten("", r, &mut flat);
        for (k, _) in &flat {
            if !columns.contains(k) {
                columns.push(k.clone());
            }
        }
        flattened_push(&mut flattened, flat);
    }
    let mut rows = vec![columns.clone()];
    for flat in &flattened {
        let row: Vec<String> = columns
            .iter()
            .map(|c| {
                flat.iter()
                    .find(|(k, _)| k == c)
                    .map(|(_, v)| v.clone())
                    .unwrap_or_default()
            })
            .collect();
        rows.push(row);
    }
    vec![Table {
        name: name.to_string(),
        rows,
        source: source.to_string(),
    }]
}

fn flattened_push(acc: &mut Vec<Vec<(String, String)>>, flat: Vec<(String, String)>) {
    acc.push(flat);
}

/// Flatten a JSON value into (dotted-key, string) pairs. Nested objects
/// recurse; arrays and remaining scalars are stringified.
fn flatten(prefix: &str, v: &serde_json::Value, out: &mut Vec<(String, String)>) {
    match v {
        serde_json::Value::Object(map) => {
            for (k, val) in map {
                let key = if prefix.is_empty() {
                    k.clone()
                } else {
                    format!("{prefix}.{k}")
                };
                flatten(&key, val, out);
            }
        }
        serde_json::Value::Array(_) => {
            let key = if prefix.is_empty() { "value" } else { prefix };
            out.push((key.to_string(), serde_json::to_string(v).unwrap_or_default()));
        }
        scalar => {
            let key = if prefix.is_empty() { "value" } else { prefix };
            out.push((key.to_string(), scalar_to_string(scalar)));
        }
    }
}

fn scalar_to_string(v: &serde_json::Value) -> String {
    match v {
        serde_json::Value::Null => String::new(),
        serde_json::Value::Bool(b) => b.to_string(),
        serde_json::Value::Number(n) => n.to_string(),
        serde_json::Value::String(s) => s.clone(),
        other => serde_json::to_string(other).unwrap_or_default(),
    }
}

/// XML. Heuristic: find the most frequent repeated element name; treat each
/// occurrence as a record, its child leaf elements + attributes as columns.
fn read_xml(bytes: &[u8]) -> Result<Vec<Table>, EngineError> {
    use quick_xml::events::Event;
    use quick_xml::Reader;

    let text = std::str::from_utf8(bytes).map_err(|e| EngineError::Parse {
        fmt: "xml",
        detail: e.to_string(),
    })?;

    // Pass 1: for each element local-name, track how often it occurs and the
    // shallowest depth it appears at. The "record" element is the repeated
    // element closest to the root (its leaf children repeat too, but deeper) —
    // so we pick by (min-depth asc, count desc), breaking ties by count.
    let mut stats: std::collections::HashMap<String, (usize, i32)> =
        std::collections::HashMap::new();
    {
        let mut reader = Reader::from_str(text);
        reader.config_mut().trim_text(true);
        let mut depth: i32 = 0;
        loop {
            match reader.read_event() {
                Ok(Event::Start(e)) => {
                    depth += 1;
                    let n = local_name(e.name().as_ref());
                    let entry = stats.entry(n).or_insert((0, i32::MAX));
                    entry.0 += 1;
                    entry.1 = entry.1.min(depth);
                }
                Ok(Event::End(_)) => depth -= 1,
                Ok(Event::Eof) => break,
                Ok(_) => {}
                Err(e) => {
                    return Err(EngineError::Parse {
                        fmt: "xml",
                        detail: e.to_string(),
                    })
                }
            }
        }
    }
    let record_name = stats
        .iter()
        .filter(|(_, (c, _))| *c >= 2)
        // Prefer the shallowest repeated element; tie-break on higher count.
        .min_by(|a, b| {
            (a.1 .1, std::cmp::Reverse(a.1 .0)).cmp(&(b.1 .1, std::cmp::Reverse(b.1 .0)))
        })
        .map(|(n, _)| n.clone());
    let Some(record_name) = record_name else {
        // No repeated element — fall back to a flat key/value of leaf text.
        return Ok(read_xml_flat(text)?);
    };

    // Pass 2: collect each record element's direct children + attributes.
    let mut reader = Reader::from_str(text);
    reader.config_mut().trim_text(true);
    let mut columns: Vec<String> = Vec::new();
    let mut records: Vec<Vec<(String, String)>> = Vec::new();

    let mut depth: i32 = 0;
    let mut record_depth: Option<i32> = None;
    let mut cur: Vec<(String, String)> = Vec::new();
    let mut cur_child: Option<String> = None;
    let mut text_acc = String::new();

    loop {
        match reader.read_event() {
            Ok(quick_xml::events::Event::Start(e)) => {
                depth += 1;
                let n = local_name(e.name().as_ref());
                if record_depth.is_none() && n == record_name {
                    record_depth = Some(depth);
                    cur = Vec::new();
                    // Capture attributes as @-prefixed columns.
                    for attr in e.attributes().flatten() {
                        let key = format!("@{}", local_name(attr.key.as_ref()));
                        let val = attr.unescape_value().map(|c| c.to_string()).unwrap_or_default();
                        record_set(&mut cur, &mut columns, &key, &val);
                    }
                } else if record_depth == Some(depth - 1) {
                    cur_child = Some(n);
                    text_acc.clear();
                }
            }
            Ok(quick_xml::events::Event::Text(t)) => {
                if cur_child.is_some() {
                    text_acc.push_str(&t.unescape().map(|c| c.to_string()).unwrap_or_default());
                }
            }
            Ok(quick_xml::events::Event::End(_)) => {
                if record_depth == Some(depth) {
                    records.push(std::mem::take(&mut cur));
                    record_depth = None;
                } else if record_depth == Some(depth - 1) {
                    if let Some(child) = cur_child.take() {
                        record_set(&mut cur, &mut columns, &child, text_acc.trim());
                    }
                }
                depth -= 1;
            }
            Ok(quick_xml::events::Event::Eof) => break,
            Ok(_) => {}
            Err(e) => {
                return Err(EngineError::Parse {
                    fmt: "xml",
                    detail: e.to_string(),
                })
            }
        }
    }

    if records.is_empty() {
        return Ok(vec![]);
    }
    let mut rows = vec![columns.clone()];
    for rec in &records {
        let row: Vec<String> = columns
            .iter()
            .map(|c| {
                rec.iter()
                    .find(|(k, _)| k == c)
                    .map(|(_, v)| v.clone())
                    .unwrap_or_default()
            })
            .collect();
        rows.push(row);
    }
    Ok(vec![Table {
        name: record_name,
        rows,
        source: "xml records".to_string(),
    }])
}

fn record_set(cur: &mut Vec<(String, String)>, columns: &mut Vec<String>, key: &str, val: &str) {
    if !columns.contains(&key.to_string()) {
        columns.push(key.to_string());
    }
    cur.push((key.to_string(), val.to_string()));
}

/// Fallback for XML with no repeated record element: a flat key/value table of
/// every leaf element's text.
fn read_xml_flat(text: &str) -> Result<Vec<Table>, EngineError> {
    use quick_xml::events::Event;
    use quick_xml::Reader;

    let mut reader = Reader::from_str(text);
    reader.config_mut().trim_text(true);
    let mut rows = vec![vec!["key".to_string(), "value".to_string()]];
    let mut cur_key: Option<String> = None;
    let mut acc = String::new();
    loop {
        match reader.read_event() {
            Ok(Event::Start(e)) => {
                cur_key = Some(local_name(e.name().as_ref()));
                acc.clear();
            }
            Ok(Event::Text(t)) => {
                acc.push_str(&t.unescape().map(|c| c.to_string()).unwrap_or_default());
            }
            Ok(Event::End(_)) => {
                if let Some(k) = cur_key.take() {
                    let v = acc.trim();
                    if !v.is_empty() {
                        rows.push(vec![k, v.to_string()]);
                    }
                }
            }
            Ok(Event::Eof) => break,
            Ok(_) => {}
            Err(e) => {
                return Err(EngineError::Parse {
                    fmt: "xml",
                    detail: e.to_string(),
                })
            }
        }
    }
    if rows.len() == 1 {
        return Ok(vec![]);
    }
    Ok(vec![Table {
        name: "Sheet1".to_string(),
        rows,
        source: "xml leaves".to_string(),
    }])
}

fn local_name(qname: &[u8]) -> String {
    let s = String::from_utf8_lossy(qname);
    match s.rsplit(':').next() {
        Some(local) => local.to_string(),
        None => s.to_string(),
    }
}

/// XLSX / XLS / ODS reshape — every non-empty sheet becomes a table.
fn read_workbook(bytes: &[u8]) -> Result<Vec<Table>, EngineError> {
    use calamine::{open_workbook_auto_from_rs, Data, Reader as _};

    let cursor = Cursor::new(bytes.to_vec());
    let mut wb = open_workbook_auto_from_rs(cursor).map_err(|e| EngineError::Parse {
        fmt: "workbook",
        detail: e.to_string(),
    })?;

    let mut tables = Vec::new();
    let names = wb.sheet_names().to_vec();
    for name in names {
        let range = match wb.worksheet_range(&name) {
            Ok(r) => r,
            Err(_) => continue,
        };
        if range.is_empty() {
            continue;
        }
        let mut rows = Vec::with_capacity(range.height());
        for row in range.rows() {
            rows.push(row.iter().map(|c| data_to_string(c)).collect::<Vec<_>>());
        }
        if !rows.is_empty() {
            tables.push(Table {
                name: name.clone(),
                rows,
                source: format!("sheet {name}"),
            });
        }
        let _ = &Data::Empty; // keep the import honest across calamine versions
    }
    Ok(tables)
}

fn data_to_string(cell: &calamine::Data) -> String {
    use calamine::Data;
    match cell {
        Data::Empty => String::new(),
        Data::String(s) => s.clone(),
        Data::Float(f) => f.to_string(),
        Data::Int(i) => i.to_string(),
        Data::Bool(b) => b.to_string(),
        Data::DateTime(d) => d.to_string(),
        Data::DateTimeIso(s) => s.clone(),
        Data::DurationIso(s) => s.clone(),
        Data::Error(e) => format!("#ERR:{e:?}"),
    }
}

// ── the writer (v1) ──────────────────────────────────────────────────────────

/// Output paths produced by a write.
#[derive(Debug, Clone)]
pub struct WriteResult {
    pub primary: std::path::PathBuf,
    /// Extra sibling files (CSV one-file-per-table beyond the first).
    pub extra: Vec<std::path::PathBuf>,
}

/// Serialise an [`Extraction`] to `output_path` in `format` ("xlsx" | "csv").
/// xlsx => one sheet per table; csv => first table at `output_path`, each
/// additional table at `<stem>.<sheet>.csv` (scope §7).
pub fn write_spreadsheet(
    extraction: &Extraction,
    output_path: &Path,
    format: &str,
) -> Result<WriteResult, EngineError> {
    match format {
        "xlsx" => write_xlsx(extraction, output_path),
        "csv" => write_csv(extraction, output_path),
        other => Err(EngineError::Unsupported(format!(
            "output format {other:?} (expected xlsx | csv)"
        ))),
    }
}

fn write_xlsx(extraction: &Extraction, output_path: &Path) -> Result<WriteResult, EngineError> {
    use rust_xlsxwriter::Workbook;

    let mut wb = Workbook::new();
    if extraction.tables.is_empty() {
        // Always produce a (single, empty) sheet so the file is valid.
        wb.add_worksheet();
    }
    for (i, table) in extraction.tables.iter().enumerate() {
        let sheet = wb.add_worksheet();
        let name = sanitize_sheet_name(&table.name, i);
        let _ = sheet.set_name(&name);
        for (r, row) in table.rows.iter().enumerate() {
            for (c, cell) in row.iter().enumerate() {
                sheet
                    .write_string(r as u32, c as u16, cell)
                    .map_err(|e| EngineError::Io(e.to_string()))?;
            }
        }
    }
    if let Some(parent) = output_path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| EngineError::Io(e.to_string()))?;
    }
    wb.save(output_path).map_err(|e| EngineError::Io(e.to_string()))?;
    let _ = wylde_shared::secure_file::harden_perms(output_path);
    Ok(WriteResult {
        primary: output_path.to_path_buf(),
        extra: vec![],
    })
}

fn write_csv(extraction: &Extraction, output_path: &Path) -> Result<WriteResult, EngineError> {
    if let Some(parent) = output_path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| EngineError::Io(e.to_string()))?;
    }
    let mut extra = Vec::new();
    let tables = &extraction.tables;
    if tables.is_empty() {
        write_one_csv(output_path, &[])?;
        return Ok(WriteResult {
            primary: output_path.to_path_buf(),
            extra,
        });
    }
    for (i, table) in tables.iter().enumerate() {
        let path = if i == 0 {
            output_path.to_path_buf()
        } else {
            let stem = output_path
                .file_stem()
                .map(|s| s.to_string_lossy().to_string())
                .unwrap_or_else(|| "output".to_string());
            let sheet = sanitize_sheet_name(&table.name, i);
            let p = output_path.with_file_name(format!("{stem}.{sheet}.csv"));
            extra.push(p.clone());
            p
        };
        write_one_csv(&path, &table.rows)?;
    }
    Ok(WriteResult {
        primary: output_path.to_path_buf(),
        extra,
    })
}

fn write_one_csv(path: &Path, rows: &[Vec<String>]) -> Result<(), EngineError> {
    let mut wtr = csv::WriterBuilder::new()
        .flexible(true)
        .from_path(path)
        .map_err(|e| EngineError::Io(e.to_string()))?;
    for row in rows {
        wtr.write_record(row).map_err(|e| EngineError::Io(e.to_string()))?;
    }
    wtr.flush().map_err(|e| EngineError::Io(e.to_string()))?;
    let _ = wylde_shared::secure_file::harden_perms(path);
    Ok(())
}

/// Excel sheet names: <=31 chars, none of `[]:*?/\`, non-empty, unique-ish.
fn sanitize_sheet_name(name: &str, index: usize) -> String {
    let cleaned: String = name
        .chars()
        .map(|c| if "[]:*?/\\".contains(c) { '_' } else { c })
        .collect();
    let trimmed = cleaned.trim();
    let base = if trimmed.is_empty() {
        format!("Sheet{}", index + 1)
    } else {
        trimmed.to_string()
    };
    base.chars().take(31).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_formats_by_extension() {
        assert_eq!(detect_format("a.csv", b""), Format::Csv);
        assert_eq!(detect_format("a.tsv", b""), Format::Tsv);
        assert_eq!(detect_format("a.json", b""), Format::Json);
        assert_eq!(detect_format("a.ndjson", b""), Format::Ndjson);
        assert_eq!(detect_format("a.xml", b""), Format::Xml);
        assert_eq!(detect_format("a.xlsx", b""), Format::Xlsx);
        assert_eq!(detect_format("scan.pdf", b""), Format::Pdf);
        assert_eq!(detect_format("notes.txt", b""), Format::Text);
    }

    #[test]
    fn sniffs_when_no_extension() {
        assert_eq!(detect_format("noext", b"%PDF-1.7"), Format::Pdf);
        assert_eq!(detect_format("noext", b"  [ {\"a\":1} ]"), Format::Json);
        assert_eq!(detect_format("noext", b"<root/>"), Format::Xml);
        assert_eq!(detect_format("noext", b"PK\x03\x04zip"), Format::Xlsx);
    }

    #[test]
    fn csv_round_trips_rows() {
        let csv = b"Patient,DOB\nJANE DOE,2000-01-01\nJOHN ROE,1990-12-31\n";
        let ex = extract_structured_bytes("intake.csv", csv).unwrap();
        assert_eq!(ex.tier, Tier::Structured);
        assert_eq!(ex.tables.len(), 1);
        assert_eq!(ex.tables[0].rows.len(), 3);
        assert_eq!(ex.tables[0].rows[0], vec!["Patient", "DOB"]);
        assert_eq!(ex.tables[0].col_count(), 2);
    }

    #[test]
    fn json_array_of_objects_unions_columns() {
        let js = br#"[{"name":"A","dob":"2000-01-01"},{"name":"B","dx":"low back"}]"#;
        let ex = extract_structured_bytes("recs.json", js).unwrap();
        let t = &ex.tables[0];
        // header = union of keys, first-seen order
        assert_eq!(t.rows[0], vec!["name", "dob", "dx"]);
        assert_eq!(t.rows[1], vec!["A", "2000-01-01", ""]);
        assert_eq!(t.rows[2], vec!["B", "", "low back"]);
    }

    #[test]
    fn json_flattens_nested_objects() {
        let js = br#"[{"name":"A","addr":{"city":"X","zip":"1"}}]"#;
        let ex = extract_structured_bytes("n.json", js).unwrap();
        assert_eq!(ex.tables[0].rows[0], vec!["name", "addr.city", "addr.zip"]);
        assert_eq!(ex.tables[0].rows[1], vec!["A", "X", "1"]);
    }

    #[test]
    fn ndjson_records() {
        let nd = b"{\"a\":1}\n{\"a\":2,\"b\":3}\n";
        let ex = extract_structured_bytes("x.ndjson", nd).unwrap();
        assert_eq!(ex.tables[0].rows[0], vec!["a", "b"]);
        assert_eq!(ex.tables[0].rows.len(), 3);
    }

    #[test]
    fn xml_repeated_records() {
        let xml = br#"<patients>
            <patient><name>A</name><dob>2000-01-01</dob></patient>
            <patient><name>B</name><dob>1990-12-31</dob></patient>
        </patients>"#;
        let ex = extract_structured_bytes("p.xml", xml).unwrap();
        let t = &ex.tables[0];
        assert_eq!(t.name, "patient");
        assert_eq!(t.rows[0], vec!["name", "dob"]);
        assert_eq!(t.rows.len(), 3);
    }

    #[test]
    fn semi_structured_is_unsupported_not_crash() {
        let err = extract_structured_bytes("scan.pdf", b"%PDF-1.7 ...").unwrap_err();
        assert_eq!(err.code(), "unsupported");
    }

    #[test]
    fn write_then_reread_xlsx() {
        let tmp = tempfile::TempDir::new().unwrap();
        let out = tmp.path().join("out.xlsx");
        let csv = b"Patient,DOB\nJANE DOE,2000-01-01\n";
        let ex = extract_structured_bytes("intake.csv", csv).unwrap();
        let res = write_spreadsheet(&ex, &out, "xlsx").unwrap();
        assert!(res.primary.exists());
        // Re-read it back through the workbook reader to prove it's valid xlsx.
        let bytes = std::fs::read(&out).unwrap();
        let back = extract_structured_bytes("out.xlsx", &bytes).unwrap();
        assert_eq!(back.tables[0].rows[0], vec!["Patient", "DOB"]);
    }

    #[test]
    fn write_csv_one_file_per_table() {
        let tmp = tempfile::TempDir::new().unwrap();
        let out = tmp.path().join("out.csv");
        let ex = Extraction {
            tier: Tier::Structured,
            format: "json".into(),
            tables: vec![
                Table { name: "A".into(), rows: vec![vec!["x".into()]], source: "".into() },
                Table { name: "B".into(), rows: vec![vec!["y".into()]], source: "".into() },
            ],
            warnings: vec![],
            llm_used: false,
        };
        let res = write_spreadsheet(&ex, &out, "csv").unwrap();
        assert!(res.primary.exists());
        assert_eq!(res.extra.len(), 1);
        assert!(res.extra[0].exists());
    }
}
