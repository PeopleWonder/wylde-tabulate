//! `tabulate.probe` — the PHI-safe structure probe (scope §1.3b / §3).
//!
//! The practice will not share the source document, and the developer must
//! never see PHI. The probe lets the chiropractor characterise a document's
//! **STRUCTURE ONLY** — file type, table shape, per-column inferred type, and
//! the **header labels** — so the extractor can be targeted without any
//! patient datum ever leaving the machine.
//!
//! ┌──────────────────────────────────────────────────────────────────────┐
//! │ HARD INVARIANT: the probe NEVER emits a cell VALUE. Only counts, types │
//! │ and the header row. A borderless/implicit table can mistake a data row │
//! │ for a header, so the output ALWAYS carries the mandatory redaction-    │
//! │ review gate telling the operator to redact any header that is actually │
//! │ patient data before sharing the output.                                │
//! └──────────────────────────────────────────────────────────────────────┘
//!
//! Runs fully locally, behind the same S1 network block, and is audit-logged
//! (S4) by the caller.

use serde_json::{json, Value};

use crate::engine::{self, Format, Table};

/// The mandatory redaction-review gate stamped on every probe reply (§1.3b).
pub const REDACTION_WARNING: &str = "STRUCTURE ONLY — no cell values are included. \
REVIEW the column headers below and REDACT any header that actually contains patient \
data (a borderless table can mis-detect a data row as the header) before sharing this \
output with anyone off the practice's machine.";

/// Probe `bytes` (named `name`) and return a STRUCTURE-ONLY description.
/// Never includes a cell value. For structured inputs the table shape +
/// column types + header labels are reported; for deferred tiers
/// (PDF/DOCX/scan/prose) only the recognised type + a note are returned.
pub fn probe_bytes(name: &str, bytes: &[u8]) -> Value {
    let fmt = engine::detect_format(name, bytes);
    let base = json!({
        "file_type": fmt.as_str(),
        "mime": mime_for(fmt),
        "redaction_warning": REDACTION_WARNING,
    });

    match fmt.tier() {
        Some(engine::Tier::Structured) => match engine::read_structured(fmt, name, bytes) {
            Ok(tables) => structured_probe(base, &tables),
            Err(e) => merge(
                base,
                json!({
                    "tables_detected": 0,
                    "note": format!("recognised {} but could not parse its structure: {}", fmt.as_str(), e),
                }),
            ),
        },
        Some(_) => merge(
            base,
            json!({
                "tables_detected": null,
                "note": format!(
                    "{} is a deferred tier in v1 (semi/unstructured); structure probing for \
                     this type is not implemented yet — only the file type is reported.",
                    fmt.as_str()
                ),
            }),
        ),
        None => merge(
            base,
            json!({
                "tables_detected": null,
                "note": "could not determine a format for this input",
            }),
        ),
    }
}

fn structured_probe(base: Value, tables: &[Table]) -> Value {
    let tables_json: Vec<Value> = tables
        .iter()
        .map(|t| {
            let cols = t.col_count();
            // The first row is treated as the header label row; types are
            // inferred from the DATA rows only. Header labels are schema, not
            // patient content (the redaction gate covers the edge case).
            let header_inferred = !t.rows.is_empty();
            let headers: Vec<String> = if header_inferred {
                pad(&t.rows[0], cols)
            } else {
                vec![String::new(); cols]
            };
            let data_rows = if t.rows.len() > 1 { &t.rows[1..] } else { &[][..] };
            let columns: Vec<Value> = (0..cols)
                .map(|c| {
                    json!({
                        "header": headers.get(c).cloned().unwrap_or_default(),
                        "type": infer_column_type(data_rows, c),
                    })
                })
                .collect();
            json!({
                // Report DATA-row count (exclude the header) so "rows" means
                // records, matching the scope example.
                "rows": data_rows.len(),
                "cols": cols,
                "header_inferred": header_inferred,
                "columns": columns,
            })
        })
        .collect();

    merge(
        base,
        json!({
            "tables_detected": tables.len(),
            "tables": tables_json,
        }),
    )
}

/// Pad/truncate a header row to `cols` entries.
fn pad(row: &[String], cols: usize) -> Vec<String> {
    let mut v: Vec<String> = row.to_vec();
    v.resize(cols, String::new());
    v
}

/// Infer a column's type from its DATA cells. Cells are inspected in memory to
/// CLASSIFY them; only the classification is ever emitted, never the value.
fn infer_column_type(rows: &[Vec<String>], col: usize) -> &'static str {
    let mut seen = false;
    let mut all_int = true;
    let mut all_num = true;
    let mut all_bool = true;
    let mut all_date = true;
    for row in rows {
        let cell = match row.get(col) {
            Some(c) => c.trim(),
            None => "",
        };
        if cell.is_empty() {
            continue;
        }
        seen = true;
        if cell.parse::<i64>().is_err() {
            all_int = false;
        }
        if cell.parse::<f64>().is_err() {
            all_num = false;
        }
        if !is_bool(cell) {
            all_bool = false;
        }
        if !is_date(cell) {
            all_date = false;
        }
    }
    if !seen {
        return "empty";
    }
    if all_bool {
        return "bool";
    }
    if all_date {
        return "date";
    }
    if all_int {
        return "integer";
    }
    if all_num {
        return "number";
    }
    "string"
}

fn is_bool(s: &str) -> bool {
    matches!(
        s.to_ascii_lowercase().as_str(),
        "true" | "false" | "yes" | "no" | "y" | "n"
    )
}

/// Recognise the common date shapes without a heavy date dep:
/// `YYYY-MM-DD`, `MM/DD/YYYY`, `DD/MM/YYYY`, `YYYY/MM/DD`, optionally with a
/// trailing time. Purely structural — the value itself is never emitted.
fn is_date(s: &str) -> bool {
    let date_part = s.split_whitespace().next().unwrap_or(s);
    let date_part = date_part.split('T').next().unwrap_or(date_part);
    let sep = if date_part.contains('-') {
        '-'
    } else if date_part.contains('/') {
        '/'
    } else {
        return false;
    };
    let parts: Vec<&str> = date_part.split(sep).collect();
    if parts.len() != 3 {
        return false;
    }
    if !parts.iter().all(|p| !p.is_empty() && p.chars().all(|c| c.is_ascii_digit())) {
        return false;
    }
    // Lengths look like a date (a 4-digit year somewhere, others 1-2 digits).
    let lens: Vec<usize> = parts.iter().map(|p| p.len()).collect();
    let has_year = lens.iter().any(|&l| l == 4);
    let others_ok = lens.iter().filter(|&&l| l != 4).all(|&l| (1..=2).contains(&l));
    has_year && others_ok
}

fn mime_for(fmt: Format) -> &'static str {
    match fmt {
        Format::Csv => "text/csv",
        Format::Tsv => "text/tab-separated-values",
        Format::Json | Format::Ndjson => "application/json",
        Format::Xml => "application/xml",
        Format::Xlsx => "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        Format::Xls => "application/vnd.ms-excel",
        Format::Ods => "application/vnd.oasis.opendocument.spreadsheet",
        Format::Pdf => "application/pdf",
        Format::Docx => "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        Format::Image => "image/*",
        Format::Text => "text/plain",
        Format::Unknown => "application/octet-stream",
    }
}

fn merge(mut base: Value, extra: Value) -> Value {
    if let (Some(b), Some(e)) = (base.as_object_mut(), extra.as_object()) {
        for (k, v) in e {
            b.insert(k.clone(), v.clone());
        }
    }
    base
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Recursively assert no JSON string anywhere in the probe output equals a
    /// known cell VALUE from the input — the core no-cell-values guarantee.
    fn assert_no_value(v: &Value, forbidden: &[&str]) {
        match v {
            Value::String(s) => {
                for f in forbidden {
                    assert!(
                        !s.contains(f),
                        "probe leaked a cell value: {f:?} found in {s:?}"
                    );
                }
            }
            Value::Array(a) => a.iter().for_each(|x| assert_no_value(x, forbidden)),
            Value::Object(m) => m.values().for_each(|x| assert_no_value(x, forbidden)),
            _ => {}
        }
    }

    #[test]
    fn csv_probe_reports_shape_not_values() {
        let csv = b"Patient Name,DOB,Diagnosis\nJANE DOE,2000-01-01,low back pain\nJOHN ROE,1990-12-31,sciatica\n";
        let out = probe_bytes("intake.csv", csv);
        assert_eq!(out["file_type"], "csv");
        assert_eq!(out["tables_detected"], 1);
        assert_eq!(out["tables"][0]["rows"], 2); // data rows, header excluded
        assert_eq!(out["tables"][0]["cols"], 3);
        // Header LABELS are present (they describe the schema)...
        assert_eq!(out["tables"][0]["columns"][0]["header"], "Patient Name");
        assert_eq!(out["tables"][0]["columns"][1]["header"], "DOB");
        assert_eq!(out["tables"][0]["columns"][1]["type"], "date");
        // ...but NO patient cell value appears anywhere in the output.
        assert_no_value(
            &out,
            &["JANE DOE", "JOHN ROE", "low back pain", "sciatica", "2000-01-01", "1990-12-31"],
        );
        // The mandatory redaction gate is always present.
        assert!(out["redaction_warning"].as_str().unwrap().contains("REDACT"));
    }

    #[test]
    fn type_inference() {
        let rows = vec![
            vec!["1".into(), "1.5".into(), "2000-01-01".into(), "yes".into(), "x".into()],
            vec!["2".into(), "2.5".into(), "1999-12-31".into(), "no".into(), "7".into()],
        ];
        assert_eq!(infer_column_type(&rows, 0), "integer");
        assert_eq!(infer_column_type(&rows, 1), "number");
        assert_eq!(infer_column_type(&rows, 2), "date");
        assert_eq!(infer_column_type(&rows, 3), "bool");
        assert_eq!(infer_column_type(&rows, 4), "string");
    }

    #[test]
    fn json_probe_no_values() {
        let js = br#"[{"name":"SECRET-NAME","dob":"2000-01-01"}]"#;
        let out = probe_bytes("p.json", js);
        assert_eq!(out["tables_detected"], 1);
        assert_eq!(out["tables"][0]["columns"][0]["header"], "name");
        assert_no_value(&out, &["SECRET-NAME"]);
    }

    #[test]
    fn deferred_tier_reports_type_only() {
        let out = probe_bytes("scan.pdf", b"%PDF-1.7 secret patient note");
        assert_eq!(out["file_type"], "pdf");
        assert!(out["tables_detected"].is_null());
        assert_no_value(&out, &["secret patient note"]);
        assert!(out["note"].as_str().unwrap().contains("deferred"));
    }
}
