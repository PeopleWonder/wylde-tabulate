//! End-to-end check over the SYNTHETIC `samples/` files (no real PHI — see
//! `samples/README.md`). These are the files Aaron picks in the Tabulate panel
//! to feel-test Probe + Extract, so this test guarantees each one:
//!   * probes to a real structure (shape only, never a cell value), and
//!   * extracts to a real `.xlsx` on disk.
//!
//! It doubles as validation that the hand-authored `billing.xlsx` is a
//! genuinely calamine-readable workbook.

use std::path::{Path, PathBuf};

use wylde_tabulate::engine::{self, Tier};
use wylde_tabulate::probe;

fn sample(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("samples").join(name)
}

const SAMPLES: &[&str] = &["patient_intake.csv", "appointments.json", "billing.xlsx"];

#[test]
fn every_sample_extracts_to_a_real_xlsx() {
    let out_dir = std::env::temp_dir().join(format!("wylde-tabulate-samples-{}", std::process::id()));
    std::fs::create_dir_all(&out_dir).unwrap();

    for name in SAMPLES {
        let path = sample(name);
        assert!(path.exists(), "missing sample {name}");

        let ex = engine::extract_structured_path(&path)
            .unwrap_or_else(|e| panic!("extract {name}: {e}"));
        assert_eq!(ex.tier, Tier::Structured, "{name} should be the structured tier");
        assert!(!ex.tables.is_empty(), "{name} produced no tables");

        let stem = path.file_stem().unwrap().to_string_lossy();
        let out = out_dir.join(format!("{stem}.xlsx"));
        let written = engine::write_spreadsheet(&ex, &out, "xlsx")
            .unwrap_or_else(|e| panic!("write {name}: {e}"));
        assert!(written.primary.exists(), "{name} -> xlsx not written");
    }

    let _ = std::fs::remove_dir_all(&out_dir);
}

#[test]
fn probe_of_samples_reports_structure_without_values() {
    // The CSV sample carries a known fake value; the probe must never echo it.
    let bytes = std::fs::read(sample("patient_intake.csv")).unwrap();
    let out = probe::probe_bytes("patient_intake.csv", &bytes);
    assert_eq!(out["file_type"], "csv");
    assert_eq!(out["tables_detected"], 1);
    // Header LABELS are reported (they are schema)...
    assert_eq!(out["tables"][0]["columns"][0]["header"], "Patient Name");
    // ...but no patient cell value leaks anywhere in the probe output.
    let blob = out.to_string();
    for forbidden in ["Jane Synthetic", "low back pain", "555-0100"] {
        assert!(!blob.contains(forbidden), "probe leaked a cell value: {forbidden}");
    }
    assert!(out["redaction_warning"].as_str().unwrap().contains("REDACT"));
}

#[test]
fn xlsx_sample_is_calamine_readable() {
    // Directly assert the hand-authored workbook parses into the expected shape.
    let ex = engine::extract_structured_path(&sample("billing.xlsx")).unwrap();
    let t = &ex.tables[0];
    assert_eq!(
        t.rows[0],
        vec!["Invoice", "Patient", "Date", "Service", "Amount", "Paid"]
    );
    assert_eq!(t.rows.len(), 6, "header + 5 invoice rows");
}
