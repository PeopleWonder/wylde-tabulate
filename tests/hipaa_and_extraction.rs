//! Integration tests against SYNTHETIC fixtures only (scope §1.3a) — never
//! real PHI. They exercise the structured extractors, the probe's
//! no-cell-values guarantee, and the HIPAA safety acceptance criteria
//! (S1 fail-closed egress, S3 secure-delete, S4 audit, S6 no-egress source).

use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};

use wylde_tabulate::engine::{self, Tier};
use wylde_tabulate::{probe, safety};

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests").join("fixtures").join(name)
}

fn read_fixture(name: &str) -> Vec<u8> {
    std::fs::read(fixture(name)).expect("read fixture")
}

// ── structured extractors over real fixture files ───────────────────────────

#[test]
fn extracts_csv_fixture() {
    let ex = engine::extract_structured_path(&fixture("intake.csv")).unwrap();
    assert_eq!(ex.tier, Tier::Structured);
    assert_eq!(ex.format, "csv");
    let t = &ex.tables[0];
    assert_eq!(t.rows[0], vec!["Patient Name", "DOB", "Diagnosis", "Visit Count", "Active"]);
    assert_eq!(t.rows.len(), 4); // header + 3 records
}

#[test]
fn extracts_json_fixture_unioning_columns() {
    let ex = engine::extract_structured_path(&fixture("patients.json")).unwrap();
    let t = &ex.tables[0];
    // union of all keys, first-seen order: name, dob, diagnosis, insurer
    assert_eq!(t.rows[0], vec!["name", "dob", "diagnosis", "insurer"]);
    assert_eq!(t.rows.len(), 4);
}

#[test]
fn extracts_xml_fixture_records() {
    let ex = engine::extract_structured_path(&fixture("patients.xml")).unwrap();
    let t = &ex.tables[0];
    assert_eq!(t.name, "patient");
    assert_eq!(t.rows[0], vec!["name", "dob", "diagnosis"]);
    assert_eq!(t.rows.len(), 4);
}

#[test]
fn extracts_ndjson_fixture() {
    let ex = engine::extract_structured_path(&fixture("records.ndjson")).unwrap();
    assert_eq!(ex.tables[0].rows[0], vec!["name", "dob", "visits"]);
    assert_eq!(ex.tables[0].rows.len(), 4);
}

#[test]
fn round_trips_through_real_xlsx() {
    // CSV fixture -> xlsx -> re-read with calamine -> structure preserved.
    let tmp = tempfile::TempDir::new().unwrap();
    let out = tmp.path().join("intake.xlsx");
    let ex = engine::extract_structured_path(&fixture("intake.csv")).unwrap();
    let res = engine::write_spreadsheet(&ex, &out, "xlsx").unwrap();
    assert!(res.primary.exists());
    let back = engine::extract_structured_bytes("intake.xlsx", &std::fs::read(&out).unwrap()).unwrap();
    assert_eq!(back.tables[0].rows[0], vec!["Patient Name", "DOB", "Diagnosis", "Visit Count", "Active"]);
}

// ── probe: structure only, never a cell value ───────────────────────────────

fn assert_no_synthetic_phi(v: &serde_json::Value) {
    // Known synthetic cell VALUES from the fixtures. None may appear in a
    // probe output (headers like "name"/"Diagnosis" are schema and allowed).
    const FORBIDDEN: &[&str] = &[
        "Jane Synthetic", "John Fictional", "Sam Placeholder",
        "low back pain", "cervical strain", "sciatica", "ACME Health",
        "2000-01-15", "1985-07-02", "1992-11-30",
    ];
    fn walk(v: &serde_json::Value, forbidden: &[&str]) {
        match v {
            serde_json::Value::String(s) => {
                for f in forbidden {
                    assert!(!s.contains(f), "probe leaked cell value {f:?} in {s:?}");
                }
            }
            serde_json::Value::Array(a) => a.iter().for_each(|x| walk(x, forbidden)),
            serde_json::Value::Object(m) => m.values().for_each(|x| walk(x, forbidden)),
            _ => {}
        }
    }
    walk(v, FORBIDDEN);
}

#[test]
fn probe_emits_no_cell_values_for_any_fixture() {
    for (name, ft) in [
        ("intake.csv", "csv"),
        ("patients.json", "json"),
        ("patients.xml", "xml"),
        ("records.ndjson", "ndjson"),
    ] {
        let out = probe::probe_bytes(name, &read_fixture(name));
        assert_eq!(out["file_type"], ft, "{name}");
        assert!(out["tables_detected"].as_u64().unwrap() >= 1, "{name}");
        assert!(out["redaction_warning"].as_str().unwrap().contains("REDACT"), "{name}");
        assert_no_synthetic_phi(&out);
    }
}

#[test]
fn probe_reports_header_labels_and_types() {
    let out = probe::probe_bytes("intake.csv", &read_fixture("intake.csv"));
    let cols = &out["tables"][0]["columns"];
    assert_eq!(cols[0]["header"], "Patient Name");
    assert_eq!(cols[1]["header"], "DOB");
    assert_eq!(cols[1]["type"], "date");
    assert_eq!(cols[3]["type"], "integer"); // Visit Count
    assert_eq!(cols[4]["type"], "bool"); // Active
}

// ── S1 / S6: fail-closed network block + tripwire ────────────────────────────

#[test]
fn structured_extraction_attempts_zero_egress() {
    safety::reset_egress_counters();
    // A full pass over every structured fixture must not attempt ANY egress.
    for name in ["intake.csv", "patients.json", "patients.xml", "records.ndjson"] {
        let _ = engine::extract_structured_bytes(name, &read_fixture(name)).unwrap();
        let _ = probe::probe_bytes(name, &read_fixture(name));
    }
    assert_eq!(
        safety::nonloopback_egress_denials(),
        0,
        "the structured PHI path must attempt zero non-loopback egress (S1a)"
    );
    assert_eq!(
        safety::egress_checks(),
        0,
        "the structured path consults the egress guard zero times — it has no network code"
    );

    // S1c: a deliberately-injected egress attempt HARD-FAILS, fail-closed.
    let injected = safety::guard_ip(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)));
    assert!(injected.is_err());
    assert_eq!(injected.unwrap_err().code(), "egress_blocked");
    assert_eq!(safety::nonloopback_egress_denials(), 1, "the injected attempt was recorded + denied");
}

// ── S3: secure / guaranteed deletion of intermediates ───────────────────────

#[test]
fn scratch_session_is_gone_after_use() {
    let scratch_root = tempfile::TempDir::new().unwrap();
    let session_dir = {
        let g = safety::ScratchGuard::new(scratch_root.path()).unwrap();
        let d = g.dir().to_path_buf();
        g.write_intermediate("ocr_page", b"synthetic intermediate").unwrap();
        assert!(d.exists());
        d
    };
    assert!(!session_dir.exists(), "scratch session removed on drop (S3a)");
    // No `ses-*` dir lingers under the scratch root.
    let leftover = std::fs::read_dir(scratch_root.path())
        .unwrap()
        .flatten()
        .any(|e| e.file_name().to_string_lossy().starts_with("ses-"));
    assert!(!leftover, "no scratch session left behind");
}

#[test]
fn startup_sweep_clears_orphans() {
    let scratch_root = tempfile::TempDir::new().unwrap();
    std::fs::create_dir_all(scratch_root.path().join("ses-1-aaaa")).unwrap();
    std::fs::create_dir_all(scratch_root.path().join("ses-2-bbbb")).unwrap();
    let n = safety::sweep_scratch(scratch_root.path()).unwrap();
    assert_eq!(n, 2);
}

// ── S4: audit log — one entry per op, no PHI ─────────────────────────────────

#[test]
fn audit_is_append_only_one_line_per_op_and_phi_free() {
    let audit_dir = tempfile::TempDir::new().unwrap();
    let rec = safety::AuditRecord {
        action: "tabulate.extract".into(),
        // Path is hashed (S4 option) so even the filename can't leak.
        input_ref: safety::input_ref("C:/practice/Jane Synthetic intake.csv", true),
        byte_count: 123,
        tier: Some("structured".into()),
        llm_used: false,
        output_path: Some("C:/out/intake.xlsx".into()),
        outcome: "ok".into(),
    };
    for _ in 0..3 {
        safety::audit(audit_dir.path(), &rec).unwrap();
    }
    let body = std::fs::read_to_string(audit_dir.path().join("tabulate-audit.jsonl")).unwrap();
    assert_eq!(body.lines().count(), 3, "exactly one append per op (S4a)");
    // No synthetic patient datum is anywhere in the audit file.
    assert!(!body.contains("Jane Synthetic"), "hashed path must not leak the name (S4b)");
    assert!(body.contains("sha256:"), "path was hashed");
}

// ── S6: no telemetry / no outbound socket path in the source ─────────────────

#[test]
fn source_links_no_http_or_tcp_client() {
    // The strongest S1/S6 guarantee: there is NO code path that can open an
    // outbound socket. Assert the source contains no HTTP/TCP client usage and
    // never references the raw Ollama port (must go through the broker pipe).
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let forbidden = ["reqwest", "TcpStream::connect", "hyper::Client", ":11434", "11434"];
    for entry in std::fs::read_dir(&src).unwrap().flatten() {
        let p = entry.path();
        if p.extension().and_then(|e| e.to_str()) != Some("rs") {
            continue;
        }
        let text = std::fs::read_to_string(&p).unwrap();
        for needle in forbidden {
            assert!(
                !text.contains(needle),
                "{}: source must not contain {needle:?} (S1/S6 no-egress / brokered-only)",
                p.display()
            );
        }
    }
}
