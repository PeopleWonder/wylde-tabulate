//! Action-verb surface on `\\.\pipe\wylde-tabulate`.
//!
//! Four `tabulate.*` actions:
//!   * `tabulate.extract`      — file -> spreadsheet (v1 STRUCTURED tier live).
//!   * `tabulate.probe`        — PHI-safe structure probe (no cell values).
//!   * `tabulate.capabilities` — tiers, formats, LLM flag, + HIPAA posture.
//!   * `tabulate.formats`      — accepted input extensions + output formats.
//!
//! Every PHI-path call (`extract` / `probe`) runs behind the `safety` core:
//! it is audit-logged exactly once (S4), processes intermediates only through
//! the encrypted RAII `ScratchGuard` (S2/S3), and has no outbound socket path
//! at all (S1/S6 — the service links no HTTP/TCP client).

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use serde_json::{json, Value};
use wylde_shared::ipc::{register_action_with_meta, unregister_action, Reply};

use crate::config::{self, Config};
use crate::engine::{self, EngineError, Extraction};
use crate::safety::{self, AuditRecord};
use crate::{inference, probe};

const ALL_ACTIONS: [&str; 4] = [
    "tabulate.extract",
    "tabulate.probe",
    "tabulate.capabilities",
    "tabulate.formats",
];

static INSTALLED: AtomicBool = AtomicBool::new(false);

/// Register every `tabulate.*` action. Idempotent.
pub fn install() {
    if INSTALLED.swap(true, Ordering::SeqCst) {
        return;
    }

    register_action_with_meta(
        "tabulate.extract",
        |payload: Value| async move { handle_extract(payload).await },
        "Extract the data in a file into a spreadsheet. Payload: \
         {input_path | (input_b64 + input_name), output_format?: \"xlsx\"|\"csv\", \
         output_path?, mode?: \"auto\"|\"deterministic\"|\"assisted\", options?}. \
         Reply: {output_path, output_format, tier_used, format, tables:[{name,rows,cols}], \
         extra_outputs, warnings, llm_used, needs_validation, audit_id, elapsed_ms}. \
         v1 handles the STRUCTURED tier (csv/tsv/json/ndjson/xml/xlsx/xls/ods); \
         semi/unstructured inputs return `unsupported`.",
        "wylde_tabulate::service",
    );
    register_action_with_meta(
        "tabulate.probe",
        |payload: Value| async move { handle_probe(payload).await },
        "PHI-SAFE structure probe. Payload: {input_path | (input_b64 + input_name)}. \
         Reply (STRUCTURE ONLY — never a cell value): {file_type, mime, tables_detected, \
         tables:[{rows, cols, header_inferred, columns:[{header, type}]}], \
         redaction_warning, audit_id}. The chiropractor runs this locally and reviews \
         the headers (redacting any that are actually patient data) before sharing it.",
        "wylde_tabulate::service",
    );
    register_action_with_meta(
        "tabulate.capabilities",
        |_payload: Value| async move { handle_capabilities() },
        "Declare what this service can do: handling tiers + which input types each \
         covers, output formats, whether the brokered-LLM tier is enabled, and the \
         HIPAA posture flags (network_blocked, at_rest, audit) so the GUI can gate its \
         picker and show the compliance state. Reply: {status, tiers, output_formats, \
         llm_enabled, hipaa}.",
        "wylde_tabulate::service",
    );
    register_action_with_meta(
        "tabulate.formats",
        |_payload: Value| async move { handle_formats() },
        "List accepted input file extensions and producible output formats. \
         Reply: {input_extensions:[...], output_formats:[...]}.",
        "wylde_tabulate::service",
    );

    tracing::info!("wylde-tabulate: registered {} actions", ALL_ACTIONS.len());
}

/// No background workers.
pub fn stop() {}

/// Test-only: clear the registry + install flag.
pub fn reset_for_tests() {
    for n in ALL_ACTIONS {
        unregister_action(n);
    }
    INSTALLED.store(false, Ordering::SeqCst);
}

// ── input resolution ────────────────────────────────────────────────────────

struct ResolvedInput {
    name: String,
    bytes: Vec<u8>,
}

/// Pull the input bytes + a logical name from the payload — either by reading
/// `input_path`, or by decoding `input_b64` (+ `input_name`). Errors map to
/// `bad_request` / `not_found`.
fn resolve_input(payload: &Value) -> Result<ResolvedInput, (String, String)> {
    let path = payload
        .get("input_path")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty());
    if let Some(p) = path {
        let pb = PathBuf::from(p);
        if !pb.exists() {
            return Err(("not_found".into(), format!("input_path does not exist: {p}")));
        }
        let bytes = std::fs::read(&pb)
            .map_err(|e| ("io_error".to_string(), format!("reading {p}: {e}")))?;
        return Ok(ResolvedInput {
            name: p.to_string(),
            bytes,
        });
    }

    let b64 = payload
        .get("input_b64")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty());
    if let Some(b64) = b64 {
        let name = payload
            .get("input_name")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                (
                    "bad_request".to_string(),
                    "input_b64 requires a non-empty input_name (for format detection)".to_string(),
                )
            })?;
        let bytes = B64
            .decode(b64)
            .map_err(|e| ("bad_request".to_string(), format!("input_b64 is not valid base64: {e}")))?;
        return Ok(ResolvedInput {
            name: name.to_string(),
            bytes,
        });
    }

    Err((
        "bad_request".into(),
        "payload must include a non-empty `input_path` or `input_b64`+`input_name`".into(),
    ))
}

fn engine_err_to_pair(e: EngineError) -> (String, String) {
    (e.code().to_string(), e.to_string())
}

// ── tabulate.extract ─────────────────────────────────────────────────────────

async fn handle_extract(payload: Value) -> Reply {
    let dirs = config::dirs();
    let cfg = Config::get();

    let mut rec = AuditRecord {
        action: "tabulate.extract".into(),
        input_ref: "unknown".into(),
        byte_count: 0,
        tier: None,
        llm_used: false,
        output_path: None,
        outcome: "bad_request".into(),
    };

    let result = do_extract(&payload, &dirs, cfg, &mut rec);

    let (reply, outcome) = match result {
        Ok(mut data) => {
            let audit_id = emit_audit(&dirs, &mut rec, "ok");
            if let Some(obj) = data.as_object_mut() {
                obj.insert("audit_id".into(), json!(audit_id));
            }
            (Reply::ok(data), "ok".to_string())
        }
        Err((code, msg)) => {
            emit_audit(&dirs, &mut rec, &code);
            (Reply::err_msg(code.clone(), msg), code)
        }
    };
    let _ = outcome;
    reply
}

/// The synchronous core of `tabulate.extract`. No `await` — v1 makes no IPC
/// calls (the deterministic structured tier is pure compute). Fills `rec` for
/// the audit log along the way.
fn do_extract(
    payload: &Value,
    dirs: &config::Dirs,
    cfg: &Config,
    rec: &mut AuditRecord,
) -> Result<Value, (String, String)> {
    let output_format = payload
        .get("output_format")
        .and_then(Value::as_str)
        .unwrap_or("xlsx");
    if output_format != "xlsx" && output_format != "csv" {
        return Err((
            "bad_request".into(),
            "`output_format` must be \"xlsx\" or \"csv\"".into(),
        ));
    }
    let mode = payload.get("mode").and_then(Value::as_str).unwrap_or("auto");

    // Resolve the input (this is the first point PHI is touched).
    let input = resolve_input(payload)?;
    rec.input_ref = safety::input_ref(&input.name, cfg.audit_hash_paths);
    rec.byte_count = input.bytes.len() as u64;

    // Per-call encrypted scratch. The structured tier writes nothing to it,
    // but it is created (and RAII-deleted on every return path) so the S2/S3
    // boundary is in force and the deferred tiers have a place to spill.
    let _scratch = match safety::ScratchGuard::new(&dirs.scratch_dir) {
        Ok(g) => Some(g),
        Err(e) => {
            tracing::warn!(error = %e, "scratch dir unavailable; continuing in-memory only");
            None
        }
    };

    // The assisted / LLM tier is a stub in v1 (WYLDE_TABULATE_LLM_ENABLED off).
    if mode == "assisted" {
        // Touch the stub so the brokered-only contract stays compiled-in.
        let _ = inference::is_enabled(cfg.llm_enabled);
        return Err((
            "unsupported".into(),
            "mode \"assisted\" requires the brokered-LLM tier, which is a stub in v1 \
             (WYLDE_TABULATE_LLM_ENABLED defaults off); use mode \"auto\"/\"deterministic\" \
             with a structured input"
                .into(),
        ));
    }

    // Deterministic structured extraction.
    let extraction: Extraction =
        engine::extract_structured_bytes(&input.name, &input.bytes).map_err(engine_err_to_pair)?;
    rec.tier = Some(extraction.tier.as_str().to_string());
    rec.llm_used = extraction.llm_used;

    // Resolve the output path.
    let output_path = resolve_output_path(payload, &input.name, output_format, &dirs.output_dir);
    rec.output_path = Some(output_path.display().to_string());

    let write = engine::write_spreadsheet(&extraction, &output_path, output_format)
        .map_err(engine_err_to_pair)?;

    let tables_summary: Vec<Value> = extraction
        .tables
        .iter()
        .map(|t| {
            // rows reported as DATA rows (header excluded), matching probe.
            let rows = t.rows.len().saturating_sub(if t.rows.is_empty() { 0 } else { 1 });
            json!({ "name": t.name, "rows": rows, "cols": t.col_count() })
        })
        .collect();

    Ok(json!({
        "output_path": write.primary.display().to_string(),
        "output_format": output_format,
        "extra_outputs": write.extra.iter().map(|p| p.display().to_string()).collect::<Vec<_>>(),
        "tier_used": extraction.tier.as_str(),
        "format": extraction.format,
        "tables": tables_summary,
        "warnings": extraction.warnings,
        "llm_used": extraction.llm_used,
        // §1.4 — extraction is assistive; the practice must confirm the output.
        "needs_validation": true,
    }))
}

/// Default output path: `<output_dir>/<input-stem>.<ext>` unless the caller
/// passed an explicit `output_path`.
fn resolve_output_path(payload: &Value, input_name: &str, ext: &str, output_dir: &std::path::Path) -> PathBuf {
    if let Some(p) = payload
        .get("output_path")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    {
        return PathBuf::from(p);
    }
    let stem = std::path::Path::new(input_name)
        .file_stem()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_else(|| "output".to_string());
    output_dir.join(format!("{stem}.{ext}"))
}

// ── tabulate.probe ───────────────────────────────────────────────────────────

async fn handle_probe(payload: Value) -> Reply {
    let dirs = config::dirs();
    let cfg = Config::get();

    let mut rec = AuditRecord {
        action: "tabulate.probe".into(),
        input_ref: "unknown".into(),
        byte_count: 0,
        tier: None,
        llm_used: false,
        output_path: None,
        outcome: "bad_request".into(),
    };

    let input = match resolve_input(&payload) {
        Ok(i) => i,
        Err((code, msg)) => {
            emit_audit(&dirs, &mut rec, &code);
            return Reply::err_msg(code, msg);
        }
    };
    rec.input_ref = safety::input_ref(&input.name, cfg.audit_hash_paths);
    rec.byte_count = input.bytes.len() as u64;

    // Scratch guard for parity with the extract path (probe is in-memory).
    let _scratch = safety::ScratchGuard::new(&dirs.scratch_dir).ok();

    let mut out = probe::probe_bytes(&input.name, &input.bytes);
    if let Some(fmt) = out.get("file_type").and_then(Value::as_str) {
        rec.tier = Some(fmt.to_string());
    }
    let audit_id = emit_audit(&dirs, &mut rec, "ok");
    if let Some(obj) = out.as_object_mut() {
        obj.insert("audit_id".into(), json!(audit_id));
    }
    Reply::ok(out)
}

// ── capabilities / formats ────────────────────────────────────────────────────

fn handle_capabilities() -> Reply {
    let cfg = Config::get();
    // Posture is reported honestly; an FDE-required-but-unattested config is
    // surfaced rather than hidden (startup would already have refused).
    let posture = safety::check_at_rest(cfg.require_fde, cfg.fde_attested);
    let (app_level, fde_attested, fde_required, at_rest_detail) = match &posture {
        Ok(p) => (p.app_level_encryption, p.volume_fde_attested, p.fde_required, p.detail.clone()),
        Err(e) => (false, false, cfg.require_fde, e.to_string()),
    };

    Reply::ok(json!({
        "status": "v1",
        "tiers": {
            "structured": {
                "deterministic": true,
                "llm": false,
                "implemented": true,
                "inputs": ["csv", "tsv", "json", "ndjson", "xml", "xlsx", "xls", "ods"],
            },
            "semi_structured": {
                "deterministic": true,
                "llm": "fallback",
                "implemented": false,
                "inputs": ["pdf (text layer)", "docx (embedded tables)"],
            },
            "unstructured": {
                "deterministic": false,
                "llm": true,
                "implemented": false,
                "inputs": ["txt/prose", "pdf (scanned)", "png/jpg (via OCR)"],
            },
        },
        "output_formats": ["xlsx", "csv"],
        "llm_enabled": cfg.llm_enabled,
        "hipaa": {
            // S1/S6: no HTTP/TCP client is linked — there is no outbound socket
            // path at all; the only sanctioned egress is loopback (none used).
            "network_blocked": true,
            "telemetry": "none",
            // S2.
            "at_rest": {
                "app_level_encryption": app_level,
                "volume_fde_attested": fde_attested,
                "fde_required": fde_required,
                "detail": at_rest_detail,
            },
            // S4.
            "audit": true,
            // S1.4.
            "needs_human_validation": true,
        },
        "note": "v1 ships the deterministic STRUCTURED tier. Semi/unstructured tiers are \
                 stubbed; assisted (brokered-LLM) is disabled by default and, if enabled, \
                 routes only through the wylde-ollama pipe — never direct Ollama.",
    }))
}

fn handle_formats() -> Reply {
    Reply::ok(json!({
        // Extensions v1 can actually turn into a spreadsheet:
        "input_extensions": [
            "csv", "tsv", "json", "ndjson", "jsonl", "xml",
            "xlsx", "xlsm", "xls", "ods",
        ],
        // Recognised but deferred (return `unsupported`):
        "deferred_extensions": ["pdf", "docx", "txt", "png", "jpg", "jpeg"],
        "output_formats": ["xlsx", "csv"],
    }))
}

// ── audit emission ────────────────────────────────────────────────────────────

/// Write one audit record (S4); failures are logged and swallowed so auditing
/// can never break a verb. Returns the audit id (empty on failure).
fn emit_audit(dirs: &config::Dirs, rec: &mut AuditRecord, outcome: &str) -> String {
    rec.outcome = outcome.to_string();
    match safety::audit(&dirs.audit_dir, rec) {
        Ok(id) => id,
        Err(e) => {
            tracing::warn!(error = %e, "audit write failed");
            String::new()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::sync::{Mutex as AsyncMutex, MutexGuard};
    use wylde_shared::ipc::{dispatch_action, list_actions};

    /// Serialises service tests: they share the global action registry AND the
    /// `WYLDE_TABULATE_DATA_DIR` env (so handler dir resolution is isolated).
    async fn registry_guard() -> MutexGuard<'static, ()> {
        static LOCK: AsyncMutex<()> = AsyncMutex::const_new(());
        LOCK.lock().await
    }

    /// Point the handlers at a fresh temp data dir for the duration of a test.
    struct DataDir {
        _td: tempfile::TempDir,
        prev: Option<std::ffi::OsString>,
    }
    impl DataDir {
        fn new() -> Self {
            let td = tempfile::TempDir::new().unwrap();
            let prev = std::env::var_os("WYLDE_TABULATE_DATA_DIR");
            std::env::set_var("WYLDE_TABULATE_DATA_DIR", td.path());
            Self { _td: td, prev }
        }
    }
    impl Drop for DataDir {
        fn drop(&mut self) {
            match self.prev.take() {
                Some(v) => std::env::set_var("WYLDE_TABULATE_DATA_DIR", v),
                None => std::env::remove_var("WYLDE_TABULATE_DATA_DIR"),
            }
        }
    }

    #[tokio::test]
    async fn install_registers_all_actions() {
        let _g = registry_guard().await;
        reset_for_tests();
        install();
        let actions = list_actions();
        for n in ALL_ACTIONS {
            assert!(actions.contains(&n.to_string()), "missing {n}");
        }
        reset_for_tests();
    }

    #[tokio::test]
    async fn extract_without_input_is_bad_request() {
        let _g = registry_guard().await;
        let _d = DataDir::new();
        reset_for_tests();
        install();
        let reply = dispatch_action(json!({
            "action": "tabulate.extract",
            "payload": {},
        }))
        .await;
        assert!(!reply.ok);
        assert_eq!(reply.error.unwrap().code, "bad_request");
        reset_for_tests();
    }

    #[tokio::test]
    async fn extract_csv_inline_produces_xlsx() {
        let _g = registry_guard().await;
        let _d = DataDir::new();
        reset_for_tests();
        install();
        let csv = b"Patient,DOB\nJANE DOE,2000-01-01\n";
        let payload = json!({
            "input_b64": B64.encode(csv),
            "input_name": "intake.csv",
            "output_format": "xlsx",
        });
        let reply = dispatch_action(json!({ "action": "tabulate.extract", "payload": payload })).await;
        assert!(reply.ok, "expected ok, got {:?}", reply.error);
        assert_eq!(reply.data["tier_used"], "structured");
        assert_eq!(reply.data["needs_validation"], true);
        assert_eq!(reply.data["llm_used"], false);
        assert!(reply.data["audit_id"].as_str().is_some());
        let out = reply.data["output_path"].as_str().unwrap();
        assert!(std::path::Path::new(out).exists(), "xlsx must be written");
    }

    #[tokio::test]
    async fn extract_pdf_is_unsupported_not_crash() {
        let _g = registry_guard().await;
        let _d = DataDir::new();
        reset_for_tests();
        install();
        let payload = json!({
            "input_b64": B64.encode(b"%PDF-1.7 fake"),
            "input_name": "scan.pdf",
        });
        let reply = dispatch_action(json!({ "action": "tabulate.extract", "payload": payload })).await;
        assert!(!reply.ok);
        assert_eq!(reply.error.unwrap().code, "unsupported");
        reset_for_tests();
    }

    #[tokio::test]
    async fn assisted_mode_is_unsupported_in_v1() {
        let _g = registry_guard().await;
        let _d = DataDir::new();
        reset_for_tests();
        install();
        let payload = json!({
            "input_b64": B64.encode(b"some prose"),
            "input_name": "note.txt",
            "mode": "assisted",
        });
        let reply = dispatch_action(json!({ "action": "tabulate.extract", "payload": payload })).await;
        assert!(!reply.ok);
        assert_eq!(reply.error.unwrap().code, "unsupported");
        reset_for_tests();
    }

    #[tokio::test]
    async fn probe_reports_structure_with_audit_id() {
        let _g = registry_guard().await;
        let _d = DataDir::new();
        reset_for_tests();
        install();
        let csv = b"Patient,DOB\nJANE DOE,2000-01-01\n";
        let payload = json!({ "input_b64": B64.encode(csv), "input_name": "intake.csv" });
        let reply = dispatch_action(json!({ "action": "tabulate.probe", "payload": payload })).await;
        assert!(reply.ok);
        assert_eq!(reply.data["file_type"], "csv");
        assert_eq!(reply.data["tables_detected"], 1);
        assert!(reply.data["audit_id"].as_str().is_some());
        assert!(reply.data["redaction_warning"].as_str().unwrap().contains("REDACT"));
        reset_for_tests();
    }

    #[tokio::test]
    async fn capabilities_reports_v1_and_posture() {
        let _g = registry_guard().await;
        reset_for_tests();
        install();
        let reply = dispatch_action(json!({ "action": "tabulate.capabilities", "payload": null })).await;
        assert!(reply.ok);
        assert_eq!(reply.data["status"], "v1");
        assert_eq!(reply.data["tiers"]["structured"]["implemented"], true);
        assert_eq!(reply.data["tiers"]["semi_structured"]["implemented"], false);
        assert_eq!(reply.data["hipaa"]["network_blocked"], true);
        assert_eq!(reply.data["hipaa"]["audit"], true);
        reset_for_tests();
    }

    #[tokio::test]
    async fn bad_output_format_rejected() {
        let _g = registry_guard().await;
        let _d = DataDir::new();
        reset_for_tests();
        install();
        let reply = dispatch_action(json!({
            "action": "tabulate.extract",
            "payload": { "input_b64": B64.encode(b"a,b\n1,2\n"), "input_name": "x.csv", "output_format": "pdf" },
        }))
        .await;
        assert!(!reply.ok);
        assert_eq!(reply.error.unwrap().code, "bad_request");
        reset_for_tests();
    }
}
