//! Action-verb surface on `\\.\pipe\wylde-tabulate`.
//!
//! Three `tabulate.*` actions. Same registration shape as `wylde-images`'s
//! `service::install`. `tabulate.extract` is the primary verb (file ->
//! spreadsheet); it is **wired but stubbed** — payload validation and tier
//! dispatch are real, the per-tier extractors return `not_implemented`
//! (`engine`). `tabulate.capabilities` / `tabulate.formats` answer for real
//! so the GUI can gate its file picker even before the engine ships.

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};

use serde_json::{json, Value};
use wylde_shared::ipc::{register_action_with_meta, unregister_action, IpcError, Reply};

use crate::config::Config;
use crate::engine::{self, NotImplemented};

const ALL_ACTIONS: [&str; 3] = [
    "tabulate.extract",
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
         Reply: {output_path, output_format, tier_used, tables:[{name,rows,cols}], \
         warnings, llm_used}. SCAFFOLD: returns not_implemented until the engine ships.",
        "wylde_tabulate::service",
    );
    register_action_with_meta(
        "tabulate.capabilities",
        |_payload: Value| async move { handle_capabilities() },
        "Declare what this service can do: the handling tiers, which input \
         types each tier covers, supported output formats, and whether the \
         brokered-LLM (assisted) tier is enabled. Lets the GUI gate its file \
         picker. Reply: {status, tiers:{...}, output_formats, llm_enabled}.",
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

/// Map the engine's typed `NotImplemented` onto an IPC reply that still
/// echoes the contract the real verb will honour (tier it would have used).
fn not_impl_reply(ni: NotImplemented) -> Reply {
    let mut err = IpcError::new("not_implemented", ni.detail);
    err.details = Some(json!({ "tier": ni.tier }));
    Reply::err(err)
}

async fn handle_extract(payload: Value) -> Reply {
    // Real payload validation — exercises the contract even while stubbed.
    let has_path = payload
        .get("input_path")
        .and_then(Value::as_str)
        .map(|s| !s.is_empty())
        .unwrap_or(false);
    let has_inline = payload
        .get("input_b64")
        .and_then(Value::as_str)
        .map(|s| !s.is_empty())
        .unwrap_or(false);
    if !has_path && !has_inline {
        return Reply::err_msg(
            "bad_request",
            "payload must include a non-empty `input_path` or `input_b64`+`input_name`",
        );
    }

    let output_format = payload
        .get("output_format")
        .and_then(Value::as_str)
        .unwrap_or("xlsx");
    if output_format != "xlsx" && output_format != "csv" {
        return Reply::err_msg(
            "bad_request",
            "`output_format` must be \"xlsx\" or \"csv\"",
        );
    }

    // Tier dispatch is wired; the extractors are stubs. Once the engine is
    // built this becomes: detect_tier -> extract_* -> write_spreadsheet ->
    // Reply::ok({output_path, tier_used, tables, ...}). For the scaffold,
    // surface a precise not_implemented for the tier we *would* have run.
    let input_path = payload
        .get("input_path")
        .and_then(Value::as_str)
        .map(PathBuf::from);

    let stub = match input_path.as_deref().and_then(engine::detect_tier) {
        Some(engine::Tier::Structured) => engine::extract_structured(input_path.as_deref().unwrap()),
        Some(engine::Tier::SemiStructured) => {
            engine::extract_semi_structured(input_path.as_deref().unwrap())
        }
        Some(engine::Tier::Unstructured) => {
            engine::extract_unstructured(input_path.as_deref().unwrap())
        }
        None => Err(NotImplemented {
            tier: engine::Tier::Structured,
            detail: "extraction engine not built — input scope undecided; see \
                     outputs/wylde-tabulate-service-scope.md"
                .into(),
        }),
    };

    match stub {
        Ok(_extraction) => {
            // Unreachable until the engine ships; kept so the success path is
            // typed and ready.
            Reply::err_msg("not_implemented", "engine returned but writer is stubbed")
        }
        Err(ni) => not_impl_reply(ni),
    }
}

fn handle_capabilities() -> Reply {
    let cfg = Config::get();
    Reply::ok(json!({
        "status": "scaffold",
        "tiers": {
            "structured": {
                "deterministic": true,
                "llm": false,
                "inputs": ["csv", "tsv", "json", "ndjson", "xml", "xlsx", "xls", "ods"],
            },
            "semi_structured": {
                "deterministic": true,
                "llm": "fallback",
                "inputs": ["pdf (text layer)", "docx (embedded tables)"],
            },
            "unstructured": {
                "deterministic": false,
                "llm": true,
                "inputs": ["txt/prose", "pdf (scanned)", "png/jpg (via OCR)"],
            },
        },
        "output_formats": ["xlsx", "csv"],
        "llm_enabled": cfg.llm_enabled,
        "note": "Declared intent. Every tier is stubbed in this scaffold; \
                 tabulate.extract returns not_implemented.",
    }))
}

fn handle_formats() -> Reply {
    Reply::ok(json!({
        "input_extensions": [
            "csv", "tsv", "json", "ndjson", "xml",
            "xlsx", "xls", "ods", "pdf", "docx",
            "txt", "png", "jpg", "jpeg",
        ],
        "output_formats": ["xlsx", "csv"],
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::sync::{Mutex as AsyncMutex, MutexGuard};
    use wylde_shared::ipc::{dispatch_action, list_actions};

    async fn registry_guard() -> MutexGuard<'static, ()> {
        static LOCK: AsyncMutex<()> = AsyncMutex::const_new(());
        LOCK.lock().await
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
    async fn install_is_idempotent() {
        let _g = registry_guard().await;
        reset_for_tests();
        install();
        install();
        reset_for_tests();
    }

    #[tokio::test]
    async fn extract_without_input_is_bad_request() {
        let _g = registry_guard().await;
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
    async fn extract_with_input_is_not_implemented() {
        let _g = registry_guard().await;
        reset_for_tests();
        install();
        let reply = dispatch_action(json!({
            "action": "tabulate.extract",
            "payload": { "input_path": "C:/tmp/example.csv" },
        }))
        .await;
        assert!(!reply.ok);
        assert_eq!(reply.error.unwrap().code, "not_implemented");
        reset_for_tests();
    }

    #[tokio::test]
    async fn capabilities_reports_scaffold() {
        let _g = registry_guard().await;
        reset_for_tests();
        install();
        let reply = dispatch_action(json!({
            "action": "tabulate.capabilities",
            "payload": null,
        }))
        .await;
        assert!(reply.ok);
        assert_eq!(reply.data["status"], "scaffold");
        assert!(reply.data["output_formats"].is_array());
        reset_for_tests();
    }

    #[tokio::test]
    async fn bad_output_format_rejected() {
        let _g = registry_guard().await;
        reset_for_tests();
        install();
        let reply = dispatch_action(json!({
            "action": "tabulate.extract",
            "payload": { "input_path": "C:/tmp/x.csv", "output_format": "pdf" },
        }))
        .await;
        assert!(!reply.ok);
        assert_eq!(reply.error.unwrap().code, "bad_request");
        reset_for_tests();
    }
}
