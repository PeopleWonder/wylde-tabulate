//! Brokered LLM access for the (deferred) unstructured tier.
//!
//! ┌─────────────────────────────────────────────────────────────────────┐
//! │ DIRECTIVE: inference is reached through the BROKER, never direct.    │
//! │ This module MUST call the `wylde-ollama` service pipe                │
//! │   ipc::call_action("wylde-ollama", "ollama.chat", { .. })           │
//! │ and MUST NOT POST to the raw local Ollama HTTP port.                 │
//! │ It MUST NOT open any socket — the service deliberately links NO      │
//! │ HTTP/TCP client crate, so a direct call is impossible to write       │
//! │ (this absence is itself the S1/S6 guarantee, checked by a test that  │
//! │ scans this source for any client API or the raw Ollama port).       │
//! └─────────────────────────────────────────────────────────────────────┘
//!
//! STATUS: STUB. v1 ships the deterministic structured tier only. The
//! assisted tier is disabled by default (`WYLDE_TABULATE_LLM_ENABLED=false`)
//! and not built — `structure_to_tables` returns `unsupported`. When it is
//! built it will go ONLY through the broker pipe below.

use crate::engine::{EngineError, Table};

/// Whether the assisted tier is permitted to run at all. Mirrors
/// `Config::llm_enabled`; kept here so the gate lives next to the brokered
/// call it guards. In v1 this is `false` and the path is never taken.
pub fn is_enabled(llm_enabled: bool) -> bool {
    llm_enabled
}

/// Ask the brokered LLM to turn a blob of (OCR'd or prose) text into one or
/// more tables. `model: None` => let the broker reuse the resident model.
///
/// Real impl (when in scope) — note it is a **pipe** call, not a socket:
/// ```ignore
/// let body = json!({
///     "model": model,
///     "stream": false,
///     "format": "json",                 // force structured output
///     "keep_alive": "24h",              // tap / keep the resident model
///     "messages": [
///         {"role": "system", "content": "Extract every table as JSON rows."},
///         {"role": "user",   "content": text},
///     ],
/// });
/// let reply = wylde_shared::ipc::call_action("wylde-ollama", "ollama.chat", body).await?;
/// // parse reply["message"]["content"] (JSON) into Vec<Table>
/// ```
pub async fn structure_to_tables(
    _text: &str,
    _model: Option<&str>,
) -> Result<Vec<Table>, EngineError> {
    // NEVER an outbound socket to the raw Ollama port — broker pipe only.
    // See module header + scope §3.C / §6.
    Err(EngineError::Unsupported(
        "brokered-LLM structuring (wylde-ollama ollama.chat) is a stub in v1".into(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn stub_is_unsupported() {
        let err = structure_to_tables("anything", None).await.unwrap_err();
        assert_eq!(err.code(), "unsupported");
    }

    #[test]
    fn gate_reflects_config() {
        assert!(!is_enabled(false));
        assert!(is_enabled(true));
    }
}
