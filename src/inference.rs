//! Brokered LLM access for the unstructured tier.
//!
//! ┌─────────────────────────────────────────────────────────────────────┐
//! │ DIRECTIVE: inference is reached through the BROKER, never direct.    │
//! │ This module MUST call the `wylde-ollama` service pipe                │
//! │   ipc::call_action("wylde-ollama", "ollama.chat", { .. })           │
//! │ and MUST NOT POST to http://127.0.0.1:11434 (raw Ollama).           │
//! │ `ollama.chat` acquires a VRAM-broker lease and reuses the already-  │
//! │ loaded, keep-alive'd model; passing a `model` swaps within the      │
//! │ window. This is the documented, brokered, loaded-model-tapping path │
//! │ (outputs/extension-inference-path.md). A Service reaches it by      │
//! │ calling the owning service's pipe directly — the same precedent the │
//! │ harness uses for chat/embed and WyldeStudy uses for gateway egress. │
//! └─────────────────────────────────────────────────────────────────────┘
//!
//! STUB: the structuring call is not built yet — it is gated behind the v1
//! "deterministic-only vs LLM-assisted" decision (scope §6 OQ-2).

use crate::engine::{NotImplemented, Table, Tier};

/// Ask the brokered LLM to turn a blob of (OCR'd or prose) text into one or
/// more tables. `model: None` => let the broker reuse the resident model.
///
/// Real impl (when in scope):
/// ```ignore
/// let body = json!({
///     "model": model.unwrap_or(/* effective */),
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
) -> Result<Vec<Table>, NotImplemented> {
    // TODO(scope): call wylde-ollama `ollama.chat` with format:"json"; parse
    // rows. NEVER reqwest to :11434. See module header + scope §3.C / §6.
    Err(NotImplemented {
        tier: Tier::Unstructured,
        detail: "brokered-LLM structuring (wylde-ollama ollama.chat) not built — see scope §3.C"
            .into(),
    })
}
