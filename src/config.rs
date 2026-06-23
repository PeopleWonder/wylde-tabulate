//! Env-driven configuration, read once and cached.
//!
//! The output directory is **env-driven** (`WYLDE_TABULATE_DATA_DIR`,
//! injected by the lifecycle daemon from Core-owned `service_paths.json`)
//! rather than a hardcoded in-tree path — USER DATA never lives inside the
//! service folder. With no daemon (standalone run / tests) it falls back to
//! `$WYLDE_ROOT/data/tabulate`, then `./data/tabulate`.

use std::path::PathBuf;
use std::sync::OnceLock;
use std::time::Duration;

#[derive(Debug, Clone)]
pub struct Config {
    /// Where produced spreadsheets land when the caller does not pass an
    /// explicit `output_path`. Also the scratch root for intermediate work
    /// (e.g. OCR temp files). `WYLDE_TABULATE_DATA_DIR`, else defaults.
    pub output_dir: PathBuf,

    /// Whether the LLM-assisted (unstructured) tier may be used at all.
    /// `WYLDE_TABULATE_LLM_ENABLED`, default `true`. Even when enabled, the
    /// assisted path is only taken for inputs the deterministic tiers can't
    /// handle, and ALWAYS through the `wylde-ollama` broker pipe — never a
    /// direct Ollama HTTP call. See `inference.rs`.
    pub llm_enabled: bool,

    /// Model name handed to `ollama.chat` for assisted structuring.
    /// `WYLDE_TABULATE_LLM_MODEL`. `None` => let the broker/harness pick the
    /// effective model (the broker reuses whatever is resident).
    pub llm_model: Option<String>,

    /// Deadline for a single `tabulate.extract` call. Big files + an LLM
    /// structuring pass can be slow, so this is generous.
    /// `WYLDE_TABULATE_EXTRACT_TIMEOUT_S`, default 300s.
    pub extract_timeout: Duration,
}

impl Config {
    fn load() -> Self {
        Self {
            output_dir: resolve_output_dir(),
            llm_enabled: env_bool("WYLDE_TABULATE_LLM_ENABLED", true),
            llm_model: std::env::var("WYLDE_TABULATE_LLM_MODEL")
                .ok()
                .filter(|s| !s.is_empty()),
            extract_timeout: Duration::from_secs(env_parse(
                "WYLDE_TABULATE_EXTRACT_TIMEOUT_S",
                300,
            )),
        }
    }

    pub fn get() -> &'static Self {
        static CFG: OnceLock<Config> = OnceLock::new();
        CFG.get_or_init(Self::load)
    }
}

/// `WYLDE_TABULATE_DATA_DIR` (daemon-injected) -> else `$WYLDE_ROOT/data/tabulate`
/// -> else `./data/tabulate`.
fn resolve_output_dir() -> PathBuf {
    if let Some(dir) = std::env::var_os("WYLDE_TABULATE_DATA_DIR") {
        let p = PathBuf::from(dir);
        if !p.as_os_str().is_empty() {
            return p;
        }
    }
    let root = std::env::var_os("WYLDE_ROOT")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."));
    root.join("data").join("tabulate")
}

fn env_parse<T: std::str::FromStr>(name: &str, default: T) -> T {
    std::env::var(name)
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(default)
}

fn env_bool(name: &str, default: bool) -> bool {
    match std::env::var(name) {
        Ok(s) => matches!(s.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes" | "on"),
        Err(_) => default,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_are_sane() {
        let cfg = Config::load();
        assert!(cfg.output_dir.ends_with("tabulate"));
        assert!(cfg.extract_timeout.as_secs() > 0);
    }
}
