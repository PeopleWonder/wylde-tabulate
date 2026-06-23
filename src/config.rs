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
    /// explicit `output_path`. `WYLDE_TABULATE_DATA_DIR`, else defaults.
    /// **Must sit on a BitLocker volume in production (S2).**
    pub output_dir: PathBuf,

    /// Scratch root for any on-disk intermediates (encrypted + RAII-deleted by
    /// `safety::ScratchGuard`). `WYLDE_TABULATE_SCRATCH_DIR`, else
    /// `<output_dir>/.scratch`. Also must sit on the encrypted volume (S2).
    pub scratch_dir: PathBuf,

    /// Where the append-only PHI-path audit log lives (S4).
    /// `<output_dir>/audit`.
    pub audit_dir: PathBuf,

    /// Whether the LLM-assisted (unstructured) tier may be used at all.
    /// `WYLDE_TABULATE_LLM_ENABLED`, **default `false` in v1** (the assisted
    /// tier is a stub; deterministic structured parsers are the whole engine).
    /// Even if enabled, the assisted path goes ONLY through the `wylde-ollama`
    /// broker pipe — never a direct Ollama HTTP call. See `inference.rs`.
    pub llm_enabled: bool,

    /// Model name handed to `ollama.chat` for assisted structuring (unused in
    /// v1). `WYLDE_TABULATE_LLM_MODEL`.
    pub llm_model: Option<String>,

    /// Hash input paths in the audit log instead of recording them verbatim
    /// (the filename itself can be sensitive — S4). `WYLDE_TABULATE_AUDIT_HASH_PATHS`,
    /// default `false`.
    pub audit_hash_paths: bool,

    /// Hard-require full-disk-encryption attestation at startup (S2). When
    /// true, the service refuses to run unless `WYLDE_TABULATE_FDE_CONFIRMED`
    /// is set (the operator confirms BitLocker during client handoff, §1.6).
    /// `WYLDE_TABULATE_REQUIRE_FDE`, default `false` (warn-only).
    pub require_fde: bool,

    /// Operator attestation that the data/scratch volume is full-disk
    /// encrypted. `WYLDE_TABULATE_FDE_CONFIRMED`, default `false`.
    pub fde_attested: bool,

    /// Deadline for a single `tabulate.extract` call.
    /// `WYLDE_TABULATE_EXTRACT_TIMEOUT_S`, default 300s.
    pub extract_timeout: Duration,
}

impl Config {
    fn load() -> Self {
        let output_dir = resolve_output_dir();
        let scratch_dir = std::env::var_os("WYLDE_TABULATE_SCRATCH_DIR")
            .map(PathBuf::from)
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| output_dir.join(".scratch"));
        let audit_dir = output_dir.join("audit");
        Self {
            output_dir,
            scratch_dir,
            audit_dir,
            // v1: deterministic structured tier only; LLM tier is a stub.
            llm_enabled: env_bool("WYLDE_TABULATE_LLM_ENABLED", false),
            llm_model: std::env::var("WYLDE_TABULATE_LLM_MODEL")
                .ok()
                .filter(|s| !s.is_empty()),
            audit_hash_paths: env_bool("WYLDE_TABULATE_AUDIT_HASH_PATHS", false),
            require_fde: env_bool("WYLDE_TABULATE_REQUIRE_FDE", false),
            fde_attested: env_bool("WYLDE_TABULATE_FDE_CONFIRMED", false),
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

/// The set of working directories, resolved **fresh from the environment** on
/// every call. Handlers use this (rather than the cached [`Config`] singleton)
/// so a test can point them at a temp dir without fighting the `OnceLock`.
#[derive(Debug, Clone)]
pub struct Dirs {
    pub output_dir: PathBuf,
    pub scratch_dir: PathBuf,
    pub audit_dir: PathBuf,
}

/// Resolve [`Dirs`] from the current environment.
pub fn dirs() -> Dirs {
    let output_dir = resolve_output_dir();
    let scratch_dir = std::env::var_os("WYLDE_TABULATE_SCRATCH_DIR")
        .map(PathBuf::from)
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| output_dir.join(".scratch"));
    let audit_dir = output_dir.join("audit");
    Dirs {
        output_dir,
        scratch_dir,
        audit_dir,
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
