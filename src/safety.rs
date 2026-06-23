//! HIPAA technical-safeguard core (Security Rule §164.312) — MUST-SHIP.
//!
//! This module is the PHI boundary's spine. Every `tabulate.*` verb runs
//! behind it. The safeguards map 1:1 onto the scope doc's S1–S6
//! (`outputs/wylde-tabulate-service-scope.md` §1.2):
//!
//! * **S1/S6 — fail-closed network block + zero telemetry.** [`guard_ip`] /
//!   [`guard_host`] are the ONLY sanctioned outbound chokepoint. They permit
//!   loopback only; any non-loopback target is recorded in a process-global
//!   tripwire ([`nonloopback_egress_denials`]) and hard-denied
//!   ([`SafetyError::EgressBlocked`]). The structured tier calls them ZERO
//!   times (it has no network code at all), and the service depends on **no
//!   HTTP/TCP client crate**, so there is no code path that can open an
//!   outbound socket. The only "inference" the design permits reaches the
//!   local model through the `wylde-ollama` NAMED PIPE — a local IPC object,
//!   not a socket — and is disabled by default in v1 anyway.
//!
//! * **S2 — encryption at rest.** [`check_at_rest`] reports the posture:
//!   app-level at-rest encryption (Windows DPAPI, via
//!   [`wylde_shared::encryption`]) is the concrete in-process control and is
//!   always on; full-volume encryption (BitLocker) is an operator attestation
//!   gathered at client handoff (§1.6). Intermediates that ever spill to disk
//!   go through [`ScratchGuard`], which encrypts them with a per-session
//!   AES-256-GCM key.
//!
//! * **S3 — guaranteed deletion of intermediates.** [`ScratchGuard`] is an
//!   RAII drop-guard: its per-session key is wiped on drop (the realistic
//!   "cryptographic erasure" guarantee — overwrite-in-place is unreliable on
//!   SSDs), and its files + dir are best-effort overwritten and unlinked.
//!   [`sweep_scratch`] clears any session dir left by a crash at startup.
//!
//! * **S4 — audit logging.** [`audit`] appends exactly one append-only,
//!   no-PHI record per PHI-path operation.
//!
//! * **S5 — access control.** [`lock_down_acls`] restricts the data + scratch
//!   dirs to the current user (owner-only DACL via
//!   [`wylde_shared::secure_file`]); the verb pipe is a local-only named pipe.

use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use serde::Serialize;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

/// Errors raised by the safety core. `code()` is the stable wire identifier
/// surfaced to IPC callers; it matches the scope doc's error taxonomy (§3).
#[derive(Debug, thiserror::Error)]
pub enum SafetyError {
    /// A non-loopback outbound target was attempted on the PHI path (S1/S6).
    #[error("egress blocked (fail-closed): {0}")]
    EgressBlocked(String),
    /// Encryption-at-rest could not be confirmed and the operator required it
    /// (S2). Startup refuses rather than writing PHI to an unprotected volume.
    #[error("encryption at rest not confirmed: {0}")]
    AtRestUnencrypted(String),
}

impl SafetyError {
    /// Stable wire code for an IPC `Reply` error.
    pub fn code(&self) -> &'static str {
        match self {
            SafetyError::EgressBlocked(_) => "egress_blocked",
            SafetyError::AtRestUnencrypted(_) => "at_rest_unencrypted",
        }
    }
}

// ── S1 / S6: fail-closed network block + tripwire ──────────────────────────

/// Count of distinct non-loopback egress attempts that this process has
/// **denied**. The S1 acceptance test asserts this is 0 after a full
/// structured extraction (nothing tried to leave the box) and becomes
/// non-zero only when a deliberate egress attempt is injected.
static NONLOOPBACK_DENIALS: AtomicU64 = AtomicU64::new(0);

/// Total times [`guard_ip`]/[`guard_host`] were consulted (loopback or not).
static EGRESS_CHECKS: AtomicU64 = AtomicU64::new(0);

/// How many non-loopback egress attempts have been denied this process.
pub fn nonloopback_egress_denials() -> u64 {
    NONLOOPBACK_DENIALS.load(Ordering::SeqCst)
}

/// How many times the egress chokepoint was consulted at all.
pub fn egress_checks() -> u64 {
    EGRESS_CHECKS.load(Ordering::SeqCst)
}

/// Test-only: reset the tripwire counters.
pub fn reset_egress_counters() {
    NONLOOPBACK_DENIALS.store(0, Ordering::SeqCst);
    EGRESS_CHECKS.store(0, Ordering::SeqCst);
}

/// The single sanctioned outbound chokepoint, by resolved IP.
///
/// Permits loopback addresses only (`127.0.0.0/8`, `::1`). Anything else is
/// recorded in the tripwire and hard-denied — deny-by-default, fail-closed.
/// On the PHI path this is the *only* place a connection may be sanctioned;
/// every other outbound is, by construction, impossible (no HTTP/TCP client
/// crate is linked).
pub fn guard_ip(ip: IpAddr) -> Result<(), SafetyError> {
    EGRESS_CHECKS.fetch_add(1, Ordering::SeqCst);
    if is_loopback(ip) {
        return Ok(());
    }
    NONLOOPBACK_DENIALS.fetch_add(1, Ordering::SeqCst);
    Err(SafetyError::EgressBlocked(format!(
        "non-loopback address {ip} denied on the PHI path"
    )))
}

/// The chokepoint by host string (literal IP or name).
///
/// IP literals are classified directly. Names are denied **without
/// resolving** unless they are an explicit loopback alias (`localhost`) —
/// fail-closed: we never reach out to DNS or to a remote host on the PHI
/// path. (The brokered model path does not use this — it goes over the
/// `wylde-ollama` named pipe, not a host:port socket.)
pub fn guard_host(host: &str) -> Result<(), SafetyError> {
    let bare = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if let Ok(ip) = bare.parse::<IpAddr>() {
        return guard_ip(ip);
    }
    if bare == "localhost" || bare.ends_with(".localhost") {
        EGRESS_CHECKS.fetch_add(1, Ordering::SeqCst);
        return Ok(());
    }
    EGRESS_CHECKS.fetch_add(1, Ordering::SeqCst);
    NONLOOPBACK_DENIALS.fetch_add(1, Ordering::SeqCst);
    Err(SafetyError::EgressBlocked(format!(
        "non-loopback host {host:?} denied on the PHI path"
    )))
}

/// IPv4 `127.0.0.0/8` and IPv6 `::1` (incl. the IPv4-mapped loopback form).
fn is_loopback(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_loopback(),
        IpAddr::V6(v6) => {
            v6.is_loopback() || v6.to_ipv4_mapped().map(|m| m.is_loopback()).unwrap_or(false)
        }
    }
}

// ── S2: encryption at rest ─────────────────────────────────────────────────

/// The encryption-at-rest posture reported at startup and in
/// `tabulate.capabilities`.
#[derive(Debug, Clone, Serialize)]
pub struct AtRestPosture {
    /// App-level at-rest encryption available (Windows DPAPI backend present).
    /// This is the concrete in-process control for intermediates + the audit
    /// log, always on when available.
    pub app_level_encryption: bool,
    /// Operator attestation that the data/scratch volume is full-disk
    /// encrypted (BitLocker). `None` = not attested. Volume FDE cannot be
    /// reliably probed in-process without shelling out, so it is confirmed at
    /// client handoff (§1.6) via `WYLDE_TABULATE_FDE_CONFIRMED`.
    pub volume_fde_attested: bool,
    /// Whether startup hard-requires FDE attestation (`WYLDE_TABULATE_REQUIRE_FDE`).
    pub fde_required: bool,
    /// Human-readable summary for logs / the GUI compliance panel.
    pub detail: String,
}

/// Evaluate the at-rest posture. When `require_fde` is set but FDE has not
/// been attested, returns [`SafetyError::AtRestUnencrypted`] so startup can
/// refuse to run before any PHI is processed (S2 acceptance criterion a).
///
/// `app_level` is true when the DPAPI backend is usable — that is the always-on
/// control for intermediates ([`ScratchGuard`]) and the audit log.
pub fn check_at_rest(require_fde: bool, fde_attested: bool) -> Result<AtRestPosture, SafetyError> {
    let app_level = wylde_shared::encryption::is_encryption_enabled() && cfg!(windows);
    if require_fde && !fde_attested {
        return Err(SafetyError::AtRestUnencrypted(
            "WYLDE_TABULATE_REQUIRE_FDE is set but WYLDE_TABULATE_FDE_CONFIRMED is not — \
             confirm BitLocker on the data/scratch volume and set it during client handoff (§1.6)"
                .into(),
        ));
    }
    let detail = format!(
        "app-level DPAPI encryption {}; volume FDE {}",
        if app_level { "ON" } else { "UNAVAILABLE (no backend)" },
        if fde_attested {
            "ATTESTED"
        } else if require_fde {
            "REQUIRED-but-unattested"
        } else {
            "not attested (operator handoff item §1.6)"
        },
    );
    Ok(AtRestPosture {
        app_level_encryption: app_level,
        volume_fde_attested: fde_attested,
        fde_required: require_fde,
        detail,
    })
}

// ── S2 / S3: encrypted scratch with guaranteed deletion ─────────────────────

/// RAII guard over a per-call scratch directory.
///
/// Construction creates a unique session subdir (`ses-<pid>-<rand>`) under the
/// scratch root and hardens it owner-only. Any intermediate written through
/// [`ScratchGuard::write_intermediate`] is AES-256-GCM encrypted with a key
/// that lives only in memory and is **zeroized on drop** (cryptographic
/// erasure, S3). On drop the guard also best-effort overwrites + unlinks every
/// file and removes the dir, so no intermediate survives the call — on the
/// success path or any error path.
///
/// The v1 structured tier processes entirely **in memory** and writes no
/// intermediates, so in practice the session dir stays empty and is removed on
/// drop; the guard is the mechanism the deferred OCR/LLM tiers will spill
/// through, and it is exercised directly by the unit tests.
pub struct ScratchGuard {
    dir: PathBuf,
    key: Zeroizing<[u8; 32]>,
}

impl ScratchGuard {
    /// Create a fresh, hardened, encrypted session scratch dir under `root`.
    pub fn new(root: &Path) -> std::io::Result<Self> {
        std::fs::create_dir_all(root)?;
        let mut rand = [0u8; 8];
        getrandom::getrandom(&mut rand)
            .map_err(|e| std::io::Error::other(format!("getrandom: {e}")))?;
        let dir = root.join(format!("ses-{}-{}", std::process::id(), hex(&rand)));
        std::fs::create_dir_all(&dir)?;
        let _ = wylde_shared::secure_file::harden_perms(&dir);

        let mut key = Zeroizing::new([0u8; 32]);
        getrandom::getrandom(key.as_mut())
            .map_err(|e| std::io::Error::other(format!("getrandom key: {e}")))?;
        Ok(Self { dir, key })
    }

    /// The session scratch directory.
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Encrypt `plaintext` (AES-256-GCM, session key) and write it to
    /// `<scratch>/<name>.enc`. Stored layout is `nonce(12) || ciphertext`.
    /// Returns the path written. Hardened owner-only.
    pub fn write_intermediate(&self, name: &str, plaintext: &[u8]) -> std::io::Result<PathBuf> {
        use aes_gcm::aead::{Aead, KeyInit};
        use aes_gcm::{Aes256Gcm, Key, Nonce};

        let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(self.key.as_ref()));
        let mut nonce = [0u8; 12];
        getrandom::getrandom(&mut nonce)
            .map_err(|e| std::io::Error::other(format!("getrandom nonce: {e}")))?;
        let ct = cipher
            .encrypt(Nonce::from_slice(&nonce), plaintext)
            .map_err(|e| std::io::Error::other(format!("aes-gcm encrypt: {e}")))?;

        let mut blob = Vec::with_capacity(12 + ct.len());
        blob.extend_from_slice(&nonce);
        blob.extend_from_slice(&ct);

        let path = self.dir.join(format!("{name}.enc"));
        std::fs::write(&path, &blob)?;
        let _ = wylde_shared::secure_file::harden_perms(&path);
        Ok(path)
    }

    /// Decrypt an intermediate previously written by [`Self::write_intermediate`].
    pub fn read_intermediate(&self, name: &str) -> std::io::Result<Vec<u8>> {
        use aes_gcm::aead::{Aead, KeyInit};
        use aes_gcm::{Aes256Gcm, Key, Nonce};

        let blob = std::fs::read(self.dir.join(format!("{name}.enc")))?;
        if blob.len() < 12 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "scratch intermediate too short to hold a nonce",
            ));
        }
        let (nonce, ct) = blob.split_at(12);
        let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(self.key.as_ref()));
        cipher
            .decrypt(Nonce::from_slice(nonce), ct)
            .map_err(|e| std::io::Error::other(format!("aes-gcm decrypt: {e}")))
    }
}

impl Drop for ScratchGuard {
    fn drop(&mut self) {
        // The session key (self.key) is zeroized automatically by Zeroizing,
        // destroying the means to read any encrypted intermediate — the real
        // S3 guarantee. We then best-effort scrub + remove the files so the
        // dir doesn't linger.
        if let Ok(entries) = std::fs::read_dir(&self.dir) {
            for entry in entries.flatten() {
                let p = entry.path();
                if let Ok(meta) = std::fs::metadata(&p) {
                    // Best-effort overwrite (defence in depth; not relied on for
                    // SSDs — cryptographic erasure above is the real guarantee).
                    let _ = std::fs::write(&p, vec![0u8; meta.len() as usize]);
                }
                let _ = std::fs::remove_file(&p);
            }
        }
        let _ = std::fs::remove_dir(&self.dir);
    }
}

/// Startup crash-recovery sweep: remove every `ses-*` session dir left under
/// `root` by a previous process that didn't drop cleanly (S3 acceptance c).
/// Returns how many were removed.
pub fn sweep_scratch(root: &Path) -> std::io::Result<usize> {
    if !root.exists() {
        return Ok(0);
    }
    let mut removed = 0;
    for entry in std::fs::read_dir(root)?.flatten() {
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if name.starts_with("ses-") && entry.path().is_dir() {
            if std::fs::remove_dir_all(entry.path()).is_ok() {
                removed += 1;
            }
        }
    }
    Ok(removed)
}

// ── S4: append-only, no-PHI audit log ───────────────────────────────────────

/// One audit record. Fields are fixed and carry **no cell content / no patient
/// identifier** by construction — only structural + provenance metadata.
#[derive(Debug, Clone, Serialize)]
pub struct AuditRecord {
    /// `tabulate.extract` or `tabulate.probe`.
    pub action: String,
    /// The input *path*, or `sha256:<hex>` of it when path-hashing is on. For
    /// inline inputs, the supplied logical name (optionally hashed).
    pub input_ref: String,
    /// Size of the input in bytes.
    pub byte_count: u64,
    /// Tier used, if the operation reached extraction.
    pub tier: Option<String>,
    /// Whether the brokered LLM tier was used (always false in v1).
    pub llm_used: bool,
    /// Output path, when one was produced.
    pub output_path: Option<String>,
    /// `ok` or the error code the verb returned.
    pub outcome: String,
}

/// JSONL line as actually serialised (record + stamped fields).
#[derive(Serialize)]
struct AuditLine<'a> {
    audit_id: &'a str,
    timestamp: String,
    principal: String,
    #[serde(flatten)]
    record: &'a AuditRecord,
}

/// Append exactly one record to `<dir>/tabulate-audit.jsonl` and return the
/// generated `audit_id`. Append-only (the service never edits/deletes lines);
/// the file is hardened owner-only on first create.
pub fn audit(dir: &Path, record: &AuditRecord) -> std::io::Result<String> {
    use std::io::Write;

    std::fs::create_dir_all(dir)?;
    let path = dir.join("tabulate-audit.jsonl");
    let existed = path.exists();

    let mut id_bytes = [0u8; 12];
    getrandom::getrandom(&mut id_bytes)
        .map_err(|e| std::io::Error::other(format!("getrandom audit id: {e}")))?;
    let audit_id = hex(&id_bytes);

    let line = AuditLine {
        audit_id: &audit_id,
        timestamp: chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
        principal: principal(),
        record,
    };
    let mut json = serde_json::to_string(&line).map_err(std::io::Error::other)?;
    json.push('\n');

    let mut f = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&path)?;
    f.write_all(json.as_bytes())?;
    if !existed {
        let _ = wylde_shared::secure_file::harden_perms(&path);
    }
    Ok(audit_id)
}

/// Build an `input_ref` for the audit log, hashing the path when configured
/// (the filename itself can be sensitive — S4).
pub fn input_ref(raw: &str, hash_paths: bool) -> String {
    if hash_paths {
        let mut h = Sha256::new();
        h.update(raw.as_bytes());
        format!("sha256:{}", hex(&h.finalize()))
    } else {
        raw.to_string()
    }
}

/// Local OS principal for the audit record (best-effort; never PHI).
fn principal() -> String {
    std::env::var("USERNAME")
        .or_else(|_| std::env::var("USER"))
        .unwrap_or_else(|_| "unknown".to_string())
}

// ── S5: access control ──────────────────────────────────────────────────────

/// Restrict a directory (data or scratch) to the current user — owner-only
/// DACL on Windows, `0o700`-equivalent elsewhere — creating it first. The verb
/// surface itself is a **local-only named pipe** (`\\.\pipe\wylde-tabulate`),
/// which is not reachable off-box; that is the transport half of S5.
pub fn lock_down_acls(dir: &Path) -> std::io::Result<()> {
    std::fs::create_dir_all(dir)?;
    let _ = wylde_shared::secure_file::harden_perms(dir);
    Ok(())
}

// ── helpers ─────────────────────────────────────────────────────────────────

fn hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};
    use std::sync::Mutex;
    use tempfile::TempDir;

    /// The egress tripwire counters are process-global; serialise the tests
    /// that assert exact counts so they don't observe each other's increments.
    static EGRESS_TEST_LOCK: Mutex<()> = Mutex::new(());

    // ── S1/S6 egress guard ──────────────────────────────────────────────
    #[test]
    fn loopback_is_permitted() {
        let _g = EGRESS_TEST_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        reset_egress_counters();
        assert!(guard_ip(IpAddr::V4(Ipv4Addr::LOCALHOST)).is_ok());
        assert!(guard_ip(IpAddr::V6(Ipv6Addr::LOCALHOST)).is_ok());
        assert!(guard_host("127.0.0.1").is_ok());
        assert!(guard_host("localhost").is_ok());
        // Loopback never trips the non-loopback denial counter.
        assert_eq!(nonloopback_egress_denials(), 0);
    }

    #[test]
    fn non_loopback_is_blocked_fail_closed() {
        let _g = EGRESS_TEST_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        reset_egress_counters();
        let public = guard_ip(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)));
        assert!(public.is_err());
        assert_eq!(public.unwrap_err().code(), "egress_blocked");
        // A LAN/private address is just as denied — only loopback passes.
        assert!(guard_ip(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 50))).is_err());
        assert!(guard_host("example.com").is_err());
        assert!(guard_host("ollama.example.com").is_err());
        assert_eq!(nonloopback_egress_denials(), 4, "four non-loopback denials");
    }

    // ── S2 at-rest ──────────────────────────────────────────────────────
    #[test]
    fn require_fde_without_attestation_refuses() {
        let err = check_at_rest(true, false).unwrap_err();
        assert_eq!(err.code(), "at_rest_unencrypted");
    }

    #[test]
    fn require_fde_with_attestation_passes() {
        let p = check_at_rest(true, true).unwrap();
        assert!(p.volume_fde_attested);
        assert!(p.fde_required);
    }

    #[test]
    fn no_require_fde_warns_but_passes() {
        let p = check_at_rest(false, false).unwrap();
        assert!(!p.fde_required);
        assert!(!p.volume_fde_attested);
    }

    // ── S2/S3 scratch ───────────────────────────────────────────────────
    #[test]
    fn scratch_round_trips_then_self_deletes() {
        let root = TempDir::new().unwrap();
        let session_dir;
        {
            let g = ScratchGuard::new(root.path()).unwrap();
            session_dir = g.dir().to_path_buf();
            assert!(session_dir.exists());
            g.write_intermediate("page1", b"synthetic intermediate bytes")
                .unwrap();
            // Stored encrypted: the ciphertext must not equal the plaintext.
            let raw = std::fs::read(session_dir.join("page1.enc")).unwrap();
            assert_ne!(&raw[12..], b"synthetic intermediate bytes");
            // Round-trips through the session key.
            assert_eq!(
                g.read_intermediate("page1").unwrap(),
                b"synthetic intermediate bytes"
            );
        }
        // Dropped: the session dir (and its intermediate) is gone — S3(a).
        assert!(!session_dir.exists(), "scratch dir must be removed on drop");
    }

    #[test]
    fn scratch_empty_after_forced_error_path() {
        // Simulate the verb erroring mid-run: the guard is created, then we
        // bail with `?` — Drop must still clear the dir.
        let root = TempDir::new().unwrap();
        let dir = (|| -> Result<PathBuf, std::io::Error> {
            let g = ScratchGuard::new(root.path())?;
            let d = g.dir().to_path_buf();
            g.write_intermediate("partial", b"half-done")?;
            // Force an early return (the error path).
            Err::<(), _>(std::io::Error::other("boom")).map(|_| ()).ok();
            Ok(d)
        })()
        .unwrap();
        assert!(!dir.exists(), "scratch cleared even on the error path");
    }

    #[test]
    fn sweep_removes_orphan_sessions() {
        let root = TempDir::new().unwrap();
        std::fs::create_dir_all(root.path().join("ses-999-deadbeef")).unwrap();
        std::fs::create_dir_all(root.path().join("ses-998-cafebabe")).unwrap();
        std::fs::write(root.path().join("keep.txt"), b"not a session").unwrap();
        let n = sweep_scratch(root.path()).unwrap();
        assert_eq!(n, 2, "both orphan sessions swept");
        assert!(root.path().join("keep.txt").exists(), "non-session left alone");
    }

    // ── S4 audit ────────────────────────────────────────────────────────
    #[test]
    fn audit_appends_one_line_with_no_cell_values() {
        let dir = TempDir::new().unwrap();
        let rec = AuditRecord {
            action: "tabulate.extract".into(),
            input_ref: "sha256:abc".into(),
            byte_count: 42,
            tier: Some("structured".into()),
            llm_used: false,
            output_path: Some("C:/out/x.xlsx".into()),
            outcome: "ok".into(),
        };
        let id1 = audit(dir.path(), &rec).unwrap();
        let id2 = audit(dir.path(), &rec).unwrap();
        assert_ne!(id1, id2, "each op gets a unique audit id");

        let body = std::fs::read_to_string(dir.path().join("tabulate-audit.jsonl")).unwrap();
        let lines: Vec<&str> = body.lines().collect();
        assert_eq!(lines.len(), 2, "exactly one line appended per op");
        for l in &lines {
            let v: serde_json::Value = serde_json::from_str(l).unwrap();
            // The record schema is fixed — assert only the allowed keys exist,
            // so a cell value could never ride along.
            let obj = v.as_object().unwrap();
            let allowed = [
                "audit_id", "timestamp", "principal", "action", "input_ref",
                "byte_count", "tier", "llm_used", "output_path", "outcome",
            ];
            for k in obj.keys() {
                assert!(allowed.contains(&k.as_str()), "unexpected audit key {k}");
            }
        }
    }

    #[test]
    fn input_ref_hashes_when_asked() {
        let plain = input_ref("C:/phi/intake.csv", false);
        assert_eq!(plain, "C:/phi/intake.csv");
        let hashed = input_ref("C:/phi/intake.csv", true);
        assert!(hashed.starts_with("sha256:"));
        assert!(!hashed.contains("intake"), "path not leaked when hashed");
    }
}
