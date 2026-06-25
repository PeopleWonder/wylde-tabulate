//! wylde-tabulate service entry point.
//!
//! Four-phase startup, the same shape as `wylde-images` / `wylde-ollama` /
//! `wylde-vram-broker`: configure_logging -> ManifestWriter::write ->
//! start_heartbeat -> register actions -> ipc::serve, then `mark_stopped`
//! on shutdown.
//!
//! Discovery: this binary lives at `Services/wylde-tabulate/wylde-tabulate.exe`
//! beside its `manifest.json`. The lifecycle daemon's registry walk descends
//! into `Services/*`, reads the manifest, and (when `enabled:true`) spawns
//! this binary via `start_discovered`, injecting `WYLDE_ROOT`,
//! `WYLDE_SERVICE_NAME`, and `WYLDE_TABULATE_DATA_DIR`. No edit to Core is
//! needed to install or remove it.

use std::time::Duration;

use anyhow::Result;
use serde_json::json;
use tracing::Level;
use wylde_shared::ipc;
use wylde_shared::logging::configure_logging;
use wylde_shared::manifest::ManifestWriter;

use wylde_tabulate::config::Config;
use wylde_tabulate::safety;

const SERVICE_NAME: &str = "wylde-tabulate";

#[tokio::main]
async fn main() -> Result<()> {
    // PHASE 1 — logging.
    configure_logging(Some(SERVICE_NAME), Level::INFO);
    tracing::info!("wylde-tabulate: starting (v1: structured tier live; HIPAA safety core active)");

    let cfg = Config::get();

    // PHASE 1.5 — HIPAA safety preflight (scope §1.2). This runs before the
    // pipe opens.
    //
    // S2 (at-rest): the FDE attestation is reported but NEVER blocks startup.
    // Rationale: the vendor (Aaron) hands the practice locally-run software and
    // never accesses PHI, so the BAA/FDE legal gate is a non-factor — there is
    // nothing here to refuse over. Full-volume FDE is an operator (practice)
    // responsibility surfaced as a warning. The *technical* safeguards that
    // actually protect PHI on the practice's machine stay fully ON and are
    // applied right below: app-level DPAPI encryption at rest, encrypted +
    // RAII-deleted scratch (S2/S3), owner-only ACLs (S5), and — since the
    // service links no HTTP/TCP client — the fail-closed no-egress block
    // (S1/S6). Audit logging (S4) runs on every PHI-path verb.
    //
    // (Even with WYLDE_TABULATE_REQUIRE_FDE set, this only warns now — the
    // gate is warn-only by design so a missing FDE attestation can never stop
    // the practice from using the tool.)
    match safety::check_at_rest(cfg.require_fde, cfg.fde_attested) {
        Ok(posture) => tracing::info!("wylde-tabulate: at-rest posture — {}", posture.detail),
        Err(e) => tracing::warn!(
            "wylde-tabulate: at-rest attestation not satisfied ({e}); continuing anyway \
             (FDE gate is warn-only — app-level encryption, encrypted scratch, owner-only \
             ACLs, no-egress, and audit logging remain active)"
        ),
    }
    // S5: owner-only ACLs on the data + scratch dirs.
    if let Err(e) = safety::lock_down_acls(&cfg.output_dir) {
        tracing::warn!("wylde-tabulate: could not lock down output dir ACLs: {e}");
    }
    if let Err(e) = safety::lock_down_acls(&cfg.scratch_dir) {
        tracing::warn!("wylde-tabulate: could not lock down scratch dir ACLs: {e}");
    }
    // S3: sweep any scratch session dirs orphaned by a prior crash.
    match safety::sweep_scratch(&cfg.scratch_dir) {
        Ok(n) if n > 0 => tracing::warn!("wylde-tabulate: swept {n} orphaned scratch session(s)"),
        Ok(_) => {}
        Err(e) => tracing::warn!("wylde-tabulate: scratch sweep failed: {e}"),
    }

    // PHASE 2 — manifest (identity; runtime doc at
    // data/manifests/wylde-tabulate.json). Pipe-only liveness, port=None.
    let manifest = ManifestWriter::write(
        SERVICE_NAME,
        None,
        "standard",
        "Any file -> spreadsheet (.xlsx/.csv) extraction. HIPAA-safe local PHI pipeline.",
        json!({
            "wylde_tabulate": {
                "actions": [
                    "tabulate.extract",
                    "tabulate.probe",
                    "tabulate.capabilities",
                    "tabulate.formats",
                ],
                "output_dir": cfg.output_dir.display().to_string(),
                "status": "v1-structured",
            },
        }),
        Some("rust:wylde-tabulate"),
    )?;

    // PHASE 3 — heartbeat.
    let _heartbeat = manifest.start_heartbeat(Duration::from_secs(60));

    // Register the action surface (must precede serve so the contract write
    // at serve() sees them).
    wylde_tabulate::install();

    tracing::info!(
        "wylde-tabulate: actions registered; opening pipe at \\\\.\\pipe\\wylde-tabulate"
    );

    // PHASE 4 — serve until Ctrl-C / SIGTERM.
    let serve_fut = ipc::serve(SERVICE_NAME, None);
    tokio::select! {
        result = serve_fut => {
            if let Err(e) = result {
                tracing::error!("wylde-tabulate: serve() exited with error: {e}");
            }
        }
        _ = tokio::signal::ctrl_c() => {
            tracing::info!("wylde-tabulate: ctrl-c received, shutting down");
        }
    }

    wylde_tabulate::stop();
    if let Err(e) = manifest.mark_stopped() {
        tracing::warn!("wylde-tabulate: mark_stopped failed: {e}");
    }
    Ok(())
}
