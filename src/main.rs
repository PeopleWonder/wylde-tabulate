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

const SERVICE_NAME: &str = "wylde-tabulate";

#[tokio::main]
async fn main() -> Result<()> {
    // PHASE 1 — logging.
    configure_logging(Some(SERVICE_NAME), Level::INFO);
    tracing::info!("wylde-tabulate: starting (scaffold; extract verb is stubbed)");

    let cfg = Config::get();

    // PHASE 2 — manifest (identity; runtime doc at
    // data/manifests/wylde-tabulate.json). Pipe-only liveness, port=None.
    let manifest = ManifestWriter::write(
        SERVICE_NAME,
        None,
        "standard",
        "Any file -> spreadsheet (.xlsx/.csv) extraction. SCAFFOLD: extract stubbed.",
        json!({
            "wylde_tabulate": {
                "actions": [
                    "tabulate.extract",
                    "tabulate.capabilities",
                    "tabulate.formats",
                ],
                "output_dir": cfg.output_dir.display().to_string(),
                "status": "scaffold",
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
