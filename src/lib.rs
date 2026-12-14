//! VPN Warden core: desired-state engine over the Windows RAS API.

pub mod client;
pub mod engine;
pub mod icmp;
pub mod ipc;
pub mod winsvc;
pub mod i18n;
pub mod logs;
pub mod mail;
pub mod monitor;
pub mod net;
pub mod paths;
pub mod presets;
pub mod pbk;
pub mod proto;
pub mod ras;
pub mod secrets;
pub mod store;

use anyhow::Result;
use tokio::sync::{mpsc, watch};

/// Run the whole daemon until `shutdown` flips to true.
pub async fn run(mut shutdown: watch::Receiver<bool>) -> Result<()> {
    paths::ensure_data_dir()?;
    // texts the service itself composes (error messages) follow the machine language, ui.ini
    i18n::init_service();
    let store = store::Store::load()?;
    tracing::info!("vpnd starting, data dir {}", paths::data_dir().display());

    let (tx, rx) = mpsc::unbounded_channel::<engine::Cmd>();

    // RAS dial-state callbacks and connect/disconnect notifications feed the engine.
    let t = tx.clone();
    ras::set_dial_sink(Box::new(move |ev| {
        let _ = t.send(engine::Cmd::Dial(ev));
    }));
    let t = tx.clone();
    let watcher = ras::spawn_change_watcher(Box::new(move || {
        let _ = t.send(engine::Cmd::RasChanged);
    }));

    let (snap_tx, snap_rx) = watch::channel(engine::Snapshot::default());
    let (settings_tx, settings_rx) = watch::channel(proto::Settings::default());

    let (stats_tx, stats_rx) = watch::channel(monitor::MonitorStats::default());

    let eng = tokio::spawn(engine::run(store, rx, tx.clone(), shutdown.clone(), snap_tx, settings_tx, stats_rx));
    let ipc = tokio::spawn(ipc::serve(tx.clone(), settings_rx.clone()));
    let mon = tokio::spawn(monitor::run(snap_rx, settings_rx, tx.clone(), stats_tx));

    let _ = shutdown.changed().await;
    tracing::info!("shutdown requested");
    watcher.stop();
    ipc.abort();
    mon.abort();
    let _ = eng.await;
    Ok(())
}
