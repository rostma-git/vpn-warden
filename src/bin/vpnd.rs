//! vpnd: the VPN service. `vpnd install|uninstall|run|service`.
use anyhow::Result;
use clap::{Parser, Subcommand};
use std::ffi::OsString;
use std::time::Duration;
use tokio::sync::watch;
use windows_service::service::{
    ServiceAccess, ServiceAction, ServiceActionType, ServiceControl, ServiceControlAccept, ServiceErrorControl,
    ServiceExitCode, ServiceFailureActions, ServiceFailureResetPeriod, ServiceInfo, ServiceStartType, ServiceState,
    ServiceStatus, ServiceType,
};
use windows_service::service_control_handler::{self, ServiceControlHandlerResult};
use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};
use windows_service::{define_windows_service, service_dispatcher};

const SVC_NAME: &str = "vpnd";

#[derive(Parser)]
#[command(name = "vpnd", about = "VPN Warden service")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Install and start the Windows service (run elevated)
    Install,
    /// Stop and remove the Windows service, hang our connections up and remove OUR
    /// entries from the shared phonebook (foreign entries are never touched)
    Uninstall {
        /// Also delete the data folder (profiles, encrypted secrets, logs, backups)
        #[arg(long)]
        purge_data: bool,
    },
    /// Hang our connections up and remove OUR entries from the shared phonebook, without
    /// touching the service (used by the MSI uninstall, which removes the service itself)
    Cleanup,
    /// Apply the presets file (VpnWarden.ini) that sits next to the MSI: starting values for new
    /// profiles and, on the first install (or always, see the file), ping / failover / mail / language.
    /// The path may be the file, its folder or the MSI itself. The MSI calls this while the service is
    /// stopped; without a file nothing happens.
    ApplyPresets { path: String },
    /// Delete the data folder (profiles, encrypted secrets, logs, backups). The MSI uninstall calls
    /// this when PURGE_DATA=1 is given, after the service has been stopped.
    PurgeData,
    /// Set the machine default interface language (a code of a file in the lang folder: en, ru, uk, ...) in ui.ini. The MSI calls this
    /// when UILANG is given on the command line: msiexec /i VpnWarden.msi UILANG=ru
    Lang { code: String },
    /// Update the installed service in place from the folder this vpnd.exe runs from
    /// (or --from): stops the service, swaps vpnd/vpnctl/vpntui/vpnm-gui, starts it again.
    /// Settings and secrets live in the data folder and are not touched.
    Update {
        #[arg(long)]
        from: Option<std::path::PathBuf>,
    },
    /// Run in the console (development)
    Run,
    /// Entry point used by the service control manager
    Service,
}

fn init_logging(console: bool) -> Option<tracing_appender::non_blocking::WorkerGuard> {
    let _ = vpnm::paths::ensure_data_dir();
    // two files of at most 256 KB each (see vpnm::logs): the log can never fill the disk
    let file = vpnm::logs::CappedLog::open(vpnm::paths::log_dir()).ok()?;
    let (nb, guard) = tracing_appender::non_blocking(file);
    let b = tracing_subscriber::fmt().with_ansi(false).with_writer(nb);
    if console {
        // also visible in the console via a second subscriber is overkill; log file is enough
    }
    let _ = b.try_init();
    Some(guard)
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    match cli.cmd {
        Cmd::Install => install(),
        Cmd::Uninstall { purge_data } => uninstall(purge_data),
        Cmd::Cleanup => cleanup_connections(),
        Cmd::PurgeData => purge_data_folder(),
        Cmd::ApplyPresets { path } => apply_presets(&path),
        Cmd::Lang { code } => set_machine_language(&code),
        Cmd::Update { from } => update(from),
        Cmd::Run => {
            let _g = init_logging(true);
            let (tx, rx) = watch::channel(false);
            let rt = tokio::runtime::Runtime::new()?;
            rt.block_on(async move {
                tokio::spawn(async move {
                    let _ = tokio::signal::ctrl_c().await;
                    let _ = tx.send(true);
                });
                vpnm::run(rx).await
            })
        }
        Cmd::Service => {
            service_dispatcher::start(SVC_NAME, ffi_service_main)?;
            Ok(())
        }
    }
}

define_windows_service!(ffi_service_main, service_main);

fn service_main(_args: Vec<OsString>) {
    let _g = init_logging(false);
    if let Err(e) = run_service() {
        tracing::error!("service failed: {:#}", e);
    }
}

fn run_service() -> Result<()> {
    let (tx, rx) = watch::channel(false);
    let handler = service_control_handler::register(SVC_NAME, move |ctl| match ctl {
        ServiceControl::Stop | ServiceControl::Shutdown => {
            let _ = tx.send(true);
            ServiceControlHandlerResult::NoError
        }
        ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
        _ => ServiceControlHandlerResult::NotImplemented,
    })?;
    let status = |state, accept| ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: state,
        controls_accepted: accept,
        exit_code: ServiceExitCode::Win32(0),
        checkpoint: 0,
        wait_hint: Duration::default(),
        process_id: None,
    };
    handler.set_service_status(status(ServiceState::Running, ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN))?;
    let rt = tokio::runtime::Runtime::new()?;
    let res = rt.block_on(vpnm::run(rx));
    let _ = handler.set_service_status(status(ServiceState::Stopped, ServiceControlAccept::empty()));
    res
}

fn install() -> Result<()> {
    let mgr = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE)?;
    let info = ServiceInfo {
        name: OsString::from(SVC_NAME),
        display_name: OsString::from("VPN Warden"),
        service_type: ServiceType::OWN_PROCESS,
        start_type: ServiceStartType::AutoStart,
        error_control: ServiceErrorControl::Normal,
        executable_path: std::env::current_exe()?,
        launch_arguments: vec![OsString::from("service")],
        dependencies: vec![],
        account_name: None, // LocalSystem
        account_password: None,
    };
    let svc = mgr.create_service(&info, ServiceAccess::CHANGE_CONFIG | ServiceAccess::START)?;
    svc.set_description("VPN connections owned by SYSTEM: survive user logon/logoff, auto-reconnect")?;
    svc.update_failure_actions(ServiceFailureActions {
        reset_period: ServiceFailureResetPeriod::After(Duration::from_secs(86400)),
        reboot_msg: None,
        command: None,
        actions: Some(vec![
            ServiceAction { action_type: ServiceActionType::Restart, delay: Duration::from_secs(5) },
            ServiceAction { action_type: ServiceActionType::Restart, delay: Duration::from_secs(5) },
            ServiceAction { action_type: ServiceActionType::Restart, delay: Duration::from_secs(30) },
        ]),
    })?;
    svc.start::<&str>(&[])?;
    println!("service '{}' installed and started", SVC_NAME);
    Ok(())
}

/// Ask the service to stop and wait until it has (30 s).
fn stop_and_wait(svc: &windows_service::service::Service) -> Result<()> {
    if svc.query_status()?.current_state == ServiceState::Stopped {
        return Ok(());
    }
    let _ = svc.stop();
    for _ in 0..30 {
        if svc.query_status()?.current_state == ServiceState::Stopped {
            return Ok(());
        }
        std::thread::sleep(Duration::from_secs(1));
    }
    anyhow::bail!("the service did not stop within 30 s")
}

/// The service leaves its connections up when it stops; an uninstall must not. Hangs up
/// our connections and removes OUR entries from the shared phonebook (foreign ones stay).
/// The service must already be stopped, or it would dial again.
fn cleanup_connections() -> Result<()> {
    let pbk = vpnm::paths::pbk_path().to_string_lossy().to_lowercase();
    let conns: Vec<_> = vpnm::ras::enum_connections().into_iter().filter(|c| c.pbk.to_lowercase() == pbk).collect();
    for c in &conns {
        println!("hanging up '{}'", c.entry);
        vpnm::ras::hangup_blocking(c.hconn);
    }
    if !conns.is_empty() {
        std::thread::sleep(Duration::from_secs(2));
    }
    let removed = vpnm::pbk::remove_ours()?;
    println!("removed {} entr{} of ours from the shared phonebook (foreign entries untouched; backups in {})",
        removed, if removed == 1 { "y" } else { "ies" }, vpnm::paths::data_dir().join("backup").display());
    Ok(())
}

fn uninstall(purge_data: bool) -> Result<()> {
    let mgr = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)?;
    let svc = mgr.open_service(SVC_NAME, ServiceAccess::STOP | ServiceAccess::DELETE | ServiceAccess::QUERY_STATUS)?;
    stop_and_wait(&svc)?;
    println!("service stopped");
    cleanup_connections()?;

    svc.delete()?;
    println!("service '{}' removed", SVC_NAME);
    if purge_data {
        std::fs::remove_dir_all(vpnm::paths::data_dir())?;
        println!("data folder deleted");
    } else {
        println!("data folder kept: {}", vpnm::paths::data_dir().display());
    }
    Ok(())
}

/// The executable the installed service runs, from its BinaryPathName ("path" args).
fn installed_exe(binary_path: &std::path::Path) -> Result<std::path::PathBuf> {
    let s = binary_path.to_string_lossy().to_string();
    let lower = s.to_lowercase();
    let end = lower.find(".exe").ok_or_else(|| anyhow::anyhow!("cannot parse the service path: {}", s))? + 4;
    Ok(std::path::PathBuf::from(s[..end].trim_matches('"')))
}

fn update(from: Option<std::path::PathBuf>) -> Result<()> {
    let src_dir = match from {
        Some(p) => p,
        None => std::env::current_exe()?.parent().ok_or_else(|| anyhow::anyhow!("no exe folder"))?.to_path_buf(),
    };
    let mgr = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)?;
    let svc = mgr.open_service(
        SVC_NAME,
        ServiceAccess::QUERY_CONFIG | ServiceAccess::QUERY_STATUS | ServiceAccess::START | ServiceAccess::STOP,
    )?;
    let installed = installed_exe(&svc.query_config()?.executable_path)?;
    let dst_dir = installed.parent().ok_or_else(|| anyhow::anyhow!("no install folder"))?.to_path_buf();
    if std::fs::canonicalize(&src_dir)? == std::fs::canonicalize(&dst_dir)? {
        anyhow::bail!("run the NEW vpnd.exe from the folder with the new files (or pass --from <folder>); {} is the installed one", dst_dir.display());
    }
    if !src_dir.join("vpnd.exe").exists() {
        anyhow::bail!("{} does not contain vpnd.exe", src_dir.display());
    }
    println!("installed in {} ; updating from {}", dst_dir.display(), src_dir.display());
    stop_and_wait(&svc)?;
    println!("service stopped (connections stay up)");
    for name in ["vpnd.exe", "vpnctl.exe", "vpntui.exe", "vpnm-gui.exe"] {
        let (s, d) = (src_dir.join(name), dst_dir.join(name));
        if !s.exists() {
            continue;
        }
        let old = dst_dir.join(format!("{}.old", name));
        let _ = std::fs::remove_file(&old);
        if d.exists() {
            // a running GUI cannot be overwritten but can be renamed
            std::fs::rename(&d, &old)?;
        }
        std::fs::copy(&s, &d)?;
        println!("updated {}", name);
    }
    svc.start::<&str>(&[])?;
    println!("service started");
    Ok(())
}

fn set_machine_language(code: &str) -> Result<()> {
    let Some(l) = vpnm::i18n::Lang::parse(code) else {
        let codes: Vec<String> = vpnm::i18n::available().into_iter().map(|l| l.code).collect();
        anyhow::bail!("unknown language '{}': available: {}", code, codes.join(", "));
    };
    vpnm::paths::ensure_data_dir()?;
    vpnm::i18n::write_machine_lang(l.code())?;
    println!("default language: {}", l.code());
    Ok(())
}

fn purge_data_folder() -> Result<()> {
    let d = vpnm::paths::data_dir();
    if d.exists() {
        std::fs::remove_dir_all(&d)?;
        println!("data folder deleted: {}", d.display());
    } else {
        println!("no data folder: {}", d.display());
    }
    Ok(())
}

/// Text of a presets file: UTF-8 (with or without BOM) or UTF-16 as Notepad's "Unicode" writes it.
fn decode_text(b: &[u8]) -> String {
    let utf16 = |le: bool, rest: &[u8]| {
        let u: Vec<u16> = rest.chunks_exact(2).map(|c| if le { u16::from_le_bytes([c[0], c[1]]) } else { u16::from_be_bytes([c[0], c[1]]) }).collect();
        String::from_utf16_lossy(&u)
    };
    match b {
        [0xFF, 0xFE, rest @ ..] => utf16(true, rest),
        [0xFE, 0xFF, rest @ ..] => utf16(false, rest),
        _ => String::from_utf8_lossy(b).into_owned(),
    }
}

fn apply_presets(path: &str) -> Result<()> {
    let mut p = std::path::PathBuf::from(path);
    let is_msi = p.extension().map_or(false, |e| e.eq_ignore_ascii_case("msi"));
    if p.is_dir() {
        p = p.join("VpnWarden.ini");
    } else if is_msi {
        p = p.parent().map(|d| d.join("VpnWarden.ini")).unwrap_or_else(|| "VpnWarden.ini".into());
    }
    if !p.exists() {
        println!("no presets file: {}", p.display());
        return Ok(());
    }
    if vpnm::winsvc::service_state("vpnd") == Some(vpnm::winsvc::SERVICE_RUNNING) {
        anyhow::bail!("the service is running and would overwrite the changes: stop it first (the installer does)");
    }
    let ini = vpnm::presets::Ini::parse(&decode_text(&std::fs::read(&p)?));
    vpnm::paths::ensure_data_dir()?;
    let existed = vpnm::paths::config_path().exists();
    let settings = vpnm::presets::settings_apply(&ini, existed);
    let mut store = vpnm::store::Store::load()?;
    let out = vpnm::presets::apply_to_config(&mut store.config, &ini, settings);
    store.save_config()?;
    let mut notes = out.notes.clone();
    if let Some(pw) = &out.mail_password {
        store.set_secret("@mail", Some(pw), None)?;
    }
    if let Some(l) = &out.language {
        match vpnm::i18n::Lang::parse(l) {
            Some(lang) => {
                vpnm::i18n::write_machine_lang(lang.code())?;
                notes.push(format!("[ui] machine language: {}", lang.code()));
            }
            None => notes.push(format!("[ui] language '{}' ignored: no such language", l)),
        }
    }
    // keep a short record of what was applied (never the values)
    let log = vpnm::paths::log_dir().join("presets.log");
    let stamp = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    let mut text = format!("[{}] presets file {}\r\n", stamp, p.display());
    for n in &notes {
        text.push_str(&format!("  {}\r\n", n));
        println!("{}", n);
    }
    use std::io::Write;
    if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(log) {
        let _ = f.write_all(text.as_bytes());
    }
    Ok(())
}
