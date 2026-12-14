use std::path::PathBuf;

pub const PIPE_NAME: &str = r"\\.\pipe\vpnd";

/// Folder name used under %ProgramData% (machine-wide settings, profiles, secrets, logs) and under
/// %APPDATA% (per-user look and language).
pub const APP_DIR: &str = "VpnWarden";

pub fn data_dir() -> PathBuf {
    let base = std::env::var_os("ProgramData").unwrap_or_else(|| r"C:\ProgramData".into());
    PathBuf::from(base).join(APP_DIR)
}

pub fn config_path() -> PathBuf { data_dir().join("config.json") }
pub fn state_path() -> PathBuf { data_dir().join("state.json") }
pub fn secrets_path() -> PathBuf { data_dir().join("secrets.json") }
/// Our own phonebook inside the system "all users" phonebook folder. RAS treats
/// phonebooks there as machine-wide, which is where the IKE/IPsec layer looks for
/// pre-shared keys (a phonebook elsewhere makes L2TP/PSK fail with error 766).
/// A separate file name keeps native rasphone.pbk entries untouched.
pub fn pbk_path() -> PathBuf {
    let base = std::env::var_os("ProgramData").unwrap_or_else(|| r"C:\ProgramData".into());
    PathBuf::from(base).join(r"Microsoft\Network\Connections\Pbk\rasphone.pbk")
}
pub fn log_dir() -> PathBuf { data_dir().join("logs") }

/// Create the data dir and restrict it to SYSTEM + Administrators (SID based, locale independent).
pub fn ensure_data_dir() -> std::io::Result<()> {
    let d = data_dir();
    let fresh = !d.exists();
    std::fs::create_dir_all(&d)?;
    std::fs::create_dir_all(log_dir())?;
    if fresh {
        let _ = std::process::Command::new("icacls")
            .arg(&d)
            .args(["/inheritance:r", "/grant", "*S-1-5-18:(OI)(CI)F", "/grant", "*S-1-5-32-544:(OI)(CI)F"])
            .output();
    }
    Ok(())
}

/// Atomic file write: temp file + rename.
pub fn write_atomic(path: &std::path::Path, data: &[u8]) -> std::io::Result<()> {
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, data)?;
    std::fs::rename(&tmp, path)
}
