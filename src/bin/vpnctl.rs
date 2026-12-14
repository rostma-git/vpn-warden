//! vpnctl: command-line client for the vpnd service.
use anyhow::{anyhow, bail, Result};
use clap::{Parser, Subcommand};
use vpnm::client::call;
use vpnm::proto::{FailoverCfg, MailCfg, MonitorCfg, Proto, Request};

#[derive(Parser)]
#[command(name = "vpnctl", about = "VPN Warden control (run elevated)")]
struct Cli {
    /// Print the raw JSON response
    #[arg(long, global = true)]
    json: bool,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Clone, Copy, clap::ValueEnum)]
enum ProtoArg {
    Pptp,
    L2tp,
    Sstp,
    Ikev2,
}

#[derive(Clone, Copy, clap::ValueEnum)]
enum OnOff {
    On,
    Off,
}

impl From<ProtoArg> for Proto {
    fn from(p: ProtoArg) -> Self {
        match p {
            ProtoArg::Pptp => Proto::Pptp,
            ProtoArg::L2tp => Proto::L2tp,
            ProtoArg::Sstp => Proto::Sstp,
            ProtoArg::Ikev2 => Proto::Ikev2,
        }
    }
}

#[derive(Subcommand)]
enum Cmd {
    /// Show the version of this tool and of the running service
    Version,
    /// Show service state and active connections
    Status,
    /// List profiles
    List,
    /// Make a profile the desired connection (replaces any other)
    Connect { profile: String },
    /// Turn the VPN off (and keep it off across reboots)
    Disconnect,
    /// Add or update a profile
    Add {
        name: String,
        #[arg(long)]
        addr: String,
        #[arg(long, value_enum)]
        proto: ProtoArg,
        #[arg(long, default_value = "")]
        user: String,
        /// Password; if omitted it is read from stdin
        #[arg(long)]
        pass: Option<String>,
        /// Pre-shared key (L2TP/IPsec); visible in the process list, prefer --ask-psk
        #[arg(long)]
        psk: Option<String>,
        /// Prompt for the pre-shared key with hidden input
        #[arg(long)]
        ask_psk: bool,
        /// Do not route all traffic through the tunnel
        #[arg(long)]
        no_default_gateway: bool,
        /// DNS servers to force on the tunnel and to resolve the server name with
        /// (up to two IPv4, comma separated). Default for a new profile: the machine presets (none unless set)
        #[arg(long)]
        dns: Option<String>,
        /// Leave the DNS servers to the VPN server (no forced DNS)
        #[arg(long)]
        no_dns: bool,
        /// Host to ping for the connectivity check of this tunnel (IPv4 or name); the ping is routed
        /// through this very tunnel. Empty string: use the global ping host.
        #[arg(long)]
        ping_host: Option<String>,
    },
    /// Delete a profile
    Remove { name: String },
    /// Rename a profile (credentials follow; a connected profile reconnects)
    Rename { name: String, new_name: String },
    /// Move a profile in the priority list (negative = up, positive = down)
    Move {
        name: String,
        #[arg(allow_negative_numbers = true)]
        delta: i32,
    },
    /// Include/exclude a profile in automatic failover (on|off)
    Auto { name: String, state: OnOff },
    /// Configure automatic failover/failback (only the given options change)
    Failover {
        #[arg(long)]
        enable: Option<bool>,
        /// Minutes of stable ping through a probe tunnel before returning to a better profile
        #[arg(long)]
        stable_minutes: Option<u32>,
        /// Failed dials in a row before moving to the next profile
        #[arg(long)]
        dial_failures: Option<u32>,
    },
    /// Show monitor and mail settings
    Settings,
    /// Configure the connectivity monitor (only the given options change)
    Monitor {
        #[arg(long)]
        enable: Option<bool>,
        #[arg(long)]
        host: Option<String>,
        /// Seconds between probes
        #[arg(long)]
        interval: Option<u64>,
        /// Consecutive failed probes before alerting
        #[arg(long)]
        threshold: Option<u32>,
    },
    /// Configure mail alerts (only the given options change)
    Mail {
        #[arg(long)]
        enable: Option<bool>,
        #[arg(long)]
        smtp: Option<String>,
        #[arg(long)]
        port: Option<u16>,
        /// none | starttls | tls
        #[arg(long)]
        security: Option<String>,
        #[arg(long)]
        user: Option<String>,
        #[arg(long)]
        from: Option<String>,
        /// Comma-separated recipients
        #[arg(long)]
        to: Option<String>,
        /// Comma-separated Cc recipients
        #[arg(long)]
        cc: Option<String>,
        #[arg(long)]
        subject: Option<String>,
        /// Prompt for the SMTP password with hidden input
        #[arg(long)]
        ask_password: bool,
    },
    /// Send a test alert mail now and report the SMTP result
    TestMail,
}

fn split_list(s: &str) -> Vec<String> {
    s.split(',').map(|x| x.trim().to_string()).filter(|x| !x.is_empty()).collect()
}

fn settings_json() -> Result<serde_json::Value> {
    let r = call(&Request::GetSettings)?;
    r.data.ok_or_else(|| anyhow!("{}", r.error.unwrap_or_else(|| "no settings returned".into())))
}

fn current_settings() -> Result<(MonitorCfg, MailCfg)> {
    let d = settings_json()?;
    Ok((serde_json::from_value(d["monitor"].clone())?, serde_json::from_value(d["mail"].clone())?))
}

fn current_failover() -> Result<FailoverCfg> {
    Ok(serde_json::from_value(settings_json()?["failover"].clone())?)
}

/// Re-save an existing profile with a different `auto` flag (password/PSK untouched).
fn set_auto(name: &str, on: bool) -> Result<Request> {
    let r = call(&Request::ListProfiles)?;
    let list = r.data.ok_or_else(|| anyhow!("no profile list"))?;
    let p = list
        .as_array()
        .and_then(|a| a.iter().find(|p| p["name"] == name))
        .ok_or_else(|| anyhow!("no such profile: {}", name))?;
    Ok(Request::SaveProfile {
        name: name.to_string(),
        addr: p["addr"].as_str().unwrap_or("").to_string(),
        proto: serde_json::from_value(p["proto"].clone())?,
        user: p["user"].as_str().unwrap_or("").to_string(),
        pass: None,
        psk: None,
        default_gateway: p["default_gateway"].as_bool(),
        auto: Some(on),
        dns_use: None,
        dns: None,
        ping_host: None,
    })
}

/// Read a secret from the console without echo. Refuses to run without a real console.
fn read_hidden(prompt: &str) -> Result<String> {
    use windows_sys::Win32::System::Console::{
        GetConsoleMode, GetStdHandle, SetConsoleMode, ENABLE_ECHO_INPUT, STD_INPUT_HANDLE,
    };
    unsafe {
        let h = GetStdHandle(STD_INPUT_HANDLE);
        let mut mode = 0u32;
        if GetConsoleMode(h, &mut mode) == 0 {
            bail!("no interactive console: run vpnctl in a real console window (RDP/local), not over a pipe");
        }
        eprint!("{}", prompt);
        SetConsoleMode(h, mode & !ENABLE_ECHO_INPUT);
        let mut s = String::new();
        let r = std::io::stdin().read_line(&mut s);
        SetConsoleMode(h, mode);
        eprintln!();
        r?;
        Ok(s.trim_end_matches(['\r', '\n']).to_string())
    }
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    let req = match cli.cmd {
        Cmd::Version => {
            println!("vpnctl {}", env!("CARGO_PKG_VERSION"));
            Request::Hello
        }
        Cmd::Status => Request::Status,
        Cmd::List => Request::ListProfiles,
        Cmd::Connect { profile } => Request::Connect { profile },
        Cmd::Disconnect => Request::Disconnect,
        Cmd::Remove { name } => Request::DeleteProfile { name },
        Cmd::Rename { name, new_name } => Request::RenameProfile { name, new_name },
        Cmd::Move { name, delta } => Request::MoveProfile { name, delta },
        Cmd::Auto { name, state } => set_auto(&name, matches!(state, OnOff::On))?,
        Cmd::Failover { enable, stable_minutes, dial_failures } => {
            let mut f = current_failover()?;
            if let Some(v) = enable { f.enabled = v; }
            if let Some(v) = stable_minutes { f.stable_minutes = v; }
            if let Some(v) = dial_failures { f.dial_failures = v; }
            Request::SetFailover { cfg: f }
        }
        Cmd::Settings => Request::GetSettings,
        Cmd::TestMail => Request::TestMail,
        Cmd::Monitor { enable, host, interval, threshold } => {
            let (mut m, _) = current_settings()?;
            if let Some(v) = enable { m.enabled = v; }
            if let Some(v) = host { m.host = v; }
            if let Some(v) = interval { m.interval_s = v; }
            if let Some(v) = threshold { m.fail_threshold = v; }
            Request::SetMonitor { cfg: m }
        }
        Cmd::Mail { enable, smtp, port, security, user, from, to, cc, subject, ask_password } => {
            let (_, mut m) = current_settings()?;
            if let Some(v) = enable { m.enabled = v; }
            if let Some(v) = smtp { m.smtp = v; }
            if let Some(v) = port { m.port = v; }
            if let Some(v) = security { m.security = v; }
            if let Some(v) = user { m.user = v; }
            if let Some(v) = from { m.from = v; }
            if let Some(v) = to { m.to = split_list(&v); }
            if let Some(v) = cc { m.cc = split_list(&v); }
            if let Some(v) = subject { m.subject = v; }
            let password = if ask_password { Some(read_hidden("SMTP password: ")?) } else { None };
            Request::SetMail { cfg: m, password }
        }
        Cmd::Add { name, addr, proto, user, pass, psk, ask_psk, no_default_gateway, dns, no_dns, ping_host } => {
            let pass = match pass {
                Some(p) => Some(p),
                None => {
                    let s = read_hidden("Password (blank = keep existing): ")?;
                    if s.is_empty() { None } else { Some(s) }
                }
            };
            let psk = if ask_psk {
                let s = read_hidden("Pre-shared key (blank = keep existing): ")?;
                if s.is_empty() { None } else { Some(s) }
            } else {
                psk
            };
            Request::SaveProfile {
                name,
                addr,
                proto: proto.into(),
                user,
                pass,
                psk,
                default_gateway: if no_default_gateway { Some(false) } else { None },
                auto: None,
                dns_use: if no_dns { Some(false) } else if dns.is_some() { Some(true) } else { None },
                dns,
                ping_host,
            }
        }
    };
    let resp = call(&req)?;
    if cli.json {
        println!("{}", serde_json::to_string_pretty(&resp)?);
    } else if !resp.ok {
        eprintln!("error: {}", resp.error.unwrap_or_default());
        std::process::exit(1);
    } else if let Some(d) = resp.data {
        println!("{}", serde_json::to_string_pretty(&d)?);
    } else {
        println!("ok");
    }
    Ok(())
}
