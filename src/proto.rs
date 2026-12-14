use crate::i18n::t;
use crate::trf;
use serde::{Deserialize, Serialize};

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug)]
#[serde(rename_all = "lowercase")]
pub enum Proto {
    Pptp,
    L2tp,
    Sstp,
    /// Modelled, but not verified on a real test stand yet.
    Ikev2,
}

fn yes() -> bool {
    true
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Profile {
    pub name: String,
    pub addr: String,
    pub proto: Proto,
    #[serde(default)]
    pub user: String,
    /// Route all traffic through the tunnel.
    #[serde(default = "yes")]
    pub default_gateway: bool,
    /// Takes part in automatic failover/failback. The position in the profile
    /// list is the priority (first = main, last = coldest reserve).
    #[serde(default)]
    pub auto: bool,
    /// Use `dns` on the tunnel interface instead of the servers the VPN server pushes,
    /// and ask exactly these servers for the VPN server's own name. Off when a (very old)
    /// config does not say.
    #[serde(default)]
    pub dns_use: bool,
    /// Up to two IPv4 addresses, comma separated.
    #[serde(default)]
    pub dns: String,
    /// Host to ping for the connectivity check of THIS tunnel (IPv4 address or name);
    /// empty = the global ping host. The ping is routed through this very tunnel.
    #[serde(default)]
    pub ping_host: String,
}

/// What a NEW profile starts with (the form fields, and what the service uses when a request does
/// not say). Empty and "off" unless an administrator put presets next to the installer
/// (`VpnWarden.ini`, section [profile-defaults]); existing profiles keep what they store.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct ProfileDefaults {
    #[serde(default)]
    pub dns_use: bool,
    #[serde(default)]
    pub dns: String,
    #[serde(default = "yes")]
    pub default_gateway: bool,
    #[serde(default)]
    pub ping_host: String,
}

impl Default for ProfileDefaults {
    fn default() -> Self {
        Self { dns_use: false, dns: String::new(), default_gateway: true, ping_host: String::new() }
    }
}

impl Profile {
    /// The servers to force on the tunnel (empty = leave it to the VPN server).
    pub fn dns_servers(&self) -> Vec<std::net::Ipv4Addr> {
        if self.dns_use {
            parse_dns_list(&self.dns).unwrap_or_default()
        } else {
            Vec::new()
        }
    }
}

/// "a, b" / "a;b" / "a b" -> at most two IPv4 addresses.
pub fn parse_dns_list(s: &str) -> Result<Vec<std::net::Ipv4Addr>, String> {
    let mut out: Vec<std::net::Ipv4Addr> = Vec::new();
    for t in s.split(|c: char| c == ',' || c == ';' || c.is_whitespace()).filter(|t| !t.is_empty()) {
        let ip: std::net::Ipv4Addr = t.parse().map_err(|_| trf!("“{}” is not an IPv4 address of a DNS server", t))?;
        if !out.contains(&ip) {
            out.push(ip);
        }
    }
    match out.len() {
        0 => Err(t("give at least one DNS server or switch this setting off").into()),
        1 | 2 => Ok(out),
        _ => Err(t("Windows accepts no more than two DNS servers per connection").into()),
    }
}

/// Server address as typed: "host" or "host:port" (IPv4 or a name). Returns the host
/// and the port, if any. IPv6 literals are not supported anywhere in this program.
pub fn parse_server(addr: &str) -> Result<(String, Option<u16>), String> {
    let a = addr.trim();
    if a.is_empty() {
        return Err(t("no server address given").into());
    }
    if a.contains('[') || a.contains(']') {
        return Err(t("IPv6 addresses are not supported yet").into());
    }
    match a.matches(':').count() {
        0 => Ok((a.to_string(), None)),
        1 => {
            let (h, p) = a.split_once(':').unwrap();
            if h.is_empty() {
                return Err(t("no server address before the port").into());
            }
            let port = p.parse::<u16>().ok().filter(|v| *v != 0).ok_or_else(|| trf!("invalid port “{}” (1-65535 needed)", p))?;
            Ok((h.to_string(), Some(port)))
        }
        _ => Err(t("IPv6 addresses are not supported yet (more than one “:” in the address)").into()),
    }
}

/// The host part of a stored address (what is resolved and routed); the address
/// itself when it cannot be parsed.
pub fn host_of(addr: &str) -> String {
    parse_server(addr).map(|(h, _)| h).unwrap_or_else(|_| addr.trim().to_string())
}

fn d_host() -> String {
    "1.1.1.1".into()
}
fn d_interval() -> u64 {
    15
}
fn d_threshold() -> u32 {
    4
}
fn d_port() -> u16 {
    25
}
fn d_security() -> String {
    "none".into()
}
fn d_subject() -> String {
    "VPN-alert".into()
}
fn d_stable() -> u32 {
    5
}
fn d_dial_failures() -> u32 {
    3
}

/// Connectivity probe: ICMP echo through the tunnel while a VPN is desired.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct MonitorCfg {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "d_host")]
    pub host: String,
    #[serde(default = "d_interval")]
    pub interval_s: u64,
    /// Consecutive failed probes before an alert is raised.
    #[serde(default = "d_threshold")]
    pub fail_threshold: u32,
}

impl Default for MonitorCfg {
    fn default() -> Self {
        Self { enabled: false, host: d_host(), interval_s: d_interval(), fail_threshold: d_threshold() }
    }
}

/// Which events produce a mail (only when mail is enabled at all).
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct MailEvents {
    /// "no connectivity" and "restored" from the ping monitor.
    #[serde(default = "yes")]
    pub outage: bool,
    /// Switched to a lower-priority profile.
    #[serde(default = "yes")]
    pub failover: bool,
    /// Returned to a higher-priority profile.
    #[serde(default = "yes")]
    pub failback: bool,
}

impl Default for MailEvents {
    fn default() -> Self {
        Self { outage: true, failover: true, failback: true }
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct MailCfg {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub smtp: String,
    #[serde(default = "d_port")]
    pub port: u16,
    /// "none" | "starttls" | "tls"
    #[serde(default = "d_security")]
    pub security: String,
    /// Empty = no authentication.
    #[serde(default)]
    pub user: String,
    #[serde(default)]
    pub from: String,
    #[serde(default)]
    pub to: Vec<String>,
    #[serde(default)]
    pub cc: Vec<String>,
    #[serde(default = "d_subject")]
    pub subject: String,
    #[serde(default)]
    pub events: MailEvents,
}

impl Default for MailCfg {
    fn default() -> Self {
        Self {
            enabled: false,
            smtp: String::new(),
            port: d_port(),
            security: d_security(),
            user: String::new(),
            from: String::new(),
            to: vec![],
            cc: vec![],
            subject: d_subject(),
            events: MailEvents::default(),
        }
    }
}

/// Automatic switching between profiles that have `auto` set.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct FailoverCfg {
    #[serde(default)]
    pub enabled: bool,
    /// Minutes of continuous successful ping through a probe tunnel before
    /// returning to a higher-priority profile.
    #[serde(default = "d_stable")]
    pub stable_minutes: u32,
    /// Failed dials of the current profile in a row before moving to the next.
    #[serde(default = "d_dial_failures")]
    pub dial_failures: u32,
    // Behaviour on a ping failure is fixed (no option): with `enabled` the engine
    // fails over to the next profile of the chain; with only one profile (or the automation
    // off) the tunnel is left alone and the monitor only alerts.
}

impl Default for FailoverCfg {
    fn default() -> Self {
        Self { enabled: false, stable_minutes: d_stable(), dial_failures: d_dial_failures() }
    }
}

/// Runtime view of the monitor/mail settings (password decrypted, memory only).
#[derive(Clone, Debug, Default)]
pub struct Settings {
    pub monitor: MonitorCfg,
    pub mail: MailCfg,
    pub mail_password: Option<String>,
}

#[derive(Serialize, Deserialize, Default, Clone, Debug)]
pub struct Config {
    #[serde(default)]
    pub profiles: Vec<Profile>,
    #[serde(default)]
    pub monitor: MonitorCfg,
    #[serde(default)]
    pub mail: MailCfg,
    #[serde(default)]
    pub failover: FailoverCfg,
    /// Starting values of new profiles (see ProfileDefaults).
    #[serde(default)]
    pub profile_defaults: ProfileDefaults,
}

#[derive(Serialize, Deserialize, Default, Clone, Debug)]
pub struct State {
    /// Profile that should be connected. None = admin wants VPN off.
    #[serde(default)]
    pub desired: Option<String>,
}

#[derive(Serialize, Deserialize, Debug)]
#[serde(tag = "cmd", rename_all = "snake_case")]
pub enum Request {
    /// Version/capabilities of the running service (for clients and support).
    Hello,
    Status,
    ListProfiles,
    Connect { profile: String },
    Disconnect,
    SaveProfile {
        name: String,
        addr: String,
        proto: Proto,
        #[serde(default)]
        user: String,
        pass: Option<String>,
        psk: Option<String>,
        default_gateway: Option<bool>,
        auto: Option<bool>,
        /// None keeps the stored value (new profile: on).
        #[serde(default)]
        dns_use: Option<bool>,
        #[serde(default)]
        dns: Option<String>,
        /// None keeps the stored value; Some("") = use the global ping host.
        #[serde(default)]
        ping_host: Option<String>,
    },
    DeleteProfile { name: String },
    /// Rename a profile; credentials, desired state and the phonebook entry follow.
    /// A connected profile reconnects under the new name.
    RenameProfile { name: String, new_name: String },
    /// Move a profile up (negative delta) or down in the priority list.
    MoveProfile { name: String, delta: i32 },
    GetSettings,
    SetMonitor { cfg: MonitorCfg },
    /// `password`: None keeps the stored one, Some("") clears it.
    SetMail { cfg: MailCfg, password: Option<String> },
    SetFailover { cfg: FailoverCfg },
    /// Quick master switch of the automation (keeps the chain and its settings).
    SetFailoverEnabled { enabled: bool },
    /// Quick per-profile participation switch (keeps credentials and everything else).
    SetAuto { name: String, auto: bool },
    /// Handled by the IPC layer (sends a real mail, reports the SMTP result).
    TestMail,
}

#[derive(Serialize, Deserialize, Debug)]
pub struct Response {
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<serde_json::Value>,
}

impl Response {
    pub fn ok(data: serde_json::Value) -> Self {
        Self { ok: true, error: None, data: Some(data) }
    }
    pub fn done() -> Self {
        Self { ok: true, error: None, data: None }
    }
    pub fn err(e: impl ToString) -> Self {
        Self { ok: false, error: Some(e.to_string()), data: None }
    }
}

/// Why a profile name cannot be used, in words for the administrator; `None` = fine.
/// The name becomes the `[section]` of the shared phonebook and a RAS entry name, so only
/// letters (any alphabet), digits, space and `. _ - ( ) +` are allowed: no `[ ] = ; " \ /`,
/// no control characters, no `~` (reserved for the probe entries).
pub fn name_problem(s: &str) -> Option<String> {
    if s.is_empty() {
        return Some(t("The profile name cannot be empty.").into());
    }
    if s.chars().count() > 64 {
        return Some(t("The profile name is too long (64 characters at most).").into());
    }
    if s.starts_with(' ') || s.ends_with(' ') {
        return Some(t("The profile name must not start or end with a space.").into());
    }
    if let Some(c) = s.chars().find(|c| !(c.is_alphanumeric() || matches!(c, ' ' | '.' | '_' | '-' | '(' | ')' | '+'))) {
        return Some(trf!("The character “{}” cannot be used in a profile name. Letters, digits, space and . _ - ( ) + are allowed", if c.is_control() { c.escape_default().to_string() } else { c.to_string() }));
    }
    None
}

pub fn valid_name(s: &str) -> bool {
    name_problem(s).is_none()
}

pub fn valid_addr(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 253
        && s.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | ':' | '_' | '[' | ']'))
}

#[cfg(test)]
mod addr_tests {
    use super::*;

    #[test]
    fn server_address_forms() {
        assert_eq!(parse_server("vpn.example.com"), Ok(("vpn.example.com".into(), None)));
        assert_eq!(parse_server(" 10.1.2.3 "), Ok(("10.1.2.3".into(), None)));
        assert_eq!(parse_server("vpn.example.com:4443"), Ok(("vpn.example.com".into(), Some(4443))));
        assert_eq!(parse_server("10.1.2.3:443"), Ok(("10.1.2.3".into(), Some(443))));
        assert!(parse_server("host:0").is_err());
        assert!(parse_server("host:65536").is_err());
        assert!(parse_server("host:abc").is_err());
        assert!(parse_server("host:").is_err());
        assert!(parse_server(":443").is_err());
        assert!(parse_server("[::1]:443").is_err());
        assert!(parse_server("fe80::1").is_err());
        assert!(parse_server("").is_err());
        assert_eq!(host_of("vpn.example.com:4443"), "vpn.example.com");
        assert_eq!(host_of("vpn.example.com"), "vpn.example.com");
    }

    #[test]
    fn dns_list_forms() {
        use std::net::Ipv4Addr;
        let a = Ipv4Addr::new(192, 0, 2, 53);
        let b = Ipv4Addr::new(192, 0, 2, 54);
        assert_eq!(parse_dns_list("192.0.2.53,192.0.2.54"), Ok(vec![a, b]));
        assert_eq!(parse_dns_list("192.0.2.53 ; 192.0.2.54"), Ok(vec![a, b]));
        assert_eq!(parse_dns_list("192.0.2.53,192.0.2.53"), Ok(vec![a]));
        assert!(parse_dns_list("").is_err());
        assert!(parse_dns_list("dns.local").is_err());
        assert!(parse_dns_list("1.1.1.1,8.8.8.8,9.9.9.9").is_err());
    }
}

#[cfg(test)]
mod name_tests {
    use super::*;

    #[test]
    fn brackets_and_cyrillic_are_fine() {
        for n in ["Офис (резерв)", "vpn-13 (SSTP)", "Москва+Киев", "a.b_c-d", "Ж"] {
            assert!(valid_name(n), "{n}");
        }
    }

    #[test]
    fn phonebook_breaking_characters_are_refused_with_a_reason() {
        for n in ["a[b]", "a]b", "a=b", "a;b", "a\"b", "a\\b", "a/b", "a\r\nb", "a~probe", "a\tb", " a", "a ", ""] {
            assert!(!valid_name(n), "{n:?}");
        }
        let why = name_problem("a[b").unwrap();
        assert!(why.contains('['), "{why}");
        assert!(name_problem(&"я".repeat(65)).is_some());
        assert!(name_problem(&"я".repeat(64)).is_none());
    }
}

impl Config {
    /// Failover without the ping monitor only reacts to a clean hang-up, never to a tunnel
    /// that is up but dead; the service refuses to switch the ping off under it. Configs
    /// saved before that rule can still hold the combination: repair it. True if changed.
    pub fn repair_ping_for_failover(&mut self) -> bool {
        if self.failover.enabled && !self.monitor.enabled {
            self.monitor.enabled = true;
            return true;
        }
        false
    }
}

#[cfg(test)]
mod config_repair_tests {
    use super::*;

    #[test]
    fn failover_without_ping_is_repaired_and_nothing_else_is_touched() {
        let mut c = Config::default();
        c.failover.enabled = true;
        c.monitor.enabled = false;
        assert!(c.repair_ping_for_failover());
        assert!(c.monitor.enabled);
        assert!(!c.repair_ping_for_failover(), "already fine: no change");
        let mut d = Config::default();
        d.monitor.enabled = false;
        assert!(!d.repair_ping_for_failover());
        assert!(!d.monitor.enabled, "ping off without failover stays off");
    }
}

/// A ping host for a profile: empty (use the global one), an IPv4 address or a host name.
/// IPv6 and `host:port` forms make no sense for an ICMP echo and are refused.
pub fn check_ping_host(s: &str) -> Result<(), String> {
    let s = s.trim();
    if s.is_empty() {
        return Ok(());
    }
    if !valid_addr(s) || s.contains(':') || s.contains('[') || s.contains(']') {
        return Err(t("Connectivity check host: give an IPv4 address or a name without a port."));
    }
    Ok(())
}

#[cfg(test)]
mod ping_host_tests {
    use super::*;

    #[test]
    fn ping_host_accepts_names_and_addresses_only() {
        for ok in ["", "  ", "1.1.1.1", "dc1.corp.local", "10.0.0.5 "] {
            assert!(check_ping_host(ok).is_ok(), "{ok:?}");
        }
        for bad in ["1.1.1.1:80", "[::1]", "::1", "a b", "x/y"] {
            assert!(check_ping_host(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn old_configs_without_the_field_load_with_the_global_host() {
        let p: Profile = serde_json::from_str(r#"{"name":"a","addr":"1.2.3.4","proto":"pptp"}"#).unwrap();
        assert_eq!(p.ping_host, "");
    }
}
