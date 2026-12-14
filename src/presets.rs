//! Presets: an administrator's starting values, put into `VpnWarden.ini` next to the MSI.
//!
//! The installer runs `vpnd apply-presets "<path of the MSI>"` while the service is stopped; the
//! file is read once, its values are written into the machine's configuration, and the file itself
//! is not kept (the MSI's copy stays where the administrator put it: protect it if it holds a
//! password). Nothing is applied if there is no such file.
//!
//! ```ini
//! [presets]
//! apply = initial            ; initial: the settings sections below only on the FIRST install on
//!                            ;   a machine (an upgrade leaves what is configured alone)
//!                            ; always:  on every install and upgrade (central management)
//! [profile-defaults]         ; starting values of NEW profiles: always applied, harmless
//! dns_use = yes
//! dns = 192.0.2.53,192.0.2.54
//! default_gateway = yes
//! ping_host =
//! [ping] [failover] [mail] [ui]   ; see the sample file
//! ```
//! Comment lines start with `;` or `#`; a comment must stand on its own line.
use crate::proto::{Config, FailoverCfg, MailCfg, MonitorCfg};
use std::collections::HashMap;

/// A parsed ini file: section (lower case) -> key (lower case) -> value.
#[derive(Debug, Default, Clone)]
pub struct Ini {
    sections: HashMap<String, HashMap<String, String>>,
}

impl Ini {
    pub fn parse(text: &str) -> Ini {
        let mut ini = Ini::default();
        let mut cur = String::new();
        for raw in text.lines() {
            let l = raw.trim().trim_start_matches('\u{feff}');
            if l.is_empty() || l.starts_with(';') || l.starts_with('#') {
                continue;
            }
            if let Some(name) = l.strip_prefix('[').and_then(|r| r.strip_suffix(']')) {
                cur = name.trim().to_ascii_lowercase();
                ini.sections.entry(cur.clone()).or_default();
            } else if let Some((k, v)) = l.split_once('=') {
                ini.sections.entry(cur.clone()).or_default().insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
            }
        }
        ini
    }

    pub fn has_section(&self, section: &str) -> bool {
        self.sections.contains_key(section)
    }

    /// The value, unless the key is missing or empty.
    pub fn get(&self, section: &str, key: &str) -> Option<&str> {
        self.sections.get(section).and_then(|s| s.get(key)).map(|v| v.as_str()).filter(|v| !v.is_empty())
    }

    /// A key that is present even when empty (an empty value means "clear it").
    pub fn get_raw(&self, section: &str, key: &str) -> Option<&str> {
        self.sections.get(section).and_then(|s| s.get(key)).map(|v| v.as_str())
    }

    pub fn get_bool(&self, section: &str, key: &str) -> Option<bool> {
        match self.get(section, key)?.to_ascii_lowercase().as_str() {
            "yes" | "true" | "on" | "1" => Some(true),
            "no" | "false" | "off" | "0" => Some(false),
            _ => None,
        }
    }

    pub fn get_num<T: std::str::FromStr>(&self, section: &str, key: &str) -> Option<T> {
        self.get(section, key)?.parse().ok()
    }

    pub fn get_list(&self, section: &str, key: &str) -> Option<Vec<String>> {
        self.get_raw(section, key).map(|v| v.split(|c| c == ',' || c == ';').map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect())
    }
}

/// Should the settings sections (ping, failover, mail, ui) be applied?
pub fn settings_apply(ini: &Ini, config_existed: bool) -> bool {
    match ini.get("presets", "apply").map(|s| s.to_ascii_lowercase()).as_deref() {
        Some("always") => true,
        _ => !config_existed,
    }
}

/// What applying the presets produced besides changes in the Config.
#[derive(Debug, Default, PartialEq)]
pub struct Outcome {
    /// Mail password to store encrypted (never kept in the Config).
    pub mail_password: Option<String>,
    /// Machine default language to write into ui.ini.
    pub language: Option<String>,
    /// Human-readable lines: what was applied, what was ignored and why.
    pub notes: Vec<String>,
}

/// Apply the presets to the configuration. `settings` says whether the settings sections count
/// (see `settings_apply`); profile defaults are always taken.
pub fn apply_to_config(cfg: &mut Config, ini: &Ini, settings: bool) -> Outcome {
    let mut out = Outcome::default();

    if ini.has_section("profile-defaults") {
        let d = &mut cfg.profile_defaults;
        let s = "profile-defaults";
        if let Some(v) = ini.get_bool(s, "dns_use") {
            d.dns_use = v;
        }
        if let Some(v) = ini.get_raw(s, "dns") {
            match crate::proto::parse_dns_list(v) {
                Ok(list) => d.dns = list.iter().map(|a| a.to_string()).collect::<Vec<_>>().join(","),
                Err(_) if v.trim().is_empty() => d.dns = String::new(),
                Err(e) => out.notes.push(format!("[profile-defaults] dns ignored: {e}")),
            }
        }
        if let Some(v) = ini.get_bool(s, "default_gateway") {
            d.default_gateway = v;
        }
        if let Some(v) = ini.get_raw(s, "ping_host") {
            match crate::proto::check_ping_host(v) {
                Ok(()) => d.ping_host = v.trim().to_string(),
                Err(e) => out.notes.push(format!("[profile-defaults] ping_host ignored: {e}")),
            }
        }
        if d.dns_use && d.dns.is_empty() {
            d.dns_use = false;
            out.notes.push("[profile-defaults] dns_use switched off: no DNS servers given".into());
        }
        out.notes.push("profile defaults applied".into());
    }

    if !settings {
        if ini.has_section("ping") || ini.has_section("failover") || ini.has_section("mail") || ini.has_section("ui") {
            out.notes.push("settings sections skipped: this machine is already configured (apply = initial)".into());
        }
        return out;
    }

    if ini.has_section("ping") {
        let m: &mut MonitorCfg = &mut cfg.monitor;
        if let Some(v) = ini.get_bool("ping", "enabled") {
            m.enabled = v;
        }
        if let Some(v) = ini.get("ping", "host") {
            match crate::proto::check_ping_host(v) {
                Ok(()) => m.host = v.to_string(),
                Err(e) => out.notes.push(format!("[ping] host ignored: {e}")),
            }
        }
        if let Some(v) = ini.get_num::<u64>("ping", "interval").filter(|v| *v >= 3) {
            m.interval_s = v;
        }
        if let Some(v) = ini.get_num::<u32>("ping", "threshold").filter(|v| *v >= 1) {
            m.fail_threshold = v;
        }
        out.notes.push("[ping] applied".into());
    }

    if ini.has_section("failover") {
        let f: &mut FailoverCfg = &mut cfg.failover;
        if let Some(v) = ini.get_bool("failover", "enabled") {
            f.enabled = v;
        }
        if let Some(v) = ini.get_num::<u32>("failover", "stable_minutes").filter(|v| (1..=240).contains(v)) {
            f.stable_minutes = v;
        }
        if let Some(v) = ini.get_num::<u32>("failover", "dial_failures").filter(|v| (1..=20).contains(v)) {
            f.dial_failures = v;
        }
        out.notes.push("[failover] applied".into());
    }

    if ini.has_section("mail") {
        let m: &mut MailCfg = &mut cfg.mail;
        let s = "mail";
        if let Some(v) = ini.get_bool(s, "enabled") {
            m.enabled = v;
        }
        if let Some(v) = ini.get(s, "smtp") {
            if v.chars().any(|c| c.is_control() || c.is_whitespace()) {
                out.notes.push("[mail] smtp ignored: not a host name".into());
            } else {
                m.smtp = v.to_string();
            }
        }
        if let Some(v) = ini.get_num::<u16>(s, "port").filter(|v| *v != 0) {
            m.port = v;
        }
        if let Some(v) = ini.get(s, "security").map(|v| v.to_ascii_lowercase()) {
            if matches!(v.as_str(), "none" | "starttls" | "tls") {
                m.security = v;
            } else {
                out.notes.push("[mail] security ignored: use none, starttls or tls".into());
            }
        }
        if let Some(v) = ini.get_raw(s, "user") {
            m.user = v.to_string();
        }
        if let Some(v) = ini.get_raw(s, "from") {
            m.from = v.to_string();
        }
        if let Some(v) = ini.get_list(s, "to") {
            m.to = v;
        }
        if let Some(v) = ini.get_list(s, "cc") {
            m.cc = v;
        }
        if let Some(v) = ini.get(s, "subject") {
            m.subject = v.to_string();
        }
        if let Some(list) = ini.get_list(s, "events") {
            let on = |e: &str| list.iter().any(|x| x.eq_ignore_ascii_case(e));
            m.events.outage = on("outage");
            m.events.failover = on("failover");
            m.events.failback = on("failback");
        }
        out.mail_password = ini.get(s, "password").map(|p| p.to_string());
        out.notes.push(if out.mail_password.is_some() { "[mail] applied (password stored encrypted)".into() } else { "[mail] applied".into() });
    }

    if let Some(v) = ini.get("ui", "language") {
        out.language = Some(v.to_string());
    }

    // the ping monitor is what notices a dead tunnel: failover cannot run without it
    if cfg.repair_ping_for_failover() {
        out.notes.push("the ping monitor was switched on: failover needs it".into());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proto::ProfileDefaults;

    const SAMPLE: &str = "\u{feff}; a comment\r\n[Presets]\r\napply = always\r\n\r\n[profile-defaults]\r\ndns_use = yes\r\ndns = 192.0.2.53, 192.0.2.54\r\nping_host = dc1.example.com\r\n\r\n\
        [ping]\r\nenabled = yes\r\nhost = 198.51.100.1\r\ninterval = 20\r\nthreshold = 3\r\n\r\n[failover]\r\nenabled = yes\r\nstable_minutes = 10\r\n\r\n\
        [mail]\r\nenabled = yes\r\nsmtp = mail.example.com\r\nport = 587\r\nsecurity = STARTTLS\r\nuser = robot\r\npassword = s3cr;et=x\r\nfrom = warden@example.com\r\nto = a@example.com, b@example.com\r\nevents = outage, failback\r\n\r\n[ui]\r\nlanguage = uk\r\n";

    #[test]
    fn the_ini_parser_reads_sections_keys_and_values_with_odd_characters() {
        let ini = Ini::parse(SAMPLE);
        assert_eq!(ini.get("presets", "apply"), Some("always"), "section and key names are case-insensitive");
        assert_eq!(ini.get("mail", "password"), Some("s3cr;et=x"), "a password may hold ; and =");
        assert_eq!(ini.get_list("mail", "to").unwrap(), vec!["a@example.com", "b@example.com"]);
        assert_eq!(ini.get_bool("ping", "enabled"), Some(true));
        assert_eq!(ini.get_num::<u64>("ping", "interval"), Some(20));
        assert!(ini.get("ping", "nothing").is_none());
    }

    #[test]
    fn the_whole_sample_lands_in_the_config() {
        let mut cfg = Config::default();
        let out = apply_to_config(&mut cfg, &Ini::parse(SAMPLE), true);
        assert!(cfg.profile_defaults.dns_use);
        assert_eq!(cfg.profile_defaults.dns, "192.0.2.53,192.0.2.54");
        assert_eq!(cfg.profile_defaults.ping_host, "dc1.example.com");
        assert!(cfg.profile_defaults.default_gateway);
        assert!(cfg.monitor.enabled && cfg.monitor.host == "198.51.100.1" && cfg.monitor.interval_s == 20 && cfg.monitor.fail_threshold == 3);
        assert!(cfg.failover.enabled && cfg.failover.stable_minutes == 10);
        assert!(cfg.mail.enabled && cfg.mail.smtp == "mail.example.com" && cfg.mail.port == 587 && cfg.mail.security == "starttls");
        assert_eq!(cfg.mail.to, vec!["a@example.com", "b@example.com"]);
        assert!(cfg.mail.events.outage && !cfg.mail.events.failover && cfg.mail.events.failback);
        assert_eq!(out.mail_password.as_deref(), Some("s3cr;et=x"));
        assert_eq!(out.language.as_deref(), Some("uk"));
        let json = serde_json::to_string(&cfg).unwrap();
        assert!(!json.contains("s3cr"), "the password must never end up in the config");
    }

    #[test]
    fn initial_leaves_a_configured_machine_alone_but_always_does_not() {
        let initial = Ini::parse("[presets]\r\napply = initial\r\n[ping]\r\nenabled = yes\r\n[profile-defaults]\r\ndns_use = no\r\n");
        assert!(settings_apply(&initial, false), "first install: apply");
        assert!(!settings_apply(&initial, true), "upgrade: skip the settings");
        assert!(!settings_apply(&Ini::parse("[ping]\r\nenabled = yes\r\n"), true), "initial is the default");
        assert!(settings_apply(&Ini::parse("[presets]\r\napply = always\r\n"), true));

        let mut cfg = Config::default();
        let out = apply_to_config(&mut cfg, &initial, false);
        assert!(!cfg.monitor.enabled, "settings sections skipped");
        assert!(out.notes.iter().any(|n| n.contains("skipped")));
    }

    #[test]
    fn bad_values_are_ignored_with_a_note_and_never_break_the_rest() {
        let ini = Ini::parse("[profile-defaults]\r\ndns_use = yes\r\ndns = not-an-ip\r\n[mail]\r\nsecurity = ssl\r\nsmtp = bad host\r\nport = 0\r\n[ping]\r\ninterval = 1\r\n");
        let mut cfg = Config::default();
        let out = apply_to_config(&mut cfg, &ini, true);
        assert!(!cfg.profile_defaults.dns_use, "DNS forced on without servers is switched off");
        assert_eq!(cfg.mail.security, "none");
        assert_eq!(cfg.mail.smtp, "");
        assert_eq!(cfg.monitor.interval_s, MonitorCfg::default().interval_s, "interval below 3 s ignored");
        assert!(out.notes.len() >= 3, "{:?}", out.notes);
    }

    #[test]
    fn failover_from_the_presets_switches_the_ping_monitor_on() {
        let mut cfg = Config::default();
        apply_to_config(&mut cfg, &Ini::parse("[failover]\r\nenabled = yes\r\n"), true);
        assert!(cfg.failover.enabled && cfg.monitor.enabled);
    }

    #[test]
    fn a_new_config_starts_with_empty_profile_defaults() {
        let d = Config::default().profile_defaults;
        assert_eq!(d, ProfileDefaults { dns_use: false, dns: String::new(), default_gateway: true, ping_host: String::new() });
    }
}
