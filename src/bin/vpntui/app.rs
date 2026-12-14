//! TUI state and key handling. Talks to the service through the `Api` trait so the
//! logic is testable without a service or a terminal.
use vpnm::i18n::t;
use vpnm::trf;
use crate::form::{Field, Form, FormAction};
use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use serde_json::Value;
use std::time::{Duration, Instant};
use vpnm::proto::{FailoverCfg, MailCfg, MailEvents, MonitorCfg, Proto, Request};

pub trait Api {
    fn call(&self, req: Request) -> Result<Value, String>;
    fn log_tail(&self) -> String;
}

/// Talks to the real service over the named pipe.
pub struct PipeApi;

impl Api for PipeApi {
    fn call(&self, req: Request) -> Result<Value, String> {
        let r = vpnm::client::call(&req).map_err(|e| format!("{:#}", e))?;
        if r.ok {
            Ok(r.data.unwrap_or(Value::Null))
        } else {
            Err(r.error.unwrap_or_else(|| t("error").into()))
        }
    }
    fn log_tail(&self) -> String {
        vpnm::logs::tail(400).unwrap_or_else(|e| e)
    }
}

pub enum Screen {
    Main,
    Help,
    Log { text: String, scroll: usize },
    Profile { form: Form, orig: Option<String> },
    Settings { form: Form },
    Confirm { text: String, name: String },
}

pub struct App {
    pub api: Box<dyn Api>,
    pub status: Value,
    pub profiles: Vec<Value>,
    /// Set while the service cannot be reached.
    pub conn_error: Option<String>,
    pub screen: Screen,
    pub sel: usize,
    pub toast: Option<(String, Instant)>,
    pub quit: bool,
}

/// Map a Cyrillic letter to the Latin key at the same physical position, so the
/// one-letter commands work on a Russian keyboard layout.
pub fn norm(c: char) -> char {
    const RU: &str = "йцукенгшщзхъфывапролджэячсмитьбю";
    const EN: &str = "qwertyuiop[]asdfghjkl;'zxcvbnm,.";
    let lc = c.to_lowercase().next().unwrap_or(c);
    // Ukrainian layout: the keys of ы and ъ carry і and ї
    match lc {
        'і' => return 's',
        'ї' => return ']',
        _ => {}
    }
    match RU.chars().position(|r| r == lc) {
        Some(i) => EN.chars().nth(i).unwrap_or(lc),
        None => lc,
    }
}

fn proto_index(s: &str) -> usize {
    match s {
        "l2tp" => 1,
        "pptp" => 2,
        "ikev2" => 3,
        _ => 0,
    }
}

fn index_proto(i: usize) -> Proto {
    match i {
        1 => Proto::L2tp,
        2 => Proto::Pptp,
        3 => Proto::Ikev2,
        _ => Proto::Sstp,
    }
}

pub fn proto_names() -> [String; 4] {
    ["SSTP".to_string(), "L2TP/IPsec".to_string(), "PPTP".to_string(), t("IKEv2 (untested)")]
}

impl App {
    pub fn new(api: Box<dyn Api>) -> Self {
        let mut a = Self {
            api,
            status: Value::Null,
            profiles: Vec::new(),
            conn_error: None,
            screen: Screen::Main,
            sel: 0,
            toast: None,
            quit: false,
        };
        a.refresh();
        a
    }

    pub fn toast(&mut self, msg: impl Into<String>) {
        self.toast = Some((msg.into(), Instant::now()));
    }

    pub fn toast_text(&self) -> Option<&str> {
        self.toast.as_ref().filter(|(_, t)| t.elapsed() < Duration::from_secs(6)).map(|(m, _)| m.as_str())
    }

    pub fn refresh(&mut self) {
        let st = self.api.call(Request::Status);
        let pl = self.api.call(Request::ListProfiles);
        match (st, pl) {
            (Ok(s), Ok(p)) => {
                self.status = s;
                self.profiles = p.as_array().cloned().unwrap_or_default();
                self.conn_error = None;
                if self.sel >= self.profiles.len() {
                    self.sel = self.profiles.len().saturating_sub(1);
                }
            }
            (Err(e), _) | (_, Err(e)) => self.conn_error = Some(e),
        }
    }

    fn selected(&self) -> Option<String> {
        self.profiles.get(self.sel).and_then(|p| p["name"].as_str()).map(String::from)
    }

    /// Send a command, refresh on success, toast the error otherwise.
    fn cmd(&mut self, req: Request) -> bool {
        match self.api.call(req) {
            Ok(_) => {
                self.refresh();
                true
            }
            Err(e) => {
                self.toast(e);
                false
            }
        }
    }

    // ------------------------------------------------------------ forms

    pub fn open_profile(&mut self, existing: Option<&Value>) {
        // starting values of a new profile: the machine's presets (empty unless an administrator set them)
        let d = self.status["defaults"].clone();
        let d_gw = d["default_gateway"].as_bool().unwrap_or(true);
        let d_dns_on = d["dns_use"].as_bool().unwrap_or(false);
        let d_dns = d["dns"].as_str().unwrap_or("").to_string();
        let d_ping = d["ping_host"].as_str().unwrap_or("").to_string();
        let g = |k: &str| existing.and_then(|p| p[k].as_str()).unwrap_or("").to_string();
        let proto = existing.and_then(|p| p["proto"].as_str()).map(proto_index).unwrap_or(0);
        let f = vec![
            Field::text(&t("Name"), &g("name")),
            Field::text(&t("Server"), &g("addr")),
            Field::choice(&t("Protocol"), &proto_names().iter().map(|s| s.as_str()).collect::<Vec<_>>(), proto),
            Field::text(&t("User name"), &g("user")),
            Field::secret(&t("Password"), &(if existing.is_some() { t("empty: unchanged") } else { String::new() })),
            Field::secret(&t("Pre-shared key PSK (L2TP/IKEv2)"), &(if existing.is_some() { t("empty: unchanged") } else { String::new() })),
            Field::check(&t("All traffic through the VPN"), existing.map(|p| p["default_gateway"].as_bool().unwrap_or(true)).unwrap_or(d_gw)),
            Field::check(&t("Takes part in auto-switching"), existing.map(|p| p["auto"].as_bool().unwrap_or(false)).unwrap_or(false)),
            Field::check(&t("Own DNS servers in the tunnel"), existing.map(|p| p["dns_use"].as_bool().unwrap_or(false)).unwrap_or(d_dns_on)),
            Field::text(
                &t("  DNS servers (up to two, comma separated)"),
                existing.and_then(|p| p["dns"].as_str()).unwrap_or(&d_dns),
            ),
            Field::text(&t("Check host (empty: the common one)"), existing.and_then(|p| p["ping_host"].as_str()).unwrap_or(&d_ping)),
        ];
        let title = if existing.is_some() { &t("Edit profile") } else { &t("New profile") };
        self.screen = Screen::Profile {
            form: Form::new(title, f, &t("Tab/↑↓ field · Space/←→ choice · F10 save · Esc cancel · Shift+Ins paste")),
            orig: existing.and_then(|p| p["name"].as_str()).map(String::from),
        };
    }

    pub fn open_settings(&mut self) {
        let s = match self.api.call(Request::GetSettings) {
            Ok(s) => s,
            Err(e) => {
                self.toast(e);
                return;
            }
        };
        let m = &s["monitor"];
        let f = &s["failover"];
        let c = &s["mail"];
        let ev = &c["events"];
        let list = |v: &Value| v.as_array().map(|a| a.iter().filter_map(|x| x.as_str()).collect::<Vec<_>>().join(", ")).unwrap_or_default();
        let sec = match c["security"].as_str().unwrap_or("none") {
            "starttls" => 1,
            "tls" => 2,
            _ => 0,
        };
        let fields = vec![
            Field::check(&t("Connectivity check (ping) on"), m["enabled"].as_bool().unwrap_or(false)),
            Field::text(&t("  Ping address"), m["host"].as_str().unwrap_or("")),
            Field::text(&t("  Interval, s"), &m["interval_s"].to_string()),
            Field::text(&t("  Consecutive failures threshold"), &m["fail_threshold"].to_string()),
            Field::check(&t("Auto-switching on"), f["enabled"].as_bool().unwrap_or(false)),
            Field::text(&t("  Return to the best one after, min"), &f["stable_minutes"].to_string()),
            Field::text(&t("  Failed dial attempts before switching"), &f["dial_failures"].to_string()),
            Field::check(&t("Mail alerts on"), c["enabled"].as_bool().unwrap_or(false)),
            Field::check(&t("  event: link lost / restored"), ev["outage"].as_bool().unwrap_or(true)),
            Field::check(&t("  event: switch to a reserve"), ev["failover"].as_bool().unwrap_or(true)),
            Field::check(&t("  event: return to the main one"), ev["failback"].as_bool().unwrap_or(true)),
            Field::text(&t("  SMTP server"), c["smtp"].as_str().unwrap_or("")),
            Field::text(&t("  Port"), &c["port"].to_string()),
            Field::choice(&t("  Security"), &[&t("no"), "STARTTLS", "TLS (SMTPS)"], sec),
            Field::text(&t("  User name (empty: no authentication)"), c["user"].as_str().unwrap_or("")),
            Field::secret(&t("  Password"), &(if s["mail_has_password"].as_bool().unwrap_or(false) { t("empty: unchanged") } else { String::new() })),
            Field::text(&t("  From"), c["from"].as_str().unwrap_or("")),
            Field::text(&t("  Subject"), c["subject"].as_str().unwrap_or("")),
            Field::text(&t("  To (comma separated)"), &list(&c["to"])),
            Field::text(&t("  Cc (comma separated)"), &list(&c["cc"])),
        ];
        self.screen = Screen::Settings {
            form: Form::new(&t("Settings"), fields, &t("↑↓ field · Space on/off · F10 save · F5 save+test mail · Esc back")),
        };
    }

    fn open_log(&mut self) {
        let text = self.api.log_tail();
        let n = text.lines().count();
        self.screen = Screen::Log { text, scroll: n.saturating_sub(18) };
    }

    // ------------------------------------------------------------ keys

    pub fn on_paste(&mut self, s: String) {
        match &mut self.screen {
            Screen::Profile { form, .. } | Screen::Settings { form } => form.paste(&s),
            _ => {}
        }
    }

    pub fn on_key(&mut self, k: KeyEvent) {
        match &self.screen {
            Screen::Main => self.key_main(k),
            Screen::Help => self.screen = Screen::Main,
            Screen::Log { .. } => self.key_log(k),
            Screen::Confirm { .. } => self.key_confirm(k),
            Screen::Profile { .. } => self.key_profile(k),
            Screen::Settings { .. } => self.key_settings(k),
        }
    }

    fn key_main(&mut self, k: KeyEvent) {
        let ctrl = k.modifiers.contains(KeyModifiers::CONTROL);
        let last = self.profiles.len().saturating_sub(1);
        match k.code {
            KeyCode::Up if ctrl => self.move_selected(-1),
            KeyCode::Down if ctrl => self.move_selected(1),
            KeyCode::Up => self.sel = self.sel.saturating_sub(1),
            KeyCode::Down => self.sel = (self.sel + 1).min(last),
            KeyCode::PageUp => self.sel = self.sel.saturating_sub(5),
            KeyCode::PageDown => self.sel = (self.sel + 5).min(last),
            KeyCode::Home => self.sel = 0,
            KeyCode::End => self.sel = last,
            KeyCode::Enter => {
                if let Some(n) = self.selected() {
                    self.cmd(Request::Connect { profile: n });
                }
            }
            KeyCode::Delete => self.ask_delete(),
            KeyCode::F(1) => self.screen = Screen::Help,
            KeyCode::Esc => self.quit = true,
            KeyCode::Char(' ') => self.toggle_auto(),
            KeyCode::Char(c) => match norm(c) {
                'q' => self.quit = true,
                'd' => {
                    self.cmd(Request::Disconnect);
                }
                'a' => self.open_profile(None),
                'e' => {
                    if let Some(p) = self.profiles.get(self.sel).cloned() {
                        self.open_profile(Some(&p));
                    }
                }
                'x' => self.ask_delete(),
                'f' => self.toggle_failover(),
                's' => self.open_settings(),
                'l' => self.open_log(),
                'r' => {
                    self.refresh();
                    self.toast(&t("Refreshed"));
                }
                '?' | '/' => self.screen = Screen::Help,
                '[' => self.move_selected(-1),
                ']' => self.move_selected(1),
                _ => {}
            },
            _ => {}
        }
    }

    fn move_selected(&mut self, delta: i32) {
        if let Some(n) = self.selected() {
            if self.cmd(Request::MoveProfile { name: n, delta }) {
                let last = self.profiles.len().saturating_sub(1) as i32;
                self.sel = (self.sel as i32 + delta).clamp(0, last) as usize;
            }
        }
    }

    fn toggle_auto(&mut self) {
        if let Some(p) = self.profiles.get(self.sel) {
            let name = p["name"].as_str().unwrap_or("").to_string();
            let on = !p["auto"].as_bool().unwrap_or(false);
            self.cmd(Request::SetAuto { name, auto: on });
        }
    }

    fn toggle_failover(&mut self) {
        let on = !self.status["failover"]["enabled"].as_bool().unwrap_or(false);
        self.cmd(Request::SetFailoverEnabled { enabled: on });
    }

    fn ask_delete(&mut self) {
        if let Some(n) = self.selected() {
            self.screen = Screen::Confirm { text: trf!("Delete profile “{}”? The password and key will be deleted too. (y/n)", n), name: n };
        }
    }

    fn key_confirm(&mut self, k: KeyEvent) {
        let yes = match k.code {
            KeyCode::Enter => Some(true),
            KeyCode::Esc => Some(false),
            KeyCode::Char(c) => match norm(c) {
                'y' => Some(true),
                'n' => Some(false),
                _ => None,
            },
            _ => None,
        };
        let Some(yes) = yes else { return };
        let Screen::Confirm { name, .. } = std::mem::replace(&mut self.screen, Screen::Main) else { return };
        if yes {
            self.cmd(Request::DeleteProfile { name });
        }
    }

    fn key_log(&mut self, k: KeyEvent) {
        let Screen::Log { text, scroll } = &mut self.screen else { return };
        let n = text.lines().count();
        match k.code {
            KeyCode::Esc | KeyCode::Enter => self.screen = Screen::Main,
            KeyCode::Up => *scroll = scroll.saturating_sub(1),
            KeyCode::Down => *scroll = (*scroll + 1).min(n.saturating_sub(1)),
            KeyCode::PageUp => *scroll = scroll.saturating_sub(15),
            KeyCode::PageDown => *scroll = (*scroll + 15).min(n.saturating_sub(1)),
            KeyCode::Home => *scroll = 0,
            KeyCode::End => *scroll = n.saturating_sub(18),
            KeyCode::Char(c) if matches!(norm(c), 'q' | 'l') => self.screen = Screen::Main,
            _ => {}
        }
    }

    fn key_profile(&mut self, k: KeyEvent) {
        let action = match &mut self.screen {
            Screen::Profile { form, .. } => form.handle_key(k),
            _ => return,
        };
        match action {
            FormAction::Cancel => self.screen = Screen::Main,
            FormAction::Save => self.save_profile(),
            _ => {}
        }
    }

    pub fn save_profile(&mut self) {
        let Screen::Profile { form, orig } = &mut self.screen else { return };
        let f = &form.fields;
        let name = f[0].text.trim().to_string();
        let proto_i = f[2].choice;
        let proto = index_proto(proto_i);
        let pass = f[4].text.clone();
        let psk = f[5].text.clone();
        let req = Request::SaveProfile {
            name: name.clone(),
            addr: f[1].text.trim().to_string(),
            proto,
            user: f[3].text.trim().to_string(),
            pass: if pass.is_empty() { None } else { Some(pass) },
            psk: if matches!(proto, Proto::L2tp | Proto::Ikev2) && !psk.is_empty() { Some(psk) } else { None },
            default_gateway: Some(f[6].checked),
            auto: Some(f[7].checked),
            dns_use: Some(f[8].checked),
            dns: Some(f[9].text.trim().to_string()),
            ping_host: Some(f[10].text.trim().to_string()),
        };
        let orig_name = orig.clone();
        // Renamed while editing: move the profile first, then store the rest under the new name.
        if let Some(o) = orig_name {
            if o != name {
                if let Err(e) = self.api.call(Request::RenameProfile { name: o, new_name: name.clone() }) {
                    self.set_form_error(e);
                    return;
                }
                if let Screen::Profile { orig, .. } = &mut self.screen {
                    *orig = Some(name.clone());
                }
            }
        }
        match self.api.call(req) {
            Ok(_) => {
                self.screen = Screen::Main;
                self.refresh();
                if let Some(i) = self.profiles.iter().position(|p| p["name"].as_str() == Some(name.as_str())) {
                    self.sel = i;
                }
                self.toast(&t("Profile saved"));
            }
            Err(e) => self.set_form_error(e),
        }
    }

    fn set_form_error(&mut self, e: String) {
        match &mut self.screen {
            Screen::Profile { form, .. } | Screen::Settings { form } => form.error = Some(e),
            _ => {}
        }
    }

    fn key_settings(&mut self, k: KeyEvent) {
        let action = match &mut self.screen {
            Screen::Settings { form } => form.handle_key(k),
            _ => return,
        };
        match action {
            FormAction::Cancel => self.screen = Screen::Main,
            FormAction::Save => {
                if self.save_settings() {
                    self.screen = Screen::Main;
                    self.refresh();
                    self.toast(&t("Settings saved"));
                }
            }
            FormAction::Extra => {
                if self.save_settings() {
                    match self.api.call(Request::TestMail) {
                        Ok(_) => self.toast(&t("Test mail sent")),
                        Err(e) => self.set_form_error(trf!("mail not sent: {}", e)),
                    }
                }
            }
            FormAction::None => {}
        }
    }

    /// Validate the settings form and send the three settings requests.
    pub fn save_settings(&mut self) -> bool {
        let Screen::Settings { form } = &self.screen else { return false };
        let f = &form.fields;
        let num = |i: usize, what: &str| f[i].text.trim().parse::<u64>().map_err(|_| trf!("{}: a whole number is needed", what));
        let parsed = (|| -> Result<(MonitorCfg, FailoverCfg, MailCfg, Option<String>), String> {
            let monitor = MonitorCfg {
                enabled: f[0].checked,
                host: f[1].text.trim().to_string(),
                interval_s: num(2, &t("Interval"))?,
                fail_threshold: num(3, &t("Failure threshold"))? as u32,
            };
            let failover = FailoverCfg { enabled: f[4].checked, stable_minutes: num(5, &t("Minutes"))? as u32, dial_failures: num(6, &t("Dial attempts"))? as u32 };
            let list = |s: &str| s.split(',').map(|x| x.trim().to_string()).filter(|x| !x.is_empty()).collect::<Vec<_>>();
            let mail = MailCfg {
                enabled: f[7].checked,
                events: MailEvents { outage: f[8].checked, failover: f[9].checked, failback: f[10].checked },
                smtp: f[11].text.trim().to_string(),
                port: f[12].text.trim().parse::<u16>().map_err(|_| t("Port: a number 1-65535 is needed").to_string())?,
                security: ["none", "starttls", "tls"][f[13].choice.min(2)].to_string(),
                user: f[14].text.trim().to_string(),
                from: f[16].text.trim().to_string(),
                subject: if f[17].text.trim().is_empty() { "VPN-alert".to_string() } else { f[17].text.trim().to_string() },
                to: list(&f[18].text),
                cc: list(&f[19].text),
            };
            let pw = if f[15].text.is_empty() { None } else { Some(f[15].text.clone()) };
            Ok((monitor, failover, mail, pw))
        })();
        let (monitor, failover, mail, pw) = match parsed {
            Ok(v) => v,
            Err(e) => {
                self.set_form_error(e);
                return false;
            }
        };
        // failover first: switching both off in one save must not trip the "no ping without automation" rule
        for req in [Request::SetFailover { cfg: failover }, Request::SetMonitor { cfg: monitor }, Request::SetMail { cfg: mail, password: pw }] {
            if let Err(e) = self.api.call(req) {
                self.set_form_error(e);
                return false;
            }
        }
        // the password has been stored: do not keep it in the form
        if let Screen::Settings { form } = &mut self.screen {
            form.fields[15].text.clear();
            form.error = None;
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crossterm::event::KeyEvent;
    use serde_json::json;
    use std::cell::RefCell;
    use std::rc::Rc;

    struct Mock {
        log: Rc<RefCell<Vec<String>>>,
        fail_rename: bool,
    }

    impl Api for Mock {
        fn call(&self, req: Request) -> Result<Value, String> {
            self.log.borrow_mut().push(format!("{:?}", req));
            match req {
                Request::Status => Ok(json!({"desired": null, "phase": "idle", "failover": {"enabled": true, "chain": ["a", "b"]}})),
                Request::ListProfiles => Ok(json!([
                    {"name": "a", "addr": "1.1.1.1", "proto": "sstp", "user": "u", "auto": true, "rank": 1, "default_gateway": true},
                    {"name": "b", "addr": "2.2.2.2", "proto": "l2tp", "user": "v", "auto": false, "rank": null, "default_gateway": true}
                ])),
                Request::RenameProfile { .. } if self.fail_rename => Err("name taken".into()),
                Request::GetSettings => Ok(json!({"monitor": {"enabled": true, "host": "1.1.1.1", "interval_s": 15, "fail_threshold": 4},
                    "failover": {"enabled": true, "stable_minutes": 5, "dial_failures": 3},
                    "mail": {"enabled": false, "smtp": "", "port": 25, "security": "none", "user": "", "from": "", "to": [], "cc": [], "subject": "VPN-alert",
                             "events": {"outage": true, "failover": true, "failback": true}},
                    "mail_has_password": false})),
                _ => Ok(Value::Null),
            }
        }
        fn log_tail(&self) -> String {
            "line1\nline2".into()
        }
    }

    fn app(fail_rename: bool) -> (App, Rc<RefCell<Vec<String>>>) {
        let log = Rc::new(RefCell::new(Vec::new()));
        let a = App::new(Box::new(Mock { log: log.clone(), fail_rename }));
        log.borrow_mut().clear();
        (a, log)
    }

    fn press(a: &mut App, c: KeyCode) {
        a.on_key(KeyEvent::new(c, KeyModifiers::NONE));
    }

    fn sent(log: &Rc<RefCell<Vec<String>>>) -> Vec<String> {
        log.borrow().iter().filter(|l| !l.starts_with("Status") && !l.starts_with("ListProfiles")).cloned().collect()
    }

    #[test]
    fn russian_layout_letters_map_to_the_same_commands() {
        assert_eq!(norm('в'), 'd');
        assert_eq!(norm('й'), 'q');
        assert_eq!(norm('ы'), 's');
        assert_eq!(norm('х'), '[');
        assert_eq!(norm('ъ'), ']');
        assert_eq!(norm('Д'), 'l');
        assert_eq!(norm('y'), 'y');
    }

    #[test]
    fn enter_connects_the_selected_profile_and_d_disconnects() {
        let (mut a, log) = app(false);
        press(&mut a, KeyCode::Down);
        press(&mut a, KeyCode::Enter);
        press(&mut a, KeyCode::Char('в')); // 'd' on a Russian layout
        let s = sent(&log);
        assert!(s[0].contains("Connect") && s[0].contains("\"b\""), "{:?}", s);
        assert!(s[1].contains("Disconnect"), "{:?}", s);
    }

    #[test]
    fn space_toggles_auto_and_brackets_move_priority() {
        let (mut a, log) = app(false);
        press(&mut a, KeyCode::Char(' '));
        press(&mut a, KeyCode::Char(']'));
        let s = sent(&log);
        assert!(s[0].contains("SetAuto") && s[0].contains("auto: false"), "{:?}", s);
        assert!(s[1].contains("MoveProfile") && s[1].contains("delta: 1"), "{:?}", s);
    }

    #[test]
    fn delete_asks_for_confirmation_first() {
        let (mut a, log) = app(false);
        press(&mut a, KeyCode::Char('x'));
        assert!(sent(&log).is_empty());
        press(&mut a, KeyCode::Char('т')); // n: no
        assert!(sent(&log).is_empty());
        press(&mut a, KeyCode::Char('x'));
        press(&mut a, KeyCode::Char('н')); // y: yes
        assert!(sent(&log)[0].contains("DeleteProfile"));
    }

    #[test]
    fn renaming_in_the_edit_form_renames_first_then_saves() {
        let (mut a, log) = app(false);
        press(&mut a, KeyCode::Char('e'));
        if let Screen::Profile { form, .. } = &mut a.screen {
            form.fields[0].text = "renamed".into();
        }
        a.save_profile();
        let s = sent(&log);
        assert!(s[0].contains("RenameProfile") && s[0].contains("renamed"), "{:?}", s);
        assert!(s[1].contains("SaveProfile") && s[1].contains("\"renamed\""), "{:?}", s);
        assert!(matches!(a.screen, Screen::Main));
    }

    #[test]
    fn failed_rename_keeps_the_form_open_with_the_error() {
        let (mut a, log) = app(true);
        press(&mut a, KeyCode::Char('e'));
        if let Screen::Profile { form, .. } = &mut a.screen {
            form.fields[0].text = "taken".into();
        }
        a.save_profile();
        assert!(sent(&log).iter().all(|l| !l.contains("SaveProfile")));
        match &a.screen {
            Screen::Profile { form, .. } => assert_eq!(form.error.as_deref(), Some("name taken")),
            _ => panic!("the form must stay open"),
        }
    }

    #[test]
    fn pasting_a_password_into_the_new_profile_form_is_stored_on_save() {
        let (mut a, log) = app(false);
        press(&mut a, KeyCode::Char('a'));
        if let Screen::Profile { form, .. } = &mut a.screen {
            form.fields[0].text = "new".into();
            form.fields[1].text = "srv".into();
            form.cur = 4;
        }
        a.on_paste("p@ss#word-123\r\n".into());
        a.save_profile();
        let s = sent(&log);
        assert!(s[0].contains("SaveProfile") && s[0].contains("p@ss#word-123"), "{:?}", s);
    }

    #[test]
    fn settings_form_rejects_bad_numbers_and_sends_three_requests_when_valid() {
        let (mut a, log) = app(false);
        press(&mut a, KeyCode::Char('s'));
        if let Screen::Settings { form } = &mut a.screen {
            form.fields[2].text = "abc".into();
        }
        assert!(!a.save_settings());
        assert!(sent(&log).iter().all(|l| !l.contains("SetMonitor")));
        if let Screen::Settings { form } = &mut a.screen {
            form.fields[2].text = "15".into();
        }
        assert!(a.save_settings());
        let s = sent(&log);
        assert!(s.iter().any(|l| l.contains("SetMonitor")) && s.iter().any(|l| l.contains("SetFailover")) && s.iter().any(|l| l.contains("SetMail")));
    }
}
