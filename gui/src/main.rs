#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]
//! VPN Warden GUI. Holds no state of its own: a poller thread asks vpnd over the
//! named pipe once a second and pushes the result into the Slint window.

mod demo;

use slint::Model;
use vpnm::i18n::t;
use vpnm::trf;
use serde_json::Value;
use slint::{ModelRc, SharedString, VecModel, Weak};
use std::sync::Mutex;
use std::time::Duration;
use vpnm::client::call;
use vpnm::proto::{FailoverCfg, MailCfg, MailEvents, MonitorCfg, Proto, Request};

slint::include_modules!();

/// Last rendered (status, profiles) JSON, to skip redundant model updates.
static LAST: Mutex<(String, String)> = Mutex::new((String::new(), String::new()));
/// Failover chain from the last status (top = main profile), for "resume automation".
static CHAIN: Mutex<Vec<String>> = Mutex::new(Vec::new());
/// Names of the profile rows as last shown, to notice that the service confirmed a new order.
static LIST_ORDER: Mutex<Vec<String>> = Mutex::new(Vec::new());

/// Force the next refresh to re-render (e.g. a checkbox the user flipped whose
/// request failed must snap back to the real state).
fn invalidate() {
    *LAST.lock().unwrap() = (String::new(), String::new());
}

fn api(req: &Request) -> Result<Value, String> {
    if demo::enabled() {
        return demo::answer(req);
    }
    let r = call(req).map_err(|e| format!("{:#}", e))?;
    if r.ok {
        Ok(r.data.unwrap_or(Value::Null))
    } else {
        Err(r.error.unwrap_or_else(|| t("error").into()))
    }
}

fn proto_index(s: &str) -> i32 {
    match s {
        "sstp" => 0,
        "l2tp" => 1,
        "pptp" => 2,
        "ikev2" => 3,
        _ => 0,
    }
}

fn index_proto(i: i32) -> Proto {
    match i {
        1 => Proto::L2tp,
        2 => Proto::Pptp,
        3 => Proto::Ikev2,
        _ => Proto::Sstp,
    }
}

fn proto_label(s: &str) -> &'static str {
    match s {
        "sstp" => "SSTP",
        "l2tp" => "L2TP/IPsec",
        "pptp" => "PPTP",
        "ikev2" => "IKEv2",
        _ => "?",
    }
}

fn security_index(s: &str) -> i32 {
    match s {
        "starttls" => 1,
        "tls" => 2,
        _ => 0,
    }
}

fn security_name(i: i32) -> &'static str {
    match i {
        1 => "starttls",
        2 => "tls",
        _ => "none",
    }
}

/// (kind, title, subtitle): 0 off, 1 connected, 2 dialing, 3 error/waiting
fn hero(st: &Value) -> (i32, String, String) {
    let Some(desired) = st["desired"].as_str() else {
        return (0, t("VPN is off").into(), t("It will not come up by itself, not even after a reboot.").into());
    };
    let err = st["last_error"].as_str().unwrap_or("");
    match st["phase"].as_str().unwrap_or("") {
        "connected" => (
            1,
            trf!("Connected: {}", desired),
            t("The connection belongs to the service.").into(),
        ),
        "dialing" => (
            2,
            trf!("Connecting: {}…", desired),
            if err.is_empty() { String::new() } else { trf!("Previous attempt: {}", err) },
        ),
        _ => (
            3,
            trf!("Not connected: {}", desired),
            trf!(
                "{} · retry in {} s",
                if err.is_empty() { t("waiting") } else { err.to_string() },
                st["retry_in_s"].as_u64().unwrap_or(0)
            ),
        ),
    }
}

/// Detail lines of the status panel: the ping check, the automatic-switching state
/// and the probes of better profiles.
fn failover_text(st: &Value) -> String {
    let mut lines: Vec<String> = Vec::new();
    if let Some(ws) = st["warnings"].as_array() {
        for w in ws {
            match w["code"].as_str().unwrap_or("") {
                "pbk_conflict" => {
                    let names: Vec<&str> = w["names"].as_array().map(|a| a.iter().filter_map(|x| x.as_str()).collect()).unwrap_or_default();
                    lines.push(trf!(
                        "Warning: the Windows phonebook already has connections with the same names ({}) not created by this program. They are untouched, rename the profile.",
                        names.join(", ")
                    ));
                }
                "server_route" => {} // grouped below: one line per gateway
                "server_unresolved" => lines.push(trf!(
                    "Cannot determine the address of VPN server “{}” (profile {}): check the DNS servers and the name.",
                    w["host"].as_str().unwrap_or("?"),
                    w["profile"].as_str().unwrap_or("?")
                )),
                "server_no_route" => {
                    let server = w["server"].as_str().unwrap_or("?");
                    let n = w["gateways"].as_u64().unwrap_or(0);
                    lines.push(if n == 0 {
                        trf!("No route to VPN server {} ({}) and this machine has no gateway. Add a route by hand.", server, w["profile"].as_str().unwrap_or("?"))
                    } else {
                        trf!(
                            "No route to VPN server {} ({}) and there are several gateways ({}): cannot choose. Add by hand: route -p add {} mask 255.255.255.255 <gateway>",
                            server, w["profile"].as_str().unwrap_or("?"), n, server
                        )
                    });
                }
                _ => {}
            }
        }
        // routes we added: only the essence, one line per gateway
        let mut routes: Vec<(String, Vec<String>)> = Vec::new();
        for w in ws.iter().filter(|w| w["code"] == "server_route") {
            let via = w["via"].as_str().unwrap_or("?").to_string();
            let server = w["server"].as_str().unwrap_or("?").to_string();
            match routes.iter_mut().find(|(v, _)| *v == via) {
                Some((_, l)) => l.push(server),
                None => routes.push((via, vec![server])),
            }
        }
        for (via, servers) in routes {
            lines.push(trf!("Route to {} via {}", servers.join(", "), via));
        }
    }
    let ping = &st["ping"];
    if ping["active"].as_bool().unwrap_or(false) {
        let host = ping["host"].as_str().unwrap_or("?");
        lines.push(match ping["last_ok"].as_bool() {
            None => trf!("Connectivity check (ping {}): first probe…", host),
            Some(true) => trf!("Connectivity check (ping {}): replies", host),
            Some(false) => trf!(
                "Connectivity check (ping {}): no reply, {} of {}",
                host,
                ping["fails"].as_u64().unwrap_or(0),
                ping["threshold"].as_u64().unwrap_or(0)
            ),
        });
    }
    let f = &st["failover"];
    if f["enabled"].as_bool().unwrap_or(false) {
        lines.push(failover_lines(st));
    }
    lines.join("\n")
}

fn failover_lines(st: &Value) -> String {
    let f = &st["failover"];
    let chain: Vec<&str> = f["chain"].as_array().map(|a| a.iter().filter_map(|x| x.as_str()).collect()).unwrap_or_default();
    let mut s = if chain.is_empty() {
        t("Auto-switching is on, but no profile has the “auto” mark.").to_string()
    } else if f["auto"].as_bool().unwrap_or(false) {
        trf!("Auto-switching: {}", chain.join(" → "))
    } else if st["desired"].is_null() {
        trf!("Auto-switching is on ({}). VPN is off: press “Connect” on a profile of the chain.", chain.join(" → "))
    } else {
        t("Automation is paused: a profile outside the chain is selected. Other profiles are neither switched to nor checked.").to_string()
    };
    let window = f["window_s"].as_u64().unwrap_or(0);
    if let Some(probes) = f["probes"].as_array() {
        // The panel reserves room for four lines: ping, chain, and two probe lines.
        for p in probes.iter().take(2) {
            let name = p["profile"].as_str().unwrap_or("?");
            let state = match p["state"].as_str().unwrap_or("") {
                "connected" => trf!("stable {} of {} s", p["stable_s"].as_u64().unwrap_or(0), window),
                "dialing" => t("connecting").to_string(),
                _ => {
                    let retry = p["retry_in_s"].as_u64().unwrap_or(0);
                    match (p["error_code"].as_str(), p["error"].as_str()) {
                        (Some("no_route"), _) => trf!(
                            "check impossible: the server is reachable only through a working VPN, there is no route around the tunnels; retry in {} s",
                            retry
                        ),
                        (Some("no_dns"), _) => trf!(
                            "check impossible: the server address cannot be determined (put an IP address in the profile); retry in {} s",
                            retry
                        ),
                        (_, Some(e)) => trf!("unreachable ({}), retry in {} s", e, retry),
                        _ => t("waiting").to_string(),
                    }
                }
            };
            s.push_str(&trf!("\nCheck “{}”: {}", name, state));
        }
        if probes.len() > 2 {
            s.push_str(&trf!("\n…and more checks: {}", probes.len() - 2));
        }
    }
    s
}

fn apply(ui: &MainWindow, st: &Value, profiles: &Value) {
    ui.set_service_ok(true);
    ui.set_banner(SharedString::new());
    let key = (st.to_string(), profiles.to_string());
    {
        let mut last = LAST.lock().unwrap();
        if *last == key {
            return;
        }
        *last = key;
    }
    let (kind, title, sub) = hero(st);
    ui.set_hero_kind(kind);
    ui.set_hero_title(title.into());
    ui.set_hero_sub(sub.into());
    ui.set_failover_text(failover_text(st).into());
    let f = &st["failover"];
    let fo_on = f["enabled"].as_bool().unwrap_or(false);
    let chain: Vec<String> =
        f["chain"].as_array().map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect()).unwrap_or_default();
    ui.set_failover_on(fo_on);
    // starting values of a new profile: the machine's presets (or empty)
    let d = &st["defaults"];
    ui.set_def_dns_on(d["dns_use"].as_bool().unwrap_or(false));
    ui.set_def_dns(d["dns"].as_str().unwrap_or("").into());
    ui.set_def_gw(d["default_gateway"].as_bool().unwrap_or(true));
    ui.set_def_ping_host(d["ping_host"].as_str().unwrap_or("").into());
    ui.set_resume_visible(fo_on && !f["auto"].as_bool().unwrap_or(false) && !st["desired"].is_null() && !chain.is_empty());
    *CHAIN.lock().unwrap() = chain;

    let desired = st["desired"].as_str();
    let phase = st["phase"].as_str().unwrap_or("");
    let rows: Vec<ProfileRow> = profiles
        .as_array()
        .map(|a| a.as_slice())
        .unwrap_or(&[])
        .iter()
        .map(|p| {
            let name = p["name"].as_str().unwrap_or("");
            let proto = p["proto"].as_str().unwrap_or("");
            let state = if desired == Some(name) {
                match phase {
                    "connected" => "connected",
                    "dialing" => "dialing",
                    _ => "waiting",
                }
            } else {
                ""
            };
            ProfileRow {
                name: name.into(),
                addr: p["addr"].as_str().unwrap_or("").into(),
                proto: proto_label(proto).into(),
                proto_index: proto_index(proto),
                user: p["user"].as_str().unwrap_or("").into(),
                has_password: p["has_password"].as_bool().unwrap_or(false),
                default_gateway: p["default_gateway"].as_bool().unwrap_or(true),
                untested: proto == "ikev2",
                state: state.into(),
                auto: p["auto"].as_bool().unwrap_or(false),
                rank: p["rank"].as_u64().unwrap_or(0) as i32,
                dns_use: p["dns_use"].as_bool().unwrap_or(false),
                dns: p["dns"].as_str().unwrap_or("").into(),
                ping_host: p["ping_host"].as_str().unwrap_or("").into(),
            }
        })
        .collect();
    // A row in the user's hand must not be destroyed under the mouse: rebuilding the list
    // (every refresh does) is postponed until it is dropped.
    let dragging = ui.get_drag_from() >= 0 && !ui.get_drag_settle();
    if !dragging {
        let names: Vec<String> = rows.iter().map(|r| r.name.to_string()).collect();
        let changed = {
            let mut o = LIST_ORDER.lock().unwrap();
            let c = *o != names;
            *o = names;
            c
        };
        ui.set_profiles(ModelRc::new(VecModel::from(rows)));
        // dropped, and the service has confirmed the new order: the rows are already
        // where they belong, hand the layout back to the list
        if ui.get_drag_settle() && changed {
            ui.set_drag_from(-1);
            ui.set_drag_settle(false);
        }
    }
}

fn fetch() -> Result<(Value, Value), String> {
    Ok((api(&Request::Status)?, api(&Request::ListProfiles)?))
}

fn refresh(weak: Weak<MainWindow>) {
    let res = fetch();
    let _ = weak.upgrade_in_event_loop(move |ui| match res {
        Ok((st, pl)) => apply(&ui, &st, &pl),
        Err(e) => {
            ui.set_service_ok(false);
            ui.set_banner(e.into());
        }
    });
}

fn toast(weak: &Weak<MainWindow>, msg: String) {
    let _ = weak.upgrade_in_event_loop(move |ui| ui.set_toast(msg.into()));
}

/// Fire a command on a worker thread, toast an error, refresh afterwards.
fn spawn_cmd(weak: Weak<MainWindow>, req: Request) {
    std::thread::spawn(move || {
        if let Err(e) = api(&req) {
            toast(&weak, e);
        }
        invalidate();
        refresh(weak);
    });
}

fn load_settings(weak: Weak<MainWindow>) {
    std::thread::spawn(move || match api(&Request::GetSettings) {
        Ok(s) => {
            let _ = weak.upgrade_in_event_loop(move |ui| {
                let m = &s["monitor"];
                ui.set_mon_enabled(m["enabled"].as_bool().unwrap_or(false));
                ui.set_mon_host(m["host"].as_str().unwrap_or("").into());
                ui.set_mon_interval(m["interval_s"].to_string().into());
                ui.set_mon_threshold(m["fail_threshold"].to_string().into());
                let c = &s["mail"];
                ui.set_mail_enabled(c["enabled"].as_bool().unwrap_or(false));
                ui.set_mail_smtp(c["smtp"].as_str().unwrap_or("").into());
                ui.set_mail_port(c["port"].to_string().into());
                ui.set_mail_security(security_index(c["security"].as_str().unwrap_or("none")));
                ui.set_mail_user(c["user"].as_str().unwrap_or("").into());
                ui.set_mail_from(c["from"].as_str().unwrap_or("").into());
                ui.set_mail_subject(c["subject"].as_str().unwrap_or("").into());
                let list = |v: &Value| {
                    v.as_array()
                        .map(|a| a.iter().filter_map(|x| x.as_str()).collect::<Vec<_>>().join(", "))
                        .unwrap_or_default()
                };
                ui.set_mail_to(list(&c["to"]).into());
                ui.set_mail_cc(list(&c["cc"]).into());
                let ev = &c["events"];
                ui.set_mail_ev_outage(ev["outage"].as_bool().unwrap_or(true));
                ui.set_mail_ev_failover(ev["failover"].as_bool().unwrap_or(true));
                ui.set_mail_ev_failback(ev["failback"].as_bool().unwrap_or(true));
                let f = &s["failover"];
                ui.set_fo_enabled(f["enabled"].as_bool().unwrap_or(false));
                ui.set_fo_stable(f["stable_minutes"].to_string().into());
                ui.set_fo_dialfail(f["dial_failures"].to_string().into());
                ui.set_mail_pass(SharedString::new());
                ui.set_mail_pass_hint(if s["mail_has_password"].as_bool().unwrap_or(false) { t("unchanged") } else { String::new() }.into());
            });
        }
        Err(e) => toast(&weak, e),
    });
}

fn load_log(weak: Weak<MainWindow>) {
    std::thread::spawn(move || {
        let text = vpnm::logs::tail(300).unwrap_or_else(|e| e);
        let text = if text.is_empty() { t("(empty)").to_string() } else { text };
        let _ = weak.upgrade_in_event_loop(move |ui| ui.set_log_text(text.into()));
    });
}

fn split_list(s: &str) -> Vec<String> {
    s.split(',').map(|x| x.trim().to_string()).filter(|x| !x.is_empty()).collect()
}

fn read_monitor(ui: &MainWindow) -> Result<MonitorCfg, String> {
    Ok(MonitorCfg {
        enabled: ui.get_mon_enabled(),
        host: ui.get_mon_host().trim().to_string(),
        interval_s: ui.get_mon_interval().trim().parse().map_err(|_| t("Interval: a whole number of seconds is needed").to_string())?,
        fail_threshold: ui.get_mon_threshold().trim().parse().map_err(|_| t("Threshold: a whole number is needed").to_string())?,
    })
}

fn read_mail(ui: &MainWindow) -> Result<Request, String> {
    let pass = ui.get_mail_pass();
    Ok(Request::SetMail {
        cfg: MailCfg {
            enabled: ui.get_mail_enabled(),
            smtp: ui.get_mail_smtp().trim().to_string(),
            port: ui.get_mail_port().trim().parse().map_err(|_| t("Port: a number 1-65535 is needed").to_string())?,
            security: security_name(ui.get_mail_security()).to_string(),
            user: ui.get_mail_user().trim().to_string(),
            from: ui.get_mail_from().trim().to_string(),
            to: split_list(&ui.get_mail_to()),
            cc: split_list(&ui.get_mail_cc()),
            subject: {
                let s = ui.get_mail_subject().trim().to_string();
                if s.is_empty() { "VPN-alert".to_string() } else { s }
            },
            events: MailEvents {
                outage: ui.get_mail_ev_outage(),
                failover: ui.get_mail_ev_failover(),
                failback: ui.get_mail_ev_failback(),
            },
        },
        password: if pass.is_empty() { None } else { Some(pass.to_string()) },
    })
}

/// Picks the biggest visible top-level window of this thread (the main window; the
/// backend also creates tiny helper windows).
unsafe extern "system" fn pick_window(
    h: windows_sys::Win32::Foundation::HWND,
    l: windows_sys::Win32::Foundation::LPARAM,
) -> windows_sys::Win32::Foundation::BOOL {
    use windows_sys::Win32::Foundation::{HWND, RECT};
    use windows_sys::Win32::UI::WindowsAndMessaging::{GetWindowRect, IsWindowVisible};
    let best = &mut *(l as *mut (HWND, i64));
    if IsWindowVisible(h) != 0 {
        let mut r: RECT = std::mem::zeroed();
        if GetWindowRect(h, &mut r) != 0 {
            let area = (r.right - r.left) as i64 * (r.bottom - r.top) as i64;
            if area > best.1 {
                *best = (h, area);
            }
        }
    }
    1
}

/// Window/title-bar/Alt+Tab icon from the icon resource embedded in the exe
/// (resource id 1, see app.rc), at the sizes the OS wants for this window's DPI.
fn set_window_icon(hwnd: windows_sys::Win32::Foundation::HWND) {
    use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows_sys::Win32::UI::HiDpi::{GetDpiForWindow, GetSystemMetricsForDpi};
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        LoadImageW, SendMessageW, ICON_BIG, ICON_SMALL, IMAGE_ICON, LR_SHARED, SM_CXICON, SM_CXSMICON, SM_CYICON,
        SM_CYSMICON, WM_SETICON,
    };
    unsafe {
        let dpi = GetDpiForWindow(hwnd);
        let hinst = GetModuleHandleW(std::ptr::null());
        let res = 1usize as *const u16; // MAKEINTRESOURCE(1)
        for (which, cx, cy) in [(ICON_SMALL, SM_CXSMICON, SM_CYSMICON), (ICON_BIG, SM_CXICON, SM_CYICON)] {
            let (w, h) = (GetSystemMetricsForDpi(cx, dpi), GetSystemMetricsForDpi(cy, dpi));
            let icon = LoadImageW(hinst, res, IMAGE_ICON, w, h, LR_SHARED);
            if !icon.is_null() {
                SendMessageW(hwnd, WM_SETICON, which as usize, icon as isize);
            }
        }
    }
}

/// Move the main window to the middle of the work area of the monitor Windows put
/// it on (the OS answers which monitor and which area), using the window's real
/// OUTER size (frame and title bar included). Windows has no "center" flag for
/// ordinary windows, and Slint's own set_position before the event loop is lost
/// (Windows cascades the new window afterwards). Returns false while the window
/// does not exist yet. Nothing is remembered between runs.
fn center_main_window() -> bool {
    use windows_sys::Win32::Foundation::{HWND, LPARAM, RECT};
    use windows_sys::Win32::Graphics::Gdi::{GetMonitorInfoW, MonitorFromWindow, MONITORINFO, MONITOR_DEFAULTTONEAREST};
    use windows_sys::Win32::System::Threading::GetCurrentThreadId;
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        EnumThreadWindows, GetWindowRect, SetWindowPos, SWP_NOACTIVATE, SWP_NOSIZE, SWP_NOZORDER,
    };
    unsafe {
        let mut best: (HWND, i64) = (std::ptr::null_mut(), 0);
        EnumThreadWindows(GetCurrentThreadId(), Some(pick_window), &mut best as *mut _ as LPARAM);
        if best.0.is_null() || best.1 < 100 * 100 {
            return false;
        }
        set_window_icon(best.0);
        let mut r: RECT = std::mem::zeroed();
        if GetWindowRect(best.0, &mut r) == 0 {
            return false;
        }
        let mut mi: MONITORINFO = std::mem::zeroed();
        mi.cbSize = std::mem::size_of::<MONITORINFO>() as u32;
        if GetMonitorInfoW(MonitorFromWindow(best.0, MONITOR_DEFAULTTONEAREST), &mut mi) == 0 {
            return true;
        }
        let (l, t, rr, b) = (mi.rcWork.left, mi.rcWork.top, mi.rcWork.right, mi.rcWork.bottom);
        let (w, h) = (r.right - r.left, r.bottom - r.top);
        let x = (l + ((rr - l) - w) / 2).max(l);
        let y = (t + ((b - t) - h) / 2).max(t);
        SetWindowPos(best.0, std::ptr::null_mut(), x, y, 0, 0, SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE);
        true
    }
}

/// Retry until the backend has created the window (it exists only once the event
/// loop runs).
fn schedule_center(attempt: u32) {
    slint::Timer::single_shot(Duration::from_millis(40), move || {
        if !center_main_window() && attempt < 50 {
            schedule_center(attempt + 1);
        }
    });
}

/// Text on the Windows clipboard as one sanitised line ("" if there is none).
fn read_clipboard() -> String {
    use windows_sys::Win32::System::DataExchange::{CloseClipboard, GetClipboardData, IsClipboardFormatAvailable, OpenClipboard};
    use windows_sys::Win32::System::Memory::{GlobalLock, GlobalUnlock};
    const CF_UNICODETEXT: u32 = 13;
    unsafe {
        if IsClipboardFormatAvailable(CF_UNICODETEXT) == 0 || OpenClipboard(std::ptr::null_mut()) == 0 {
            return String::new();
        }
        let mut out = String::new();
        let h = GetClipboardData(CF_UNICODETEXT);
        if !h.is_null() {
            let p = GlobalLock(h) as *const u16;
            if !p.is_null() {
                let mut n = 0usize;
                while *p.add(n) != 0 && n < 16384 {
                    n += 1;
                }
                out = String::from_utf16_lossy(std::slice::from_raw_parts(p, n));
                GlobalUnlock(h);
            }
        }
        CloseClipboard();
        out.lines().next().unwrap_or("").chars().filter(|c| !c.is_control()).collect()
    }
}

/// Put text on the Windows clipboard (Unicode).
fn write_clipboard(text: &str) {
    use windows_sys::Win32::System::DataExchange::{CloseClipboard, EmptyClipboard, OpenClipboard, SetClipboardData};
    use windows_sys::Win32::System::Memory::{GlobalAlloc, GlobalLock, GlobalUnlock, GMEM_MOVEABLE};
    const CF_UNICODETEXT: u32 = 13;
    let wide: Vec<u16> = text.encode_utf16().chain(std::iter::once(0)).collect();
    unsafe {
        if OpenClipboard(std::ptr::null_mut()) == 0 {
            return;
        }
        EmptyClipboard();
        let h = GlobalAlloc(GMEM_MOVEABLE, wide.len() * 2);
        if !h.is_null() {
            let p = GlobalLock(h) as *mut u16;
            if !p.is_null() {
                std::ptr::copy_nonoverlapping(wide.as_ptr(), p, wide.len());
                GlobalUnlock(h);
                SetClipboardData(CF_UNICODETEXT, h as _);
            }
        }
        CloseClipboard();
    }
}

/// Is this physical key (virtual-key code) held down right now? Independent of the
/// keyboard layout, unlike the typed character.
fn key_down(code: i32) -> bool {
    use windows_sys::Win32::UI::Input::KeyboardAndMouse::GetAsyncKeyState;
    unsafe { GetAsyncKeyState(code) < 0 }
}

/// A windowed program has no console: write panics to <data dir>\logs\gui-panic.log
/// so a crash is not silent.
fn install_panic_log() {
    std::panic::set_hook(Box::new(|info| {
        use std::io::Write;
        let dir = vpnm::paths::log_dir();
        let _ = std::fs::create_dir_all(&dir);
        if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(dir.join("gui-panic.log")) {
            let _ = writeln!(f, "{}\n{}", info, std::backtrace::Backtrace::force_capture());
        }
    }));
}

// Per-user look and language live in %APPDATA%\VpnWarden\user.ini ([ui] theme, animation, language).
fn pref(key: &str) -> Option<String> {
    vpnm::i18n::user_ini().and_then(|p| vpnm::i18n::ini_get(&p, key))
}

fn set_pref(key: &str, value: &str) {
    if let Some(p) = vpnm::i18n::user_ini() {
        let _ = vpnm::i18n::ini_set(&p, key, value);
    }
}

const THEMES: [&str; 3] = ["system", "light", "dark"];
/// Make `l` the language of the whole program: the texts the code composes itself and, by bumping
/// `Tr.rev`, every text of the window.
fn apply_language(ui: &MainWindow, l: &vpnm::i18n::Lang) {
    vpnm::i18n::set(l);
    let tr = ui.global::<Tr>();
    tr.set_rev(tr.get_rev() + 1);
    // The texts the window composes itself (status, warnings, ping line) are rebuilt only when the
    // status changes: force it now, or they would stay in the language they were made in.
    invalidate();
    let w = ui.as_weak();
    std::thread::spawn(move || refresh(w));
}

fn main() -> Result<(), slint::PlatformError> {
    install_panic_log();
    // test switches: `--lang uk|ru|en` shows that language for this run, `--page N` opens that page
    let args: Vec<String> = std::env::args().collect();
    let arg_after = |name: &str| args.iter().position(|a| a == name).and_then(|i| args.get(i + 1)).cloned();
    // documentation / test switches: `--demo` invented data (demo.rs), `--theme light|dark`, `--open new|edit`
    if args.iter().any(|a| a == "--demo") {
        demo::enable();
    }
    let startup_lang = vpnm::i18n::init_client(arg_after("--lang").and_then(|s| vpnm::i18n::Lang::parse(&s)));
    let ui = MainWindow::new()?;
    // every text of the window goes through the program's translations (src/i18n.rs, lang/*.po)
    ui.global::<Tr>().on_t(|s, _rev| vpnm::i18n::tr(s.as_str()).as_ref().into());
    ui.global::<Tr>().on_t1(|s, a, _rev| vpnm::i18n::fill(&vpnm::i18n::tr(s.as_str()), &[a.to_string()]).into());
    if let Some(p) = arg_after("--page").and_then(|s| s.parse::<i32>().ok()) {
        ui.set_page(p);
        // the pages load their data when they are opened by a click; opened from the command line they must do it too
        if p == 1 {
            load_settings(ui.as_weak());
        }
    }
    ui.global::<Keys>().on_down(key_down);
    ui.global::<Keys>().on_copy(|t| write_clipboard(t.as_str()));
    ui.global::<Keys>().on_clipboard(|| read_clipboard().into());

    // appearance (0 system, 1 light, 2 dark) and language (0 as on this computer, 1 uk, 2 ru, 3 en)
    let theme = pref("theme")
        .and_then(|s| THEMES.iter().position(|t| *t == s.to_ascii_lowercase()));
    if let Some(m) = theme {
        ui.set_theme_mode(m as i32);
        ui.invoke_apply_theme();
    }
    // sliding rows while dragging: on by default, off for slow remote desktops
    let anim_off = pref("animation").map_or(false, |v| v.eq_ignore_ascii_case("off"));
    ui.set_anim_on(!anim_off);
    match arg_after("--theme").as_deref() {
        Some("dark") => {
            ui.set_theme_mode(2);
            ui.invoke_apply_theme();
        }
        Some("light") => {
            ui.set_theme_mode(1);
            ui.invoke_apply_theme();
        }
        _ => {}
    }
    if let Some(px) = arg_after("--scroll").and_then(|s| s.parse::<f32>().ok()) {
        let w = ui.as_weak();
        slint::Timer::single_shot(Duration::from_millis(2500), move || {
            if let Some(ui) = w.upgrade() {
                ui.set_settings_scroll_y(-px);
            }
        });
    }
    if let Some(what) = arg_after("--open") {
        let w = ui.as_weak();
        slint::Timer::single_shot(Duration::from_millis(1800), move || {
            if let Some(ui) = w.upgrade() {
                match what.as_str() {
                    "new" => ui.invoke_new_dialog(),
                    "edit" => {
                        if let Some(r) = ui.get_profiles().row_data(0) {
                            ui.invoke_open_dialog(r)
                        }
                    }
                    _ => {}
                }
            }
        });
    }
    // the language picker lists every translation found (embedded ones and the lang folder) and
    // shows the language in force: the own choice, else the machine default
    let langs = vpnm::i18n::available();
    let names: Vec<SharedString> = langs.iter().map(|l| SharedString::from(l.name.as_str())).collect();
    ui.set_lang_names(slint::ModelRc::new(slint::VecModel::from(names)));
    ui.set_lang_mode(langs.iter().position(|l| l.code == startup_lang.code()).unwrap_or(0) as i32);
    ui.on_anim_changed(|on| set_pref("animation", if on { "on" } else { "off" }));
    ui.on_theme_changed(|m| set_pref("theme", THEMES[(m.max(0) as usize).min(2)]));
    let w = ui.as_weak();
    ui.on_lang_changed(move |i| {
        let Some(info) = langs.get(i.max(0) as usize) else { return };
        set_pref("language", &info.code);
        if let (Some(ui), Some(l)) = (w.upgrade(), vpnm::i18n::Lang::parse(&info.code)) {
            apply_language(&ui, &l);
        }
    });

    let w = ui.as_weak();
    ui.on_connect(move |name| spawn_cmd(w.clone(), Request::Connect { profile: name.to_string() }));
    let w = ui.as_weak();
    ui.on_disconnect(move || spawn_cmd(w.clone(), Request::Disconnect));
    let w = ui.as_weak();
    ui.on_delete_profile(move |name| spawn_cmd(w.clone(), Request::DeleteProfile { name: name.to_string() }));

    let w = ui.as_weak();
    ui.on_save_profile(move |name, addr, proto, user, pass, psk, gw, auto, orig, dns_on, dns, ping_host| {
        let (orig, new_name) = (orig.to_string(), name.trim().to_string());
        let req = Request::SaveProfile {
            name: name.trim().to_string(),
            addr: addr.trim().to_string(),
            proto: index_proto(proto),
            user: user.trim().to_string(),
            pass: if pass.is_empty() { None } else { Some(pass.to_string()) },
            psk: if matches!(proto, 1 | 3) && !psk.is_empty() { Some(psk.to_string()) } else { None },
            default_gateway: Some(gw),
            auto: Some(auto),
            dns_use: Some(dns_on),
            dns: Some(dns.trim().to_string()),
            ping_host: Some(ping_host.trim().to_string()),
        };
        let w = w.clone();
        std::thread::spawn(move || {
            // Renamed while editing: move the profile (credentials, state, phonebook entry)
            // first, then store the other changes under the new name.
            if !orig.is_empty() && orig != new_name {
                if let Err(e) = api(&Request::RenameProfile { name: orig.clone(), new_name: new_name.clone() }) {
                    let _ = w.upgrade_in_event_loop(move |ui| ui.set_dlg_error(e.into()));
                    return;
                }
            }
            match api(&req) {
                Ok(_) => {
                    let renamed = !orig.is_empty() && orig != new_name;
                    let _ = w.upgrade_in_event_loop(move |ui| {
                        ui.set_dlg_open(false);
                        ui.set_toast(
                            if renamed {
                                t("Profile renamed and saved")
                            } else {
                                t("Profile saved")
                            }
                            .into(),
                        );
                    });
                    invalidate();
                    refresh(w);
                }
                Err(e) => {
                    let _ = w.upgrade_in_event_loop(move |ui| ui.set_dlg_error(e.into()));
                }
            }
        });
    });

    let w = ui.as_weak();
    ui.on_set_auto(move |name, auto| spawn_cmd(w.clone(), Request::SetAuto { name: name.to_string(), auto }));
    let w = ui.as_weak();
    ui.on_toggle_failover(move |enabled| spawn_cmd(w.clone(), Request::SetFailoverEnabled { enabled }));
    let w = ui.as_weak();
    ui.on_show_about(move || {
        let w = w.clone();
        std::thread::spawn(move || {
            let gui = env!("CARGO_PKG_VERSION");
            let (svc, api_v) = match api(&Request::Hello) {
                Ok(v) => (
                    v["version"].as_str().unwrap_or("?").to_string(),
                    v["api"].as_i64().map(|n| n.to_string()).unwrap_or_else(|| "?".into()),
                ),
                Err(_) => (t("no connection to the service").to_string(), "?".to_string()),
            };
            let text = trf!("Interface: {}\nService: {} (API {})", gui, svc, api_v);
            let _ = w.upgrade_in_event_loop(move |ui| {
                ui.set_about_text(text.into());
                ui.set_about_open(true);
            });
        });
    });
    let w = ui.as_weak();
    ui.on_resume_auto(move || {
        // Back to the automation: connect the top of the chain; if it is down the
        // supervisor walks down the chain by itself.
        let top = CHAIN.lock().unwrap().first().cloned();
        match top {
            Some(profile) => spawn_cmd(w.clone(), Request::Connect { profile }),
            None => toast(&w, t("The chain has no profiles: tick “auto” on the ones you need").into()),
        }
    });
    let w = ui.as_weak();
    ui.on_move_profile(move |name, delta| spawn_cmd(w.clone(), Request::MoveProfile { name: name.to_string(), delta }));

    let w = ui.as_weak();
    ui.on_save_failover(move || {
        let ui = w.unwrap();
        let parse = |s: SharedString, what: &str| s.trim().parse::<u32>().map_err(|_| trf!("{}: a whole number is needed", what));
        let cfg = (|| -> Result<FailoverCfg, String> {
            Ok(FailoverCfg {
                enabled: ui.get_fo_enabled(),
                stable_minutes: parse(ui.get_fo_stable(), &t("Minutes of stable link"))?,
                dial_failures: parse(ui.get_fo_dialfail(), &t("Failed dial attempts"))?,
            })
        })();
        match cfg {
            Ok(cfg) => {
                let w2 = w.clone();
                std::thread::spawn(move || match api(&Request::SetFailover { cfg }) {
                    Ok(_) => {
                        toast(&w2, t("Saved").into());
                        load_settings(w2.clone());
                        refresh(w2);
                    }
                    Err(e) => toast(&w2, e),
                });
            }
            Err(e) => ui.set_toast(e.into()),
        }
    });

    let w = ui.as_weak();
    ui.on_page_changed(move |p| match p {
        1 => load_settings(w.clone()),
        2 => load_log(w.clone()),
        _ => {}
    });
    let w = ui.as_weak();
    ui.on_refresh_log(move || load_log(w.clone()));

    let w = ui.as_weak();
    ui.on_save_monitor(move || {
        let ui = w.unwrap();
        match read_monitor(&ui) {
            Ok(cfg) => {
                let w2 = w.clone();
                std::thread::spawn(move || match api(&Request::SetMonitor { cfg }) {
                    Ok(_) => toast(&w2, t("Saved").into()),
                    Err(e) => toast(&w2, e),
                });
            }
            Err(e) => ui.set_toast(e.into()),
        }
    });

    let w = ui.as_weak();
    ui.on_save_mail(move || {
        let ui = w.unwrap();
        match read_mail(&ui) {
            Ok(req) => {
                let w2 = w.clone();
                std::thread::spawn(move || match api(&req) {
                    Ok(_) => {
                        let _ = w2.upgrade_in_event_loop(|ui| {
                            ui.set_mail_pass(SharedString::new());
                            ui.set_toast(t("Saved").into());
                        });
                        load_settings(w2);
                    }
                    Err(e) => toast(&w2, e),
                });
            }
            Err(e) => ui.set_toast(e.into()),
        }
    });

    let w = ui.as_weak();
    ui.on_test_mail(move || {
        let ui = w.unwrap();
        match read_mail(&ui) {
            Ok(req) => {
                ui.set_mail_result(t("sending…").into());
                let w2 = w.clone();
                std::thread::spawn(move || {
                    let res = api(&req).and_then(|_| api(&Request::TestMail));
                    let msg = match res {
                        Ok(_) => t("mail sent").to_string(),
                        Err(e) => e,
                    };
                    let _ = w2.upgrade_in_event_loop(move |ui| {
                        ui.set_mail_pass(SharedString::new());
                        ui.set_mail_result(msg.into());
                    });
                });
            }
            Err(e) => ui.set_toast(e.into()),
        }
    });

    let w = ui.as_weak();
    std::thread::spawn(move || loop {
        refresh(w.clone());
        std::thread::sleep(Duration::from_secs(1));
    });

    schedule_center(0);
    ui.run()
}
