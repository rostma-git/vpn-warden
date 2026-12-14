//! vpntui: console UI for the vpnd service (Server Core, SSH, and the only UI on
//! systems without a desktop). A client of the same named pipe as vpnctl and the GUI.
//!
//!   vpntui                      interactive
//!   vpntui --ascii              plain + - | borders (legacy console fonts)
//!   vpntui --snapshot [screen]  render one frame as text and exit (main|add|edit|settings|log|help)
//!   vpntui --demo               use built-in sample data instead of the service (with --snapshot)
//!   --width N --height N        snapshot size (default 80x25)
//!   --lang uk|ru|en             interface language (default: user.ini, then ui.ini, then uk)
mod app;
mod form;
mod ui;

use app::{Api, App, PipeApi, Screen};
use crossterm::event::{self, DisableBracketedPaste, EnableBracketedPaste, Event, KeyEventKind};
use crossterm::execute;
use crossterm::terminal::{disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen};
use ratatui::backend::{CrosstermBackend, TestBackend};
use ratatui::Terminal;
use serde_json::{json, Value};
use std::io::stdout;
use std::time::{Duration, Instant};
use vpnm::proto::Request;

/// Sample data for `--demo` (no service needed).
struct DemoApi;

impl Api for DemoApi {
    fn call(&self, req: Request) -> Result<Value, String> {
        Ok(match req {
            Request::Status => json!({
                "desired": "vpn13", "phase": "connected", "attempt": 0, "last_error": null, "retry_in_s": 0,
                "warnings": [],
                "ping": {"active": true, "host": "1.1.1.1", "last_ok": true, "fails": 0, "threshold": 4},
                "failover": {"enabled": true, "auto": true, "chain": ["vpn04", "vpn05", "vpn13"], "window_s": 300, "stable_minutes": 5,
                    "probes": [
                        {"profile": "vpn04", "state": "connected", "stable_s": 131, "error": null, "error_code": null, "retry_in_s": 0},
                        {"profile": "vpn05", "state": "waiting", "stable_s": null, "error": "RAS error 619", "error_code": "dial", "retry_in_s": 42}
                    ]},
            }),
            Request::ListProfiles => json!([
                {"name": "vpn04", "addr": "10.1.0.4", "proto": "pptp", "user": "u04", "auto": true, "rank": 1, "default_gateway": true, "has_password": true},
                {"name": "vpn05", "addr": "vpn05.example.com", "proto": "sstp", "user": "u05", "auto": true, "rank": 2, "default_gateway": true, "has_password": true},
                {"name": "vpn13", "addr": "203.0.113.13", "proto": "l2tp", "user": "u13", "auto": true, "rank": 3, "default_gateway": true, "has_password": true},
                {"name": "spare", "addr": "198.51.100.7", "proto": "ikev2", "user": "", "auto": false, "rank": null, "default_gateway": false, "has_password": false}
            ]),
            Request::GetSettings => json!({
                "monitor": {"enabled": true, "host": "1.1.1.1", "interval_s": 15, "fail_threshold": 4},
                "failover": {"enabled": true, "stable_minutes": 5, "dial_failures": 3},
                "mail": {"enabled": true, "smtp": "mail.example.local", "port": 25, "security": "none", "user": "", "from": "vpn-robot@example.local",
                         "to": ["admin@example.local"], "cc": [], "subject": "VPN-alert", "events": {"outage": true, "failover": true, "failback": true}},
                "mail_has_password": false
            }),
            _ => Value::Null,
        })
    }
    fn log_tail(&self) -> String {
        "2026-11-14T20:18:21.555931Z  INFO vpnm::engine: dialing 'vpn13' (L2tp -> 203.0.113.13)\n\
         2026-11-14T20:18:23.001000Z  INFO vpnm::engine: connected\n\
         2026-11-14T20:19:24.073553Z  WARN vpnm::monitor: ping 1.1.1.1 failed (1/4)\n\
         2026-11-14T20:19:30.000000Z ERROR vpnm::monitor: alert mail failed: connection refused"
            .to_string()
    }
}

fn arg_val(args: &[String], flag: &str) -> Option<String> {
    args.iter().position(|a| a == flag).and_then(|i| args.get(i + 1)).cloned()
}

fn snapshot(args: &[String], ascii: bool) -> anyhow::Result<()> {
    let w: u16 = arg_val(args, "--width").and_then(|v| v.parse().ok()).unwrap_or(80);
    let h: u16 = arg_val(args, "--height").and_then(|v| v.parse().ok()).unwrap_or(25);
    let which = args
        .iter()
        .position(|a| a == "--snapshot")
        .and_then(|i| args.get(i + 1))
        .filter(|s| !s.starts_with("--"))
        .cloned()
        .unwrap_or_else(|| "main".into());
    let api: Box<dyn Api> = if args.iter().any(|a| a == "--demo") { Box::new(DemoApi) } else { Box::new(PipeApi) };
    let mut app = App::new(api);
    match which.as_str() {
        "add" => app.open_profile(None),
        "edit" => {
            if let Some(p) = app.profiles.first().cloned() {
                app.open_profile(Some(&p));
            }
        }
        "settings" => app.open_settings(),
        "help" => app.screen = Screen::Help,
        "log" => {
            let text = app.api.log_tail();
            app.screen = Screen::Log { text, scroll: 0 };
        }
        _ => {}
    }
    let mut term = Terminal::new(TestBackend::new(w, h))?;
    term.draw(|f| ui::draw(f, &app, ascii))?;
    let buf = term.backend().buffer().clone();
    for y in 0..buf.area.height {
        let mut line = String::new();
        for x in 0..buf.area.width {
            line.push_str(buf[(x, y)].symbol());
        }
        println!("{}", line.trim_end());
    }
    Ok(())
}

fn run(ascii: bool) -> anyhow::Result<()> {
    enable_raw_mode()?;
    let mut out = stdout();
    execute!(out, EnterAlternateScreen)?;
    // Not available on the legacy Windows console (2008 R2): pasting then arrives as
    // ordinary key presses, which the forms handle too.
    let _ = execute!(out, EnableBracketedPaste);
    let mut term = Terminal::new(CrosstermBackend::new(out))?;
    // Restore the console even if something panics.
    let hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |p| {
        let _ = disable_raw_mode();
        let _ = execute!(stdout(), DisableBracketedPaste, LeaveAlternateScreen);
        hook(p);
    }));

    let mut app = App::new(Box::new(PipeApi));
    let mut last_refresh = Instant::now();
    let result = (|| -> anyhow::Result<()> {
        loop {
            term.draw(|f| ui::draw(f, &app, ascii))?;
            if event::poll(Duration::from_millis(250))? {
                match event::read()? {
                    Event::Key(k) if k.kind != KeyEventKind::Release => app.on_key(k),
                    Event::Paste(s) => app.on_paste(s),
                    _ => {}
                }
            }
            // keep the status fresh, but never under an open form (it would not change anything there)
            if last_refresh.elapsed() >= Duration::from_secs(1) {
                if matches!(app.screen, Screen::Main | Screen::Help) {
                    app.refresh();
                }
                last_refresh = Instant::now();
            }
            if app.quit {
                return Ok(());
            }
        }
    })();
    disable_raw_mode()?;
    execute!(term.backend_mut(), DisableBracketedPaste, LeaveAlternateScreen)?;
    term.show_cursor()?;
    result
}

fn main() -> anyhow::Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.iter().any(|a| a == "--help" || a == "-h") {
        println!("{}", include_str!("main.rs").lines().take_while(|l| l.starts_with("//!")).map(|l| l.trim_start_matches("//!").trim_start_matches(' ')).collect::<Vec<_>>().join("\n"));
        return Ok(());
    }
    let ascii = args.iter().any(|a| a == "--ascii");
    let lang_arg = args.windows(2).find(|w| w[0] == "--lang").and_then(|w| vpnm::i18n::Lang::parse(&w[1]));
    vpnm::i18n::init_client(lang_arg);
    if args.iter().any(|a| a == "--snapshot") {
        return snapshot(&args, ascii);
    }
    run(ascii)
}
