//! Rendering. Fits an 80x25 console. `ascii` swaps the box-drawing characters for
//! + - | (some legacy console fonts lack them).
use vpnm::i18n::t;
use vpnm::trf;
use crate::app::{App, Screen};
use crate::form::{Form, Kind};
use ratatui::prelude::*;
use ratatui::symbols::border::Set;
use ratatui::widgets::{Block, Clear, Paragraph, Row, Table, TableState};
use serde_json::Value;

const ASCII_BORDER: Set = Set {
    top_left: "+",
    top_right: "+",
    bottom_left: "+",
    bottom_right: "+",
    vertical_left: "|",
    vertical_right: "|",
    horizontal_top: "-",
    horizontal_bottom: "-",
};

fn block(title: &str, ascii: bool) -> Block<'static> {
    let b = Block::bordered().title(format!(" {} ", title));
    if ascii {
        b.border_set(ASCII_BORDER)
    } else {
        b
    }
}

fn dim() -> Style {
    Style::default().fg(Color::DarkGray)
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

/// (colour, title, subtitle) of the status panel.
pub fn hero(app: &App) -> (Color, String, String) {
    if let Some(e) = &app.conn_error {
        // access denied on the pipe = not elevated: say so in the title, not only in the details
        let title = if e.starts_with("Access denied") { &t("Administrator rights are required") } else { &t("No connection to the vpnd service") };
        return (Color::Red, title.into(), t(e));
    }
    let st = &app.status;
    let Some(d) = st["desired"].as_str() else {
        return (Color::Gray, t("VPN is off").into(), t("It will not come up by itself, not even after a reboot.").into());
    };
    let err = st["last_error"].as_str().unwrap_or("");
    match st["phase"].as_str().unwrap_or("") {
        "connected" => (Color::Green, trf!("Connected: {}", d), t("The connection belongs to the service.").into()),
        "dialing" => (Color::Yellow, trf!("Connecting: {}…", d), if err.is_empty() { String::new() } else { trf!("Previous attempt: {}", err) }),
        _ => (
            Color::Red,
            trf!("Not connected: {}", d),
            trf!("{} · retry in {} s", if err.is_empty() { t("waiting") } else { err.to_string() }, st["retry_in_s"].as_u64().unwrap_or(0)),
        ),
    }
}

/// Detail lines under the status: warnings, ping, automation, probes.
pub fn info_lines(st: &Value) -> Vec<String> {
    let mut lines = Vec::new();
    if let Some(ws) = st["warnings"].as_array() {
        for w in ws {
            match w["code"].as_str().unwrap_or("") {
                "pbk_conflict" => {
                    let names: Vec<&str> = w["names"].as_array().map(|a| a.iter().filter_map(|x| x.as_str()).collect()).unwrap_or_default();
                    lines.push(trf!("Warning: the names are taken by foreign connections: {}", names.join(", ")));
                }
                "server_route" => {} // grouped below: one line per gateway
                "server_unresolved" => lines.push(trf!(
                    &t("Cannot determine the address of server {}: check DNS and the name"),
                    w["host"].as_str().unwrap_or("?")
                )),
                "server_no_route" => {
                    let server = w["server"].as_str().unwrap_or("?");
                    let n = w["gateways"].as_u64().unwrap_or(0);
                    lines.push(if n == 0 {
                        trf!("No route to {} and no gateway: add one by hand", server)
                    } else {
                        trf!("No route to {}, gateways {}: route -p add {} mask 255.255.255.255 <gateway>", server, n, server)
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
            Some(false) => trf!("Connectivity check (ping {}): no reply, {} of {}", host, ping["fails"].as_u64().unwrap_or(0), ping["threshold"].as_u64().unwrap_or(0)),
        });
    }
    let f = &st["failover"];
    if f["enabled"].as_bool().unwrap_or(false) {
        let chain: Vec<&str> = f["chain"].as_array().map(|a| a.iter().filter_map(|x| x.as_str()).collect()).unwrap_or_default();
        lines.push(if chain.is_empty() {
            t("Auto-switching is on, but no profile has the “auto” mark").to_string()
        } else if f["auto"].as_bool().unwrap_or(false) {
            trf!("Auto-switching: {}", chain.join(" → "))
        } else if st["desired"].is_null() {
            trf!("Auto-switching is on ({}). VPN is off: press Enter on a profile of the chain", chain.join(" → "))
        } else {
            t("Automation is paused: a profile outside the chain is selected").to_string()
        });
        let window = f["window_s"].as_u64().unwrap_or(0);
        if let Some(probes) = f["probes"].as_array() {
            for p in probes.iter().take(2) {
                let name = p["profile"].as_str().unwrap_or("?");
                let retry = p["retry_in_s"].as_u64().unwrap_or(0);
                let state = match p["state"].as_str().unwrap_or("") {
                    "connected" => trf!("stable {} of {} s", p["stable_s"].as_u64().unwrap_or(0), window),
                    "dialing" => t("connecting").to_string(),
                    _ => match (p["error_code"].as_str(), p["error"].as_str()) {
                        (Some("no_route"), _) => trf!("impossible: the server is reachable only through a working VPN; retry in {} s", retry),
                        (Some("no_dns"), _) => trf!("impossible: the server address cannot be determined; retry in {} s", retry),
                        (_, Some(e)) => trf!("unreachable ({}); retry in {} s", e, retry),
                        _ => t("waiting").to_string(),
                    },
                };
                lines.push(trf!("Check “{}”: {}", name, state));
            }
        }
    }
    lines
}

fn centered(area: Rect, w: u16, h: u16) -> Rect {
    let w = w.min(area.width);
    let h = h.min(area.height);
    Rect { x: area.x + (area.width - w) / 2, y: area.y + (area.height - h) / 2, width: w, height: h }
}

fn trunc(s: &str, w: usize) -> String {
    if s.chars().count() <= w {
        s.to_string()
    } else {
        let mut t: String = s.chars().take(w.saturating_sub(1)).collect();
        t.push('…');
        t
    }
}

pub fn draw(f: &mut Frame, app: &App, ascii: bool) {
    let area = f.area();
    // Forms take the whole screen (small consoles, nothing shining through).
    if let Screen::Profile { form, .. } | Screen::Settings { form } = &app.screen {
        draw_form(f, form, area, ascii);
        return;
    }
    draw_main(f, app, area, ascii);
    match &app.screen {
        Screen::Main | Screen::Profile { .. } | Screen::Settings { .. } => {}
        Screen::Help => draw_help(f, area, ascii),
        Screen::Log { text, scroll } => draw_log(f, text, *scroll, area, ascii),
        Screen::Confirm { text, .. } => {
            let r = centered(area, 64.min(area.width), 5);
            f.render_widget(Clear, r);
            f.render_widget(Paragraph::new(text.clone()).wrap(ratatui::widgets::Wrap { trim: true }).block(block(&t("Confirmation"), ascii)), r);
        }
    }
}

fn draw_main(f: &mut Frame, app: &App, area: Rect, ascii: bool) {
    let chunks = Layout::vertical([Constraint::Length(8), Constraint::Min(3), Constraint::Length(2)]).split(area);

    // status panel: state, details of the checks, the automation switch
    let (color, title, sub) = hero(app);
    let auto_on = app.status["failover"]["enabled"].as_bool().unwrap_or(false);
    let mut lines = vec![
        Line::from(vec![Span::styled("● ", Style::default().fg(color)), Span::styled(title, Style::default().add_modifier(Modifier::BOLD))]),
        Line::from(Span::styled(sub, dim())),
    ];
    let info = info_lines(&app.status);
    let room = 4;
    for l in info.iter().take(room) {
        lines.push(Line::from(l.clone()));
    }
    let panel_title = trf!("VPN Warden   auto-switching: {}", if auto_on { t("ON (f)") } else { t("off (f)") });
    f.render_widget(Paragraph::new(lines).block(block(&panel_title, ascii).border_style(Style::default().fg(color))), chunks[0]);

    // profile list
    let rows: Vec<Row> = app
        .profiles
        .iter()
        .map(|p| {
            let name = p["name"].as_str().unwrap_or("");
            let active = app.status["desired"].as_str() == Some(name);
            let state = if active {
                match app.status["phase"].as_str().unwrap_or("") {
                    "connected" => "connected",
                    "dialing" => "dialing",
                    _ => "waiting",
                }
            } else {
                ""
            };
            let rank = p["rank"].as_u64().map(|r| format!("#{}", r)).unwrap_or_else(|| "—".to_string());
            let style = match state {
                "connected" => Style::default().fg(Color::Green),
                "dialing" => Style::default().fg(Color::Yellow),
                "waiting" => Style::default().fg(Color::Red),
                _ => Style::default(),
            };
            Row::new(vec![
                rank,
                if p["auto"].as_bool().unwrap_or(false) { "[x]".into() } else { "[ ]".into() },
                name.to_string(),
                proto_label(p["proto"].as_str().unwrap_or("")).to_string(),
                p["addr"].as_str().unwrap_or("").to_string(),
                match state { "connected" => t("connected"), "dialing" => t("connecting"), "waiting" => t("waiting"), _ => String::new() },
            ])
            .style(style)
        })
        .collect();
    let header = Row::new(vec!["№".to_string(), t("auto"), t("Profile"), t("Protocol"), t("Server"), t("State")]).style(dim());
    let widths = [Constraint::Length(3), Constraint::Length(4), Constraint::Length(16), Constraint::Length(10), Constraint::Min(14), Constraint::Length(12)];
    let table = Table::new(rows, widths)
        .header(header)
        .block(block(&t("Profiles (order = priority)"), ascii))
        .row_highlight_style(Style::default().add_modifier(Modifier::REVERSED))
        .highlight_symbol(">");
    let mut state = TableState::default().with_selected(if app.profiles.is_empty() { None } else { Some(app.sel) });
    f.render_stateful_widget(table, chunks[1], &mut state);

    // footer
    let w = chunks[2].width as usize;
    let l1 = &t("↑↓ select  Enter connect  d disconnect  Space auto on/off  [ ] priority");
    let l2 = &t("a new  e edit  x delete  f auto-sw.  s settings  l log  ? help  q quit");
    let second = match app.toast_text() {
        Some(t) => Line::from(Span::styled(trunc(t, w), Style::default().fg(Color::Yellow))),
        None => Line::from(Span::styled(trunc(l2, w), dim())),
    };
    f.render_widget(Paragraph::new(vec![Line::from(Span::styled(trunc(l1, w), dim())), second]), chunks[2]);
}

fn draw_form(f: &mut Frame, form: &Form, area: Rect, ascii: bool) {
    let r = area;
    f.render_widget(Clear, r);
    let blk = block(&form.title, ascii);
    let inner = blk.inner(r);
    f.render_widget(blk, r);

    let visible = inner.height.saturating_sub(2) as usize; // footer + error line
    let offset = if form.cur >= visible { form.cur + 1 - visible } else { 0 };
    let label_w = form.fields.iter().map(|x| x.label.chars().count()).max().unwrap_or(10).min(46);
    let val_w = (inner.width as usize).saturating_sub(label_w + 3); // marker(2) + label + space
    let mut lines: Vec<Line> = Vec::new();
    for (i, fld) in form.fields.iter().enumerate().skip(offset).take(visible) {
        let cur = i == form.cur;
        let marker = if cur { "> " } else { "  " }; // plain ASCII: renders on every console font
        let label_style = if cur { Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD) } else { Style::default() };
        let mut spans = vec![
            Span::styled(marker, Style::default().fg(Color::Yellow)),
            Span::styled(format!("{:<w$}", trunc(&fld.label, label_w), w = label_w), label_style),
            Span::raw(" "),
        ];
        let mut hint_room = 0usize;
        match &fld.kind {
            Kind::Text | Kind::Secret => {
                let shown: Vec<char> = if fld.kind == Kind::Secret {
                    "*".repeat(fld.text.chars().count()).chars().collect()
                } else {
                    fld.text.chars().collect()
                };
                if cur {
                    // an input box (its own background), the value inside it, and the
                    // cursor as a separate bright block at its real position
                    let box_w = val_w.clamp(1, 44);
                    let pos = fld.pos.min(shown.len());
                    let start = pos.saturating_sub(box_w - 1);
                    let end = (start + box_w).min(shown.len());
                    let body = Style::default().fg(Color::White).bg(Color::DarkGray);
                    let caret = Style::default().fg(Color::Black).bg(Color::White);
                    let before: String = shown[start..pos].iter().collect();
                    let at: String = shown.get(pos).map(|c| c.to_string()).unwrap_or_else(|| " ".into());
                    let after: String = if pos < end { shown[pos + 1..end].iter().collect() } else { String::new() };
                    let used = before.chars().count() + 1 + after.chars().count();
                    spans.push(Span::styled(before, body));
                    spans.push(Span::styled(at, caret));
                    spans.push(Span::styled(after, body));
                    spans.push(Span::styled(" ".repeat(box_w.saturating_sub(used)), body));
                    hint_room = val_w.saturating_sub(box_w);
                } else {
                    let s: String = shown.iter().collect();
                    spans.push(Span::raw(trunc(&s, val_w)));
                    hint_room = val_w.saturating_sub(s.chars().count());
                }
            }
            Kind::Check => {
                let t = (if fld.checked { "[x]" } else { "[ ]" }).to_string();
                spans.push(if cur { Span::styled(t, Style::default().fg(Color::Black).bg(Color::White)) } else { Span::raw(t) });
            }
            Kind::Choice(opts) => {
                let o = opts.get(fld.choice).cloned().unwrap_or_default();
                let t = if ascii { format!("< {} >", o) } else { format!("‹ {} ›", o) };
                spans.push(if cur { Span::styled(t, Style::default().fg(Color::Black).bg(Color::White)) } else { Span::raw(t) });
            }
        }
        if matches!(fld.kind, Kind::Text | Kind::Secret) && fld.text.is_empty() && !fld.hint.is_empty() && hint_room > 2 {
            spans.push(Span::styled(format!(" {}", trunc(&fld.hint, hint_room - 1)), dim()));
        }
        lines.push(Line::from(spans));
    }
    while lines.len() < visible {
        lines.push(Line::raw(""));
    }
    lines.push(match &form.error {
        Some(e) => Line::from(Span::styled(trunc(e, inner.width as usize), Style::default().fg(Color::Red))),
        None => Line::raw(""),
    });
    lines.push(Line::from(Span::styled(trunc(&form.footer, inner.width as usize), dim())));
    f.render_widget(Paragraph::new(lines), inner);
}

fn draw_log(f: &mut Frame, text: &str, scroll: usize, area: Rect, ascii: bool) {
    f.render_widget(Clear, area);
    let blk = block(&t("Service log   ↑↓ PgUp PgDn Home End · Esc back"), ascii);
    let inner = blk.inner(area);
    f.render_widget(blk, area);
    let lines: Vec<Line> = text
        .lines()
        .skip(scroll)
        .take(inner.height as usize)
        .map(|l| {
            let l = l.get(11..).unwrap_or(l); // drop the date part of the timestamp
            let style = if l.contains("ERROR") {
                Style::default().fg(Color::Red)
            } else if l.contains("WARN") {
                Style::default().fg(Color::Yellow)
            } else {
                Style::default()
            };
            Line::from(Span::styled(trunc(l, inner.width as usize), style))
        })
        .collect();
    f.render_widget(Paragraph::new(lines), inner);
}

fn draw_help(f: &mut Frame, area: Rect, ascii: bool) {
    let r = centered(area, 72, 23);
    f.render_widget(Clear, r);
    let ver = format!("vpntui {}", env!("CARGO_PKG_VERSION"));
    let rows = [
        ("↑ ↓ PgUp PgDn".to_string(), t("select a profile")),
        ("Enter".to_string(), t("connect the selected profile")),
        ("d".to_string(), t("disconnect the VPN (and do not bring it up after a reboot)")),
        (t("Space"), t("switch the profile's part in auto-switching on/off")),
        (t("[  ]  or Ctrl+↑↓"), t("move the profile up/down in priority")),
        ("a".to_string(), t("new profile")),
        ("e".to_string(), t("edit the profile (including renaming)")),
        (t("x  or Del"), t("delete the profile (with confirmation)")),
        ("f".to_string(), t("switch auto-switching as a whole on/off")),
        ("s".to_string(), t("settings: ping, auto-switching, mail")),
        ("l".to_string(), t("the service log")),
        ("r".to_string(), t("refresh")),
        (t("q  or Esc"), t("quit")),
        (String::new(), String::new()),
        (t("In forms"), t("Tab/↑↓ field · Space/←→ choice · F10 save · Esc cancel")),
        (t("Pasting"), t("Shift+Ins or the right mouse button (in the Windows console)")),
        (t("Layout"), t("letter commands also work on a Russian or Ukrainian layout")),
        (String::new(), String::new()),
        (t("Version"), ver.clone()),
    ];
    let lines: Vec<Line> = rows
        .iter()
        .map(|(k, d)| Line::from(vec![Span::styled(format!("{:<20}", k), Style::default().fg(Color::Cyan)), Span::raw(d.to_string())]))
        .collect();
    f.render_widget(Paragraph::new(lines).block(block(&t("Help (any key: close)"), ascii)), r);
}
