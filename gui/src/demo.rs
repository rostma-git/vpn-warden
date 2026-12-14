//! `--demo`: the window shows invented data (for documentation screenshots) and never talks to a
//! service. Every name, address and mail address here is made up and uses a reserved
//! documentation range (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24) or `example.*`.
use serde_json::{json, Value};
use std::sync::atomic::{AtomicBool, Ordering};
use vpnm::proto::Request;

static ON: AtomicBool = AtomicBool::new(false);

pub fn enable() {
    ON.store(true, Ordering::Relaxed);
}

pub fn enabled() -> bool {
    ON.load(Ordering::Relaxed)
}

/// The answer of the pretend service.
pub fn answer(req: &Request) -> Result<Value, String> {
    match req {
        Request::Hello => Ok(json!({"product": "vpnm", "version": env!("CARGO_PKG_VERSION"), "api": 1})),
        Request::Status => Ok(json!({
            "desired": "Head office", "phase": "connected", "attempt": 0, "last_error": null, "retry_in_s": 0,
            "failover": {"enabled": true, "auto": true, "chain": ["Head office", "Backup link"], "window_s": 300,
                         "stable_minutes": 5, "penalty": 0, "probes": []},
            "ping": {"active": true, "host": "192.0.2.10", "last_ok": true, "fails": 0, "threshold": 4},
            "warnings": [{"code": "server_route", "server": "203.0.113.20", "via": "192.0.2.1", "profile": "Backup link"}],
            "defaults": {"dns_use": false, "dns": "", "default_gateway": true, "ping_host": ""},
            "ras_all": []
        })),
        Request::ListProfiles => Ok(json!([
            {"name": "Head office", "addr": "vpn1.example.com", "proto": "sstp", "user": "demo", "default_gateway": true,
             "dns_use": true, "dns": "192.0.2.53,192.0.2.54", "ping_host": "192.0.2.10", "has_password": true, "auto": true, "rank": 1},
            {"name": "Backup link", "addr": "203.0.113.20", "proto": "l2tp", "user": "demo", "default_gateway": true,
             "dns_use": false, "dns": "", "ping_host": "", "has_password": true, "auto": true, "rank": 2},
            {"name": "Branch office", "addr": "vpn3.example.net", "proto": "pptp", "user": "demo", "default_gateway": false,
             "dns_use": false, "dns": "", "ping_host": "", "has_password": true, "auto": false, "rank": null},
            {"name": "Lab", "addr": "198.51.100.7", "proto": "ikev2", "user": "demo", "default_gateway": true,
             "dns_use": false, "dns": "", "ping_host": "", "has_password": true, "auto": false, "rank": null}
        ])),
        Request::GetSettings => Ok(json!({
            "monitor": {"enabled": true, "host": "192.0.2.10", "interval_s": 15, "fail_threshold": 4},
            "failover": {"enabled": true, "stable_minutes": 5, "dial_failures": 3},
            "mail": {"enabled": true, "smtp": "mail.example.com", "port": 25, "security": "none", "user": "",
                     "from": "vpn-warden@example.com", "to": ["admin@example.com"], "cc": [], "subject": "[VPN]",
                     "events": {"outage": true, "failover": true, "failback": true}},
            "mail_has_password": false
        })),
        _ => Err("demo mode".into()),
    }
}
