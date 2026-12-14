//! Desired-state engine. One actor owns all state; commands never queue up as
//! independent jobs: the latest `desired` always wins and reconcile() drives
//! reality towards it.
//!
//! On top of that sits the failover supervisor (profiles with `auto` form a
//! priority chain, list order = priority):
//!   * failover down: the current profile fails to dial N times, or the monitor
//!     reports no internet through it -> the next profile in the chain;
//!   * failback up: while on a lower-priority profile, every higher one is probed
//!     with a separate tunnel that has NO default route; after N minutes of
//!     continuous successful ping through it, we return to the highest such one
//!     (break-before-make). Probes never touch the working tunnel.
use crate::i18n::t;
use crate::monitor::MonitorStats;
use crate::net::{self, Route};
use crate::paths;
use crate::pbk::{is_probe_entry, probe_entry};
use crate::proto::{valid_addr, Profile, Request, Response, Settings};
use crate::ras::{self, DialEvent};
use crate::store::Store;
use serde_json::json;
use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::time::{Duration, Instant};
use tokio::sync::{
    mpsc::{UnboundedReceiver, UnboundedSender},
    oneshot, watch,
};

pub enum Cmd {
    Request(Request, oneshot::Sender<Response>),
    Dial(DialEvent),
    RasChanged,
    /// Monitor: no internet through the current tunnel for the configured time
    /// (repeated while the outage lasts).
    PingFail,
    /// Result of one ping through a probe tunnel.
    ProbePing { profile: String, ok: bool },
}

/// What the monitor needs to know about the engine.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Snapshot {
    pub desired: Option<String>,
    pub phase: String,
    pub last_error: Option<String>,
    /// Host the monitor pings for the current tunnel (profile's own, else the global one).
    pub ping_host: Option<String>,
    /// Its address once the host route through the tunnel exists; the monitor pings this.
    pub ping_ip: Option<Ipv4Addr>,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Phase {
    Idle,
    Dialing,
    Connected,
}

impl Phase {
    fn as_str(self) -> &'static str {
        match self {
            Phase::Idle => "idle",
            Phase::Dialing => "dialing",
            Phase::Connected => "connected",
        }
    }
}

#[derive(Clone, Copy)]
enum Event {
    Failover,
    Failback,
}

const PROBE_PING_EVERY: Duration = Duration::from_secs(5);
const WATCH_RESET: Duration = Duration::from_secs(1800);

// ---------------------------------------------------------------- pure helpers

pub fn backoff(attempt: u32) -> Duration {
    // 2, 5, 10, 20, 40, 60 s... A short first retry matters: the server often
    // still holds the previous session for a second or two after a drop.
    const STEPS: [u64; 6] = [2, 5, 10, 20, 40, 60];
    Duration::from_secs(STEPS[(attempt.saturating_sub(1) as usize).min(STEPS.len() - 1)])
}

/// RAS errors that mean "the account or the credentials are the problem" (restricted
/// hours, account disabled, password expired, no dial-in permission, authentication
/// failure). Dialing again and again cannot fix them and can lock the account.
pub fn is_account_error(code: u32) -> bool {
    matches!(code, 646..=649 | 691)
}

/// Pause before the next dial. The chain has nowhere else to go (a single profile, or
/// automation off/not applicable): keep trying with SHORT, constant pauses, forever,
/// the VPN is wanted and the only thing to do is to be there the moment the server is
/// back (5, 5, then 10 s). With an alternative the growing steps stay (the failover moves on instead),
/// and account problems always keep the slow steps.
pub fn retry_wait(attempt: u32, has_alternative: bool, account_error: bool) -> Duration {
    let slow = backoff(attempt);
    if has_alternative || account_error {
        slow
    } else if attempt <= 2 {
        Duration::from_secs(5) // 5, 5, then 10, 10, 10...
    } else {
        Duration::from_secs(10)
    }
}

pub fn probe_backoff(attempt: u32) -> Duration {
    const STEPS: [u64; 4] = [15, 30, 60, 120];
    Duration::from_secs(STEPS[(attempt.saturating_sub(1) as usize).min(STEPS.len() - 1)])
}

/// Next profile after `current` in the chain (wrapping), None if there is nowhere to go.
pub fn next_down(chain: &[String], current: &str) -> Option<String> {
    if chain.len() < 2 {
        return None;
    }
    let i = chain.iter().position(|n| n == current)?;
    Some(chain[(i + 1) % chain.len()].clone())
}

/// Profiles with higher priority than `current`, highest first.
pub fn failback_targets(chain: &[String], current: &str) -> Vec<String> {
    match chain.iter().position(|n| n == current) {
        Some(i) => chain[..i].to_vec(),
        None => vec![],
    }
}

/// The highest-priority target that has been stable long enough.
pub fn pick_failback(chain: &[String], current: &str, stable: &dyn Fn(&str) -> bool) -> Option<String> {
    failback_targets(chain, current).into_iter().find(|n| stable(n))
}

/// Required stable time; doubled per recent failed failback (max x8).
pub fn stable_window(stable_minutes: u32, penalty: u32) -> Duration {
    Duration::from_secs(60 * stable_minutes as u64 * (1u64 << penalty.min(3)))
}

// ---------------------------------------------------------------- probe state

/// How long a resolved ping host is trusted before it is resolved again.
const PING_RESOLVE_EVERY: Duration = Duration::from_secs(300);

struct PingRoute {
    host: String,
    ip: Ipv4Addr,
    route: Route,
    /// False if the route already existed (then it is not ours to delete).
    created: bool,
    resolved_at: Instant,
}

struct Probe {
    h: Option<isize>,
    dialing: bool,
    dial_started: Instant,
    connected: bool,
    stable_since: Option<Instant>,
    next_try: Instant,
    attempt: u32,
    next_ping: Instant,
    pinging: bool,
    ping_ip: Option<Ipv4Addr>,
    routes: Vec<Route>,
    last_error: Option<String>,
}

impl Probe {
    fn new() -> Self {
        let now = Instant::now();
        Self {
            h: None,
            dialing: false,
            dial_started: now,
            connected: false,
            stable_since: None,
            next_try: now,
            attempt: 0,
            next_ping: now,
            pinging: false,
            ping_ip: None,
            routes: Vec::new(),
            last_error: None,
        }
    }
}

// ---------------------------------------------------------------- engine

struct Engine {
    tx: UnboundedSender<Cmd>,
    snap_tx: watch::Sender<Snapshot>,
    settings_tx: watch::Sender<Settings>,
    stats_rx: watch::Receiver<MonitorStats>,
    store: Store,
    phase: Phase,
    /// Handle of the dial we started (to ignore stale callbacks).
    cur_h: Option<isize>,
    dialing: bool,
    dial_profile: Option<String>,
    /// Profile last seen connected (used only to log real losses).
    connected_profile: Option<String>,
    dial_started: Instant,
    attempt: u32,
    next_try: Instant,
    last_error: Option<String>,
    probes: HashMap<String, Probe>,
    /// Handles we already asked RAS to hang up (handle -> when).
    hung: HashMap<isize, Instant>,
    /// Number of recent failed failbacks (lengthens the stability window).
    penalty: u32,
    /// Profile we failed back to, and when: a quick failure counts as a failed failback.
    failback_watch: Option<(String, Instant)>,
    /// Our profile names that clash with foreign entries of the shared phonebook.
    pbk_conflicts: Vec<String>,
    /// Host routes WE added so a VPN server outside the LAN is reachable although the
    /// machine has no default gateway: (profile, route). Only these are ever deleted.
    server_routes: Vec<(String, Route)>,
    /// Host route that sends the connectivity ping of the current tunnel through that tunnel.
    ping_route: Option<PingRoute>,
    ping_retry_at: Instant,
    /// Profile whose server has no route and for which no single gateway could be chosen:
    /// (profile, server, number of gateways found).
    route_problem: Option<(String, Ipv4Addr, usize)>,
    /// Profile whose server name could not be resolved: (profile, host name).
    dns_problem: Option<(String, String)>,
    /// Phonebook entry name -> the IP we resolved and dial instead of the server name
    /// (PPTP and L2TP only), so RAS never depends on the system DNS for it.
    dial_addr: HashMap<String, String>,
    /// How a PUBLIC VPN server is reached outside the tunnels: (profile, server, gateway).
    /// Ours or somebody else's (RAS's own host route, the administrator's): the
    /// administrator wants to see the path either way.
    server_paths: Vec<(String, Ipv4Addr, Ipv4Addr)>,
}

/// PPTP and L2TP/IPsec (PSK) do not check the server name, so they can be dialed by IP.
/// SSTP needs the name (TLS certificate), IKEv2 its certificate name.
fn dial_by_ip(p: crate::proto::Proto) -> bool {
    matches!(p, crate::proto::Proto::Pptp | crate::proto::Proto::L2tp)
}

fn hostname() -> String {
    std::env::var("COMPUTERNAME").unwrap_or_else(|_| "unknown".into())
}

impl Engine {
    fn new(
        store: Store,
        tx: UnboundedSender<Cmd>,
        snap_tx: watch::Sender<Snapshot>,
        settings_tx: watch::Sender<Settings>,
        stats_rx: watch::Receiver<MonitorStats>,
    ) -> Self {
        let mut e = Self {
            tx,
            snap_tx,
            settings_tx,
            stats_rx,
            store,
            phase: Phase::Idle,
            cur_h: None,
            dialing: false,
            dial_profile: None,
            connected_profile: None,
            dial_started: Instant::now(),
            attempt: 0,
            next_try: Instant::now(),
            last_error: None,
            probes: HashMap::new(),
            hung: HashMap::new(),
            penalty: 0,
            failback_watch: None,
            pbk_conflicts: Vec::new(),
            server_routes: Vec::new(),
            ping_route: None,
            ping_retry_at: Instant::now(),
            route_problem: None,
            dns_problem: None,
            dial_addr: HashMap::new(),
            server_paths: Vec::new(),
        };
        e.write_pbk();
        e.publish_settings();
        e
    }

    // ------------------------------------------------------------ plumbing

    fn probe_names(&self) -> Vec<String> {
        self.probes.keys().cloned().collect()
    }

    fn write_pbk(&mut self) {
        match self.store.write_pbk(&self.probe_names(), &self.dial_addr) {
            Ok(conflicts) => {
                if conflicts != self.pbk_conflicts {
                    if !conflicts.is_empty() {
                        tracing::error!(
                            "phonebook: entries with these names exist and were not created by vpnm, left untouched: {:?}",
                            conflicts
                        );
                    }
                    self.pbk_conflicts = conflicts;
                }
            }
            Err(e) => tracing::error!("cannot write phonebook: {}", e),
        }
    }

    fn save_config(&mut self) -> Result<(), String> {
        self.store.save_config().map_err(|e| e.to_string())?;
        self.write_pbk();
        Ok(())
    }

    /// The host the monitor pings for the desired profile: its own `ping_host`, else the global one.
    fn effective_ping_host(&self) -> Option<String> {
        let d = self.store.state.desired.as_ref()?;
        let own = self.store.profile(d).map(|p| p.ping_host.trim().to_string()).unwrap_or_default();
        Some(if own.is_empty() { self.store.config.monitor.host.clone() } else { own })
    }

    fn drop_ping_route(&mut self) {
        if let Some(r) = self.ping_route.take() {
            if r.created {
                net::del_route(&r.route);
            }
        }
    }

    /// Keep a /32 host route "ping host -> the tunnel interface" while the tunnel is up, so the
    /// check measures what passes THROUGH this tunnel, whatever the default route is (a tunnel
    /// without "all traffic", or a machine with no default route at all). The route is bound to
    /// the PPP interface, so it disappears with the tunnel; we also delete it ourselves.
    fn sync_ping_route(&mut self) {
        let host = self.effective_ping_host();
        let (Some(name), Some(host)) = (self.store.state.desired.clone(), host) else {
            self.drop_ping_route();
            return;
        };
        if self.phase != Phase::Connected || !self.store.config.monitor.enabled {
            self.drop_ping_route();
            return;
        }
        let Some(idx) = net::if_index_by_alias(&name) else {
            self.drop_ping_route();
            return;
        };
        if let Some(r) = &self.ping_route {
            if r.host == host && r.route.if_index == idx && r.resolved_at.elapsed() < PING_RESOLVE_EVERY {
                return;
            }
        }
        if Instant::now() < self.ping_retry_at {
            return;
        }
        self.drop_ping_route();
        let retry = Instant::now() + Duration::from_secs(30);
        let h = host.clone();
        let Some(ip) = tokio::task::block_in_place(|| crate::icmp::resolve_v4(&h)) else {
            tracing::warn!("ping host '{}' of '{}' cannot be resolved (retry in 30 s)", host, name);
            self.ping_retry_at = retry;
            return;
        };
        if self.server_routes.iter().any(|(_, r)| r.dest == ip) {
            tracing::warn!("ping host '{}' is the VPN server itself: it cannot be reached through the tunnel it carries", host);
            self.ping_retry_at = retry;
            return;
        }
        let route = Route { dest: ip, if_index: idx, next_hop: Ipv4Addr::UNSPECIFIED };
        match net::add_route(&route) {
            Ok(created) => {
                tracing::info!("connectivity ping of '{}': {} ({}) is routed through the tunnel", name, host, ip);
                self.ping_route = Some(PingRoute { host, ip, route, created, resolved_at: Instant::now() });
            }
            Err(e) => {
                tracing::warn!("cannot add the ping route to {} through '{}': error {} (retry in 30 s)", ip, name, e);
                self.ping_retry_at = retry;
            }
        }
    }

    fn publish_settings(&self) {
        let pw = self.store.get_secret("@mail").ok().map(|s| s.0).filter(|p| !p.is_empty());
        let _ = self.settings_tx.send(Settings {
            monitor: self.store.config.monitor.clone(),
            mail: self.store.config.mail.clone(),
            mail_password: pw,
        });
    }

    fn publish_snapshot(&self) {
        let new = Snapshot {
            desired: self.store.state.desired.clone(),
            phase: self.phase.as_str().to_string(),
            last_error: self.last_error.clone(),
            ping_host: self.effective_ping_host(),
            ping_ip: self.ping_route.as_ref().map(|r| r.ip),
        };
        self.snap_tx.send_if_modified(|s| {
            if *s != new {
                *s = new;
                true
            } else {
                false
            }
        });
    }

    fn all_conns(&self) -> Vec<ras::Conn> {
        let pbk = paths::pbk_path().to_string_lossy().to_lowercase();
        ras::enum_connections().into_iter().filter(|c| c.pbk.to_lowercase() == pbk).collect()
    }

    /// Connections of the real profiles (probe tunnels excluded).
    fn main_conns(&self) -> Vec<ras::Conn> {
        self.all_conns().into_iter().filter(|c| !is_probe_entry(&c.entry)).collect()
    }

    fn chain(&self) -> Vec<String> {
        self.store.config.profiles.iter().filter(|p| p.auto).map(|p| p.name.clone()).collect()
    }

    /// Automation applies while failover is on and the desired profile is part of the chain.
    fn auto_active(&self) -> bool {
        self.store.config.failover.enabled
            && self
                .store
                .state
                .desired
                .as_ref()
                .map_or(false, |d| self.store.profile(d).map_or(false, |p| p.auto))
    }

    fn window(&self) -> Duration {
        stable_window(self.store.config.failover.stable_minutes, self.penalty)
    }

    fn notify(&self, ev: Event, subject: &str, body: String) {
        let st = self.settings_tx.borrow().clone();
        let on = match ev {
            Event::Failover => st.mail.events.failover,
            Event::Failback => st.mail.events.failback,
        };
        if !st.mail.enabled || !on {
            return;
        }
        let subj = format!("{} {}", st.mail.subject, subject);
        tokio::spawn(async move {
            match crate::mail::send(st.mail, st.mail_password, subj, body).await {
                Ok(()) => tracing::info!("event mail sent"),
                Err(e) => tracing::error!("event mail failed: {:#}", e),
            }
        });
    }

    // ------------------------------------------------------------ dialing

    fn fail(&mut self, msg: String) {
        self.fail_code(msg, None);
    }

    /// Is there another profile the automation could move to from the desired one?
    fn has_alternative(&self) -> bool {
        if !self.auto_active() {
            return false;
        }
        match self.store.state.desired.clone() {
            Some(cur) => next_down(&self.chain(), &cur).is_some(),
            None => false,
        }
    }

    fn fail_code(&mut self, msg: String, code: Option<u32>) {
        self.attempt += 1;
        let wait = retry_wait(self.attempt, self.has_alternative(), code.map_or(false, is_account_error));
        tracing::warn!("connect failed: {} (retry in {}s)", msg, wait.as_secs());
        self.last_error = Some(msg);
        self.next_try = Instant::now() + wait;
        self.dialing = false;
        self.cur_h = None;
        self.phase = Phase::Idle;
        if self.auto_active() && self.attempt >= self.store.config.failover.dial_failures {
            self.failover_down("dial failures");
        }
    }

    /// Hang up once: the teardown takes seconds and every tick sees the connection
    /// until it is gone, so remember what we already asked for.
    fn hang(&mut self, h: isize, entry: &str, why: &str) {
        let now = Instant::now();
        self.hung.retain(|_, t| now.duration_since(*t) < Duration::from_secs(30));
        if self.hung.contains_key(&h) {
            return;
        }
        tracing::info!("hanging up '{}' ({})", entry, why);
        ras::hangup(h);
        self.hung.insert(h, now);
    }

    fn cancel_dial(&mut self, why: &str) {
        if let Some(h) = self.cur_h.take() {
            if self.dialing {
                tracing::info!("cancelling dial in flight ({})", why);
                ras::hangup(h);
            }
        }
        self.dialing = false;
        self.dial_profile = None;
    }

    /// A VPN server outside the LAN needs a route on the machine. Administrators often
    /// forget it: the host has no default gateway, only a static route or two for the
    /// LAN, so Windows cannot even send the first packet. If Windows has no route to the
    /// server outside the tunnels and the real network has exactly ONE gateway, pin a host
    /// route to the server through it (marker metric, deleted by us only). With several
    /// gateways nothing is guessed: the problem is reported instead.
    ///
    /// The server may be given as a name: it is resolved here (the system resolver, so
    /// the DNS servers of the network cards) on EVERY dial, and every address it has gets a
    /// route, because RAS resolves the name itself and may pick any of them. Routes of
    /// addresses the name no longer has are removed.
    ///
    /// Returns the address to dial (one of the resolved ones, rotating with the attempt
    /// number so a dead address does not block the others), None if nothing resolved.
    fn ensure_server_route(&mut self, name: &str, profile: &Profile) -> Option<Ipv4Addr> {
        // only the host is resolved and routed; a ":port" is for the dial itself
        let addr = crate::proto::host_of(&profile.addr);
        let dns = profile.dns_servers();
        let ips = tokio::task::block_in_place(|| crate::icmp::resolve_server_v4(&addr, &dns));
        self.dns_problem = None;
        // our routes of this profile whose address the name does not have any more
        let stale: Vec<Route> = self
            .server_routes
            .iter()
            .filter(|(n, r)| n == name && !ips.contains(&r.dest))
            .map(|(_, r)| *r)
            .collect();
        for r in &stale {
            net::del_route(r);
            tracing::info!("removed our host route to {} ('{}' no longer resolves to it)", r.dest, name);
        }
        self.server_routes.retain(|(n, r)| !(n == name && !ips.contains(&r.dest)));
        if ips.is_empty() {
            tracing::warn!("cannot resolve '{}' (profile '{}'): the dial will fail", addr, name);
            self.dns_problem = Some((name.to_string(), addr.to_string()));
            self.route_problem = None;
            return None;
        }
        let chosen = ips[self.attempt as usize % ips.len()];
        let mut gateway: Option<net::Gateway> = None;
        let mut problem: Option<(String, Ipv4Addr, usize)> = None;
        let mut added = false;
        self.server_paths.retain(|(n, _, _)| n != name);
        // only servers OUTSIDE the private networks are worth a line in the status
        let note = |paths: &mut Vec<(String, Ipv4Addr, Ipv4Addr)>, ip: Ipv4Addr, via: Ipv4Addr| {
            if !ip.is_private() && !ip.is_loopback() && !ip.is_link_local() && !via.is_unspecified() {
                paths.push((name.to_string(), ip, via));
            }
        };
        for ip in ips {
            if let Some((_, r)) = self.server_routes.iter().find(|(n, r)| n == name && r.dest == ip) {
                note(&mut self.server_paths, ip, r.next_hop);
                continue; // ours from an earlier dial
            }
            if let Some(r) = net::route_outside_tunnels(ip) {
                tracing::debug!("route to {} ('{}') already exists via {} (interface {}): nothing to add", ip, name, r.next_hop, r.if_index);
                note(&mut self.server_paths, ip, r.next_hop);
                continue; // reachable: default gateway, static route, on-link or RAS's own host route
            }
            match gateway.get_or_insert_with(net::physical_gateway) {
                net::Gateway::One { if_index, next_hop } => {
                    let r = Route { dest: ip, if_index: *if_index, next_hop: *next_hop };
                    match net::add_route(&r) {
                        Ok(created) => {
                            tracing::info!(
                                "no route to {} ('{}'): added host route via {} (the only gateway of this machine){}",
                                ip, name, r.next_hop, if created { "" } else { " [already existed]" }
                            );
                            if created {
                                self.server_routes.push((name.to_string(), r));
                                added = true;
                            }
                            note(&mut self.server_paths, ip, r.next_hop);
                        }
                        Err(e) => tracing::warn!("cannot add the host route to {}: error {}", ip, e),
                    }
                }
                net::Gateway::None => {
                    tracing::warn!("no route to {} ('{}') and this machine has no gateway to route it through", ip, name);
                    problem = Some((name.to_string(), ip, 0));
                }
                net::Gateway::Many(n) => {
                    tracing::warn!("no route to {} ('{}') and {} different gateways exist: not guessing", ip, name, n);
                    problem = Some((name.to_string(), ip, *n));
                }
            }
        }
        self.route_problem = problem;
        if added {
            // RAS resolves the name itself: do not let an earlier "no data" answer stand
            crate::icmp::flush_dns_cache();
        }
        Some(chosen)
    }

    /// Delete the host routes we added for profiles other than `keep`.
    fn drop_server_routes(&mut self, keep: Option<&str>) {
        let mut i = 0;
        while i < self.server_routes.len() {
            if Some(self.server_routes[i].0.as_str()) != keep {
                let (_, r) = self.server_routes.remove(i);
                net::del_route(&r);
                tracing::info!("removed our host route to {}", r.dest);
            } else {
                i += 1;
            }
        }
        self.server_paths.retain(|(n, _, _)| Some(n.as_str()) == keep);
        // the dialed IP is forgotten with the profile: the phonebook shows the name again
        let before = self.dial_addr.len();
        self.dial_addr.retain(|k, _| crate::pbk::is_probe_entry(k) || Some(k.as_str()) == keep);
        if self.dial_addr.len() != before {
            self.write_pbk();
        }
        if keep.is_none() {
            self.route_problem = None;
            self.dns_problem = None;
        }
    }

    fn start_dial(&mut self, name: &str) {
        let Some(profile) = self.store.profile(name).cloned() else {
            self.fail(format!("profile '{}' not found", name));
            return;
        };
        let (pass, psk) = match self.store.get_secret(name) {
            Ok(s) => s,
            Err(e) => {
                self.fail(format!("cannot read credentials: {}", e));
                return;
            }
        };
        // Find the server (internal DNS first), make sure there is a route to it, and for
        // PPTP/L2TP dial the IP itself: the name may be unknown to the DNS Windows uses
        // before the tunnel exists, and a tunnel in use prefers its own DNS.
        let chosen = self.ensure_server_route(name, &profile);
        match chosen {
            Some(ip) if dial_by_ip(profile.proto) && crate::proto::host_of(&profile.addr) != ip.to_string() => {
                tracing::info!("dialing '{}' by the address {} (resolved from '{}')", name, ip, profile.addr);
                self.dial_addr.insert(name.to_string(), ip.to_string());
            }
            _ => {
                self.dial_addr.remove(name);
            }
        }
        // RAS rewrites the phonebook itself after connects; make sure every entry
        // is present and well-formed before each dial.
        self.write_pbk();
        if self.pbk_conflicts.iter().any(|n| n == name) {
            self.fail(format!(
                "the Windows phonebook already has an entry named '{}' that vpnm did not create; rename the profile",
                name
            ));
            return;
        }
        let pbk = paths::pbk_path().to_string_lossy().to_string();
        if let Some(k) = psk {
            if let Err(c) = ras::set_psk(&pbk, name, &k) {
                self.fail(format!("cannot store PSK: {}", ras::explain(c)));
                return;
            }
        }
        tracing::info!("dialing '{}' ({:?} -> {})", name, profile.proto, profile.addr);
        match ras::dial_start(&pbk, name, &profile.user, &pass) {
            Ok(h) => {
                self.cur_h = Some(h);
                self.dialing = true;
                self.dial_profile = Some(name.to_string());
                self.dial_started = Instant::now();
                self.phase = Phase::Dialing;
            }
            Err(c) => self.fail_code(ras::explain(c), Some(c)),
        }
    }

    fn reconcile(&mut self) {
        let conns = self.main_conns();
        match self.store.state.desired.clone() {
            None => {
                for c in &conns {
                    self.hang(c.hconn, &c.entry, "desired: off");
                }
                self.cancel_dial("desired: off");
                self.drop_server_routes(None);
                self.phase = Phase::Idle;
            }
            Some(want) => {
                self.drop_server_routes(Some(want.as_str()));
                // A dial in flight for some other profile: cancel it, latest intent wins.
                if self.dialing && self.dial_profile.as_deref() != Some(want.as_str()) {
                    self.cancel_dial("desired profile changed");
                    self.next_try = Instant::now();
                }
                let mut mine: Option<(isize, i64)> = None;
                let mut hung_up = false;
                for c in &conns {
                    if c.entry == want && c.state != ras::state_disconnected() {
                        mine = Some((c.hconn, c.state));
                    } else {
                        self.hang(c.hconn, &c.entry, "not desired");
                        hung_up = true;
                    }
                }
                if hung_up && mine.is_none() {
                    // Do not dial while the previous tunnel still owns the routes to
                    // the server (it made the next dial fail with 619). The RAS
                    // disconnect notification / next tick brings us back here.
                    self.next_try = Instant::now() + Duration::from_millis(800);
                    return;
                }
                match mine {
                    Some((h, st)) => {
                        self.cur_h = Some(h);
                        if st == ras::state_connected() {
                            self.phase = Phase::Connected;
                            self.connected_profile = Some(want.clone());
                            self.dialing = false;
                        } else {
                            self.phase = Phase::Dialing;
                        }
                    }
                    None => {
                        if self.connected_profile.take().as_deref() == Some(want.as_str()) {
                            tracing::warn!("connection '{}' lost", want);
                        }
                        let stuck = self.dialing && self.dial_started.elapsed() > Duration::from_secs(120);
                        if self.dialing && !stuck {
                            // dial callback has not reported yet
                            return;
                        }
                        self.dialing = false;
                        self.phase = Phase::Idle;
                        if Instant::now() >= self.next_try {
                            self.start_dial(&want);
                        }
                    }
                }
            }
        }
    }

    fn on_dial(&mut self, ev: DialEvent) {
        // Probe tunnels have their own handles.
        if let Some(name) = self.probes.iter().find(|(_, p)| p.h == Some(ev.hconn)).map(|(n, _)| n.clone()) {
            if ev.error != 0 {
                self.probe_fail(&name, ras::explain(ev.error));
            } else if ev.state == ras::state_connected() {
                if let Some(p) = self.probes.get_mut(&name) {
                    p.dialing = false;
                }
            } else if ev.state == ras::state_disconnected() && self.probes.get(&name).map_or(false, |p| p.dialing) {
                self.probe_fail(&name, "disconnected during dial".into());
            }
            return;
        }
        if Some(ev.hconn) != self.cur_h {
            return;
        }
        if ev.error != 0 {
            ras::hangup(ev.hconn);
            self.fail_code(ras::explain(ev.error), Some(ev.error));
        } else if ev.state == ras::state_connected() {
            tracing::info!("connected");
            self.attempt = 0;
            self.last_error = None;
            self.dialing = false;
            self.phase = Phase::Connected;
        } else if ev.state == ras::state_disconnected() && self.dialing {
            ras::hangup(ev.hconn);
            self.fail("disconnected during dial".into());
        }
    }

    fn set_desired(&mut self, d: Option<String>) -> Result<(), String> {
        self.store.state.desired = d;
        self.store.save_state().map_err(|e| e.to_string())?;
        self.next_try = Instant::now();
        self.attempt = 0;
        self.last_error = None;
        Ok(())
    }

    // ------------------------------------------------------------ failover down

    fn failover_down(&mut self, reason: &str) {
        let Some(cur) = self.store.state.desired.clone() else { return };
        let chain = self.chain();
        let Some(next) = next_down(&chain, &cur) else { return };
        if let Some((_, t)) = self.failback_watch.take() {
            if t.elapsed() < WATCH_RESET {
                self.penalty = (self.penalty + 1).min(3);
                tracing::warn!("failback target failed quickly, stability window x{}", 1u32 << self.penalty);
            }
        }
        tracing::warn!("failover: '{}' -> '{}' ({})", cur, next, reason);
        self.notify(
            Event::Failover,
            "failover",
            format!("Switched from '{}' to '{}'.\nReason: {}.\nServer: {}", cur, next, reason, hostname()),
        );
        self.stop_probes();
        self.store.state.desired = Some(next);
        let _ = self.store.save_state();
        self.attempt = 0;
        self.last_error = None;
        self.next_try = Instant::now();
    }

    fn on_ping_fail(&mut self) {
        if self.phase != Phase::Connected {
            return;
        }
        match ping_fail_action(self.auto_active(), self.chain().len()) {
            PingAction::Failover => self.failover_down("no internet through the tunnel"),
            PingAction::Keep => tracing::warn!(
                "no internet through the tunnel; nothing to switch to, the tunnel stays as it is (the monitor keeps watching and mails)"
            ),
        }
    }

    // ------------------------------------------------------------ failback (probes)

    fn supervise(&mut self) {
        if !self.auto_active() || self.phase != Phase::Connected {
            if !self.probes.is_empty() {
                self.stop_probes();
            }
            return;
        }
        let chain = self.chain();
        let Some(cur) = self.store.state.desired.clone() else { return };
        let targets = failback_targets(&chain, &cur);
        if targets.is_empty() {
            if !self.probes.is_empty() {
                self.stop_probes();
            }
            self.penalty_decay();
            return;
        }
        self.penalty_decay();

        let stale: Vec<String> = self.probes.keys().filter(|k| !targets.contains(k)).cloned().collect();
        for s in stale {
            self.stop_probe(&s);
        }
        let conns = self.all_conns();
        for t in &targets {
            self.drive_probe(t, &conns);
        }

        let window = self.window();
        let winner = {
            let probes = &self.probes;
            pick_failback(&chain, &cur, &|n| {
                probes.get(n).and_then(|p| p.stable_since).map_or(false, |s| s.elapsed() >= window)
            })
        };
        if let Some(to) = winner {
            self.do_failback(&cur, to);
        }
    }

    /// Long stability on a failback target clears the penalty.
    fn penalty_decay(&mut self) {
        if let Some((_, t)) = &self.failback_watch {
            if t.elapsed() > WATCH_RESET {
                self.penalty = 0;
                self.failback_watch = None;
            }
        }
    }

    fn do_failback(&mut self, from: &str, to: String) {
        tracing::info!("failback: '{}' -> '{}' (stable for {} s)", from, to, self.window().as_secs());
        self.notify(
            Event::Failback,
            "failback",
            format!(
                "Returned from '{}' to '{}' after {} min of stable connectivity.\nServer: {}",
                from,
                to,
                self.window().as_secs() / 60,
                hostname()
            ),
        );
        self.stop_probes();
        self.failback_watch = Some((to.clone(), Instant::now()));
        self.store.state.desired = Some(to);
        let _ = self.store.save_state();
        self.attempt = 0;
        self.last_error = None;
        self.next_try = Instant::now();
    }

    fn drive_probe(&mut self, name: &str, conns: &[ras::Conn]) {
        if !self.probes.contains_key(name) {
            self.probes.insert(name.to_string(), Probe::new());
            self.write_pbk(); // the probe entry appears in the phonebook only now
        }
        let entry = probe_entry(name);
        let conn = conns.iter().find(|c| c.entry == entry).cloned();
        let (dialing, connected, started, next_try) = {
            let p = &self.probes[name];
            (p.dialing, p.connected, p.dial_started, p.next_try)
        };
        match conn {
            Some(c) if c.state == ras::state_connected() => {
                if !connected {
                    self.probe_up(name);
                }
                self.probe_ping(name);
            }
            Some(c) => {
                if c.state == ras::state_disconnected() {
                    ras::hangup(c.hconn);
                }
                // otherwise still dialing / tearing down: wait
            }
            None => {
                if connected {
                    self.probe_fail(name, "probe tunnel lost".into());
                } else if dialing {
                    if started.elapsed() > Duration::from_secs(120) {
                        self.probe_fail(name, "dial timeout".into());
                    }
                } else if Instant::now() >= next_try {
                    self.probe_dial(name);
                }
            }
        }
    }

    fn probe_dial(&mut self, name: &str) {
        let Some(profile) = self.store.profile(name).cloned() else { return };
        let (pass, psk) = match self.store.get_secret(name) {
            Ok(s) => s,
            Err(e) => {
                self.probe_fail(name, format!("cannot read credentials: {}", e));
                return;
            }
        };
        let addr = crate::proto::host_of(&profile.addr);
        let dns = profile.dns_servers();
        let server = tokio::task::block_in_place(|| crate::icmp::resolve_server_v4(&addr, &dns).into_iter().next());
        let Some(server) = server else {
            self.probe_fail(name, format!("cannot resolve the server name '{}'", addr));
            return;
        };
        // The probe tunnel must be dialed over the real network, not through the
        // tunnel in use: ask Windows how it reaches the server without tunnels
        // (gateway, static route or on-link) and pin exactly that. Servers often have
        // no default gateway at all, so a "physical gateway" cannot be assumed.
        let Some(route) = net::route_outside_tunnels(server) else {
            self.probe_fail(
                name,
                format!("no route to {} outside the tunnels (reachable only through the active VPN)", server),
            );
            return;
        };
        let created = match net::add_route(&route) {
            Ok(c) => c,
            Err(e) => {
                self.probe_fail(name, format!("cannot add host route: {}", e));
                return;
            }
        };
        if created {
            // only routes we made ourselves are ever deleted again
            if let Some(p) = self.probes.get_mut(name) {
                p.routes.push(route);
            }
        } else {
            tracing::info!("host route to {} already exists (administrator's or RAS); using it, not touching it", server);
        }
        // PPTP/L2TP: dial the address we resolved (see start_dial)
        if dial_by_ip(profile.proto) && crate::proto::host_of(&profile.addr) != server.to_string() {
            self.dial_addr.insert(probe_entry(name), server.to_string());
        } else {
            self.dial_addr.remove(&probe_entry(name));
        }
        self.write_pbk();
        let entry = probe_entry(name);
        let pbk = paths::pbk_path().to_string_lossy().to_string();
        if let Some(k) = psk {
            if let Err(c) = ras::set_psk(&pbk, &entry, &k) {
                self.probe_fail(name, format!("cannot store PSK: {}", ras::explain(c)));
                return;
            }
        }
        tracing::info!(
            "probing '{}' ({:?} -> {}) over interface {} next hop {}",
            name,
            profile.proto,
            profile.addr,
            route.if_index,
            route.next_hop
        );
        match ras::dial_start(&pbk, &entry, &profile.user, &pass) {
            Ok(h) => {
                if let Some(p) = self.probes.get_mut(name) {
                    p.h = Some(h);
                    p.dialing = true;
                    p.dial_started = Instant::now();
                }
            }
            Err(c) => self.probe_fail(name, ras::explain(c)),
        }
    }

    /// The probe tunnel is connected: route the ping target through it.
    fn probe_up(&mut self, name: &str) {
        let entry = probe_entry(name);
        let own = self.store.profile(name).map(|p| p.ping_host.trim().to_string()).unwrap_or_default();
        let host = if own.is_empty() { self.store.config.monitor.host.clone() } else { own };
        let target = tokio::task::block_in_place(|| crate::icmp::resolve_v4(&host));
        let idx = net::if_index_by_alias(&entry);
        let (Some(target), Some(idx)) = (target, idx) else {
            self.probe_fail(name, "cannot resolve ping host or find the probe interface".into());
            return;
        };
        let route = Route { dest: target, if_index: idx, next_hop: Ipv4Addr::UNSPECIFIED };
        let created = match net::add_route(&route) {
            Ok(c) => c,
            Err(e) => {
                self.probe_fail(name, format!("cannot add ping route: {}", e));
                return;
            }
        };
        if let Some(p) = self.probes.get_mut(name) {
            if created {
                p.routes.push(route);
            }
            p.ping_ip = Some(target);
            p.connected = true;
            p.stable_since = None;
            p.next_ping = Instant::now();
            p.last_error = None;
            p.attempt = 0;
        }
        tracing::info!("probe '{}' is up, pinging {} through it", name, target);
    }

    fn probe_ping(&mut self, name: &str) {
        let now = Instant::now();
        let tx = self.tx.clone();
        let Some(p) = self.probes.get_mut(name) else { return };
        if p.pinging || now < p.next_ping {
            return;
        }
        let Some(ip) = p.ping_ip else { return };
        p.pinging = true;
        p.next_ping = now + PROBE_PING_EVERY;
        let n = name.to_string();
        tokio::task::spawn_blocking(move || {
            let ok = crate::icmp::ping_ip(ip, 2000);
            let _ = tx.send(Cmd::ProbePing { profile: n, ok });
        });
    }

    fn probe_fail(&mut self, name: &str, msg: String) {
        let Some(p) = self.probes.get_mut(name) else { return };
        if let Some(h) = p.h.take() {
            ras::hangup(h);
        }
        for r in p.routes.drain(..) {
            net::del_route(&r);
        }
        p.dialing = false;
        p.connected = false;
        p.stable_since = None;
        p.ping_ip = None;
        p.pinging = false;
        p.attempt += 1;
        let wait = probe_backoff(p.attempt);
        p.next_try = Instant::now() + wait;
        tracing::info!("probe '{}' failed: {} (retry in {}s)", name, msg, wait.as_secs());
        p.last_error = Some(msg);
    }

    fn stop_probe(&mut self, name: &str) {
        self.dial_addr.remove(&probe_entry(name));
        if let Some(mut p) = self.probes.remove(name) {
            if let Some(h) = p.h.take() {
                ras::hangup(h);
            }
            for r in p.routes.drain(..) {
                net::del_route(&r);
            }
        }
        let entry = probe_entry(name);
        for c in self.all_conns() {
            if c.entry == entry {
                ras::hangup(c.hconn);
            }
        }
        self.write_pbk();
    }

    fn stop_probes(&mut self) {
        for n in self.probe_names() {
            self.stop_probe(&n);
        }
    }

    // ------------------------------------------------------------ requests

    fn status(&self) -> serde_json::Value {
        let fo = &self.store.config.failover;
        let ping = self.stats_rx.borrow().clone();
        let probes: Vec<_> = self
            .probes
            .iter()
            .map(|(n, p)| {
                json!({
                    "profile": n,
                    "state": if p.connected { "connected" } else if p.dialing { "dialing" } else { "waiting" },
                    "stable_s": p.stable_since.map(|s| s.elapsed().as_secs()),
                    "error": p.last_error,
                    // machine-readable class so the UI can word it properly
                    "error_code": p.last_error.as_deref().map(|e| {
                        if e.starts_with("no route") { "no_route" }
                        else if e.starts_with("cannot resolve") { "no_dns" }
                        else { "dial" }
                    }),
                    "retry_in_s": p.next_try.saturating_duration_since(Instant::now()).as_secs(),
                })
            })
            .collect();
        json!({
            "desired": self.store.state.desired,
            "phase": self.phase.as_str(),
            "attempt": self.attempt,
            "last_error": self.last_error,
            "retry_in_s": self.next_try.saturating_duration_since(Instant::now()).as_secs(),
            "ras_all": ras::enum_connections().iter().map(|c| json!({
                "entry": c.entry, "pbk": c.pbk, "state": c.state,
            })).collect::<Vec<_>>(),
            "connections": self.main_conns().iter().map(|c| json!({
                "profile": c.entry,
                "connected": c.state == ras::state_connected(),
                "device": c.device,
            })).collect::<Vec<_>>(),
            "warnings": self.warnings(),
            "defaults": self.store.config.profile_defaults,
            "ping": {
                "active": ping.active,
                "host": ping.host,
                "last_ok": ping.last_ok,
                "fails": ping.fails,
                "threshold": ping.threshold,
            },
            "failover": {
                "enabled": fo.enabled,
                "auto": self.auto_active(),
                "chain": self.chain(),
                "stable_minutes": fo.stable_minutes,
                "window_s": self.window().as_secs(),
                "penalty": self.penalty,
                "probes": probes,
            },
        })
    }

    fn warnings(&self) -> Vec<serde_json::Value> {
        let mut w = Vec::new();
        if !self.pbk_conflicts.is_empty() {
            w.push(json!({ "code": "pbk_conflict", "names": self.pbk_conflicts }));
        }
        for (name, ip, via) in &self.server_paths {
            w.push(json!({ "code": "server_route", "profile": name, "server": ip.to_string(), "via": via.to_string() }));
        }
        // These two describe the LAST dial attempt: once the tunnel is up they are history
        // (a stale "cannot resolve" next to a working connection only confuses).
        if self.phase != Phase::Connected {
            if let Some((name, host)) = &self.dns_problem {
                w.push(json!({ "code": "server_unresolved", "profile": name, "host": host }));
            }
            if let Some((name, server, n)) = &self.route_problem {
                w.push(json!({ "code": "server_no_route", "profile": name, "server": server.to_string(), "gateways": n }));
            }
        }
        w
    }

    fn handle_request(&mut self, req: Request) -> Response {
        match req {
            Request::Hello => Response::ok(json!({
                "product": "vpnm",
                "version": env!("CARGO_PKG_VERSION"),
                "api": 1,
                "exe": std::env::current_exe().ok().map(|p| p.display().to_string()),
                "capabilities": ["failover", "probes", "mail", "monitor", "shared-phonebook-merge"],
            })),
            Request::Status => Response::ok(self.status()),
            Request::ListProfiles => {
                let chain = self.chain();
                let list: Vec<_> = self
                    .store
                    .config
                    .profiles
                    .iter()
                    .map(|p| {
                        json!({
                            "name": p.name, "addr": p.addr, "proto": p.proto, "user": p.user,
                            "default_gateway": p.default_gateway,
                            "dns_use": p.dns_use,
                            "dns": p.dns,
                            "ping_host": p.ping_host,
                            "has_password": self.store.has_secret(&p.name),
                            "auto": p.auto,
                            "rank": chain.iter().position(|n| n == &p.name).map(|i| i + 1),
                        })
                    })
                    .collect();
                Response::ok(json!(list))
            }
            Request::Connect { profile } => {
                if self.store.profile(&profile).is_none() {
                    return Response::err(format!("no such profile: {}", profile));
                }
                if let Err(e) = self.set_desired(Some(profile)) {
                    return Response::err(e);
                }
                self.failback_watch = None;
                Response::done()
            }
            Request::Disconnect => match self.set_desired(None) {
                Ok(()) => Response::done(),
                Err(e) => Response::err(e),
            },
            Request::SaveProfile { name, addr, proto, user, pass, psk, default_gateway, auto, dns_use, dns, ping_host } => {
                if let Some(why) = crate::proto::name_problem(&name) {
                    return Response::err(why);
                }
                let addr = addr.trim().to_string();
                if !valid_addr(&addr) {
                    return Response::err("invalid server address");
                }
                match crate::proto::parse_server(&addr) {
                    Err(e) => return Response::err(e),
                    Ok((_, Some(_))) if proto != crate::proto::Proto::Sstp => {
                        return Response::err(
                            &t("a port in the address is supported only for SSTP: for PPTP, L2TP and IKEv2 Windows sets the port itself and it cannot be changed"),
                        );
                    }
                    Ok(_) => {}
                }
                if user.chars().any(|c| c.is_control()) {
                    return Response::err("invalid user name");
                }
                let old = self.store.profile(&name).cloned();
                if old.is_none() && crate::pbk::foreign_names().contains(&name) {
                    return Response::err(format!(
                        "a connection named '{}' already exists in the Windows phonebook (not created by this program): choose another name",
                        name
                    ));
                }
                let defaults = self.store.config.profile_defaults.clone();
                let gw = default_gateway.or(old.as_ref().map(|p| p.default_gateway)).unwrap_or(defaults.default_gateway);
                let auto = auto.or(old.as_ref().map(|p| p.auto)).unwrap_or(false);
                let dns_use = dns_use.or(old.as_ref().map(|p| p.dns_use)).unwrap_or(defaults.dns_use);
                let dns = dns
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .or(old.as_ref().map(|p| p.dns.clone()))
                    .unwrap_or_else(|| defaults.dns.clone());
                // a list that does not parse is refused only when it is going to be used
                let dns = match crate::proto::parse_dns_list(&dns) {
                    Ok(v) => v.iter().map(|a| a.to_string()).collect::<Vec<_>>().join(","),
                    Err(e) if dns_use => return Response::err(e),
                    Err(_) => String::new(),
                };
                let ping_host = match ping_host {
                    Some(s) => {
                        if let Err(e) = crate::proto::check_ping_host(&s) {
                            return Response::err(e);
                        }
                        s.trim().to_string()
                    }
                    None => old.as_ref().map(|p| p.ping_host.clone()).unwrap_or_else(|| defaults.ping_host.clone()),
                };
                self.store.upsert_profile(Profile { name: name.clone(), addr, proto, user, default_gateway: gw, auto, dns_use, dns, ping_host });
                if let Err(e) = self.save_config() {
                    return Response::err(e);
                }
                if let Err(e) = self.store.set_secret(&name, pass.as_deref(), psk.as_deref()) {
                    return Response::err(e);
                }
                self.write_pbk(); // IpSecFlags depends on whether a PSK is stored
                Response::done()
            }
            Request::RenameProfile { name, new_name } => {
                if self.store.profile(&name).is_none() {
                    return Response::err(format!("no such profile: {}", name));
                }
                if name == new_name {
                    return Response::done();
                }
                if let Some(why) = crate::proto::name_problem(&new_name) {
                    return Response::err(why);
                }
                if self.store.profile(&new_name).is_some() {
                    return Response::err(format!("a profile named '{}' already exists", new_name));
                }
                if crate::pbk::foreign_names().contains(&new_name) {
                    return Response::err(format!(
                        "a connection named '{}' already exists in the Windows phonebook (not created by this program): choose another name",
                        new_name
                    ));
                }
                // Probe tunnels are keyed by profile name: drop them, supervise() rebuilds them.
                self.stop_probes();
                if let Err(e) = self.store.rename_profile(&name, &new_name) {
                    return Response::err(e);
                }
                if self.store.state.desired.as_deref() == Some(name.as_str()) {
                    // The live connection carries the old entry name: reconcile() hangs it up
                    // and dials again under the new name.
                    self.store.state.desired = Some(new_name.clone());
                    let _ = self.store.save_state();
                    self.attempt = 0;
                    self.next_try = Instant::now();
                    self.connected_profile = None;
                    self.cancel_dial("profile renamed");
                }
                if self.failback_watch.as_ref().map_or(false, |(n, _)| n == &name) {
                    self.failback_watch = None;
                }
                tracing::info!("profile '{}' renamed to '{}'", name, new_name);
                match self.save_config() {
                    Ok(()) => Response::done(),
                    Err(e) => Response::err(e),
                }
            }
            Request::MoveProfile { name, delta } => {
                let profiles = &mut self.store.config.profiles;
                let Some(i) = profiles.iter().position(|p| p.name == name) else {
                    return Response::err(format!("no such profile: {}", name));
                };
                let j = (i as i64 + delta as i64).clamp(0, profiles.len() as i64 - 1) as usize;
                if i != j {
                    let p = profiles.remove(i);
                    profiles.insert(j, p);
                    if let Err(e) = self.save_config() {
                        return Response::err(e);
                    }
                }
                Response::done()
            }
            Request::SetFailover { cfg } => {
                if !(1..=240).contains(&cfg.stable_minutes) {
                    return Response::err("stable_minutes must be 1..240");
                }
                if !(1..=20).contains(&cfg.dial_failures) {
                    return Response::err("dial_failures must be 1..20");
                }
                // Failover needs the ping monitor to notice a dead tunnel.
                if cfg.enabled && !self.store.config.monitor.enabled {
                    self.store.config.monitor.enabled = true;
                }
                self.store.config.failover = cfg;
                if let Err(e) = self.save_config() {
                    return Response::err(e);
                }
                self.publish_settings();
                Response::done()
            }
            Request::SetFailoverEnabled { enabled } => {
                // The ping monitor is what notices a dead tunnel; switching the
                // automation on switches it on too.
                if enabled && !self.store.config.monitor.enabled {
                    self.store.config.monitor.enabled = true;
                }
                self.store.config.failover.enabled = enabled;
                if let Err(e) = self.save_config() {
                    return Response::err(e);
                }
                self.publish_settings();
                Response::done()
            }
            Request::SetAuto { name, auto } => {
                let Some(p) = self.store.config.profiles.iter_mut().find(|p| p.name == name) else {
                    return Response::err(format!("no such profile: {}", name));
                };
                p.auto = auto;
                match self.save_config() {
                    Ok(()) => Response::done(),
                    Err(e) => Response::err(e),
                }
            }
            Request::GetSettings => Response::ok(json!({
                "monitor": self.store.config.monitor,
                "mail": self.store.config.mail,
                "failover": self.store.config.failover,
                "mail_has_password": self.store.has_secret("@mail"),
            })),
            Request::SetMonitor { cfg } => {
                if let Some(why) = monitor_off_refusal(cfg.enabled, self.store.config.failover.enabled) {
                    return Response::err(why);
                }
                if cfg.enabled && !crate::proto::valid_addr(&cfg.host) {
                    return Response::err("invalid ping host");
                }
                if cfg.interval_s < 3 || cfg.fail_threshold < 1 {
                    return Response::err("interval must be >= 3 s and threshold >= 1");
                }
                self.store.config.monitor = cfg;
                match self.save_config() {
                    Ok(()) => {
                        self.publish_settings();
                        Response::done()
                    }
                    Err(e) => Response::err(e),
                }
            }
            Request::SetMail { cfg, password } => {
                if !matches!(cfg.security.as_str(), "none" | "starttls" | "tls") {
                    return Response::err("security must be none, starttls or tls");
                }
                if cfg.smtp.chars().any(|c| c.is_control() || c.is_whitespace()) {
                    return Response::err("invalid SMTP host");
                }
                self.store.config.mail = cfg;
                if let Some(p) = password {
                    if let Err(e) = self.store.set_secret("@mail", Some(&p), None) {
                        return Response::err(e);
                    }
                }
                match self.save_config() {
                    Ok(()) => {
                        self.publish_settings();
                        Response::done()
                    }
                    Err(e) => Response::err(e),
                }
            }
            Request::TestMail => Response::err("handled by the IPC layer"),
            Request::DeleteProfile { name } => {
                if self.store.state.desired.as_deref() == Some(name.as_str()) {
                    if let Err(e) = self.set_desired(None) {
                        return Response::err(e);
                    }
                    self.reconcile();
                }
                self.stop_probe(&name);
                if !self.store.remove_profile(&name) {
                    return Response::err(format!("no such profile: {}", name));
                }
                match self.save_config() {
                    Ok(()) => Response::done(),
                    Err(e) => Response::err(e),
                }
            }
        }
    }
}

pub async fn run(
    store: Store,
    mut rx: UnboundedReceiver<Cmd>,
    tx: UnboundedSender<Cmd>,
    mut shutdown: watch::Receiver<bool>,
    snap_tx: watch::Sender<Snapshot>,
    settings_tx: watch::Sender<Settings>,
    stats_rx: watch::Receiver<MonitorStats>,
) {
    let mut e = Engine::new(store, tx, snap_tx, settings_tx, stats_rx);
    // Leftovers of a previous run: probe tunnels and their marker routes.
    let n = net::cleanup_stale();
    if n > 0 {
        tracing::info!("removed {} stale probe route(s)", n);
    }
    for c in e.all_conns() {
        if is_probe_entry(&c.entry) {
            tracing::info!("hanging up stale probe tunnel '{}'", c.entry);
            ras::hangup(c.hconn);
        }
    }
    e.reconcile();
    e.publish_snapshot();
    let mut tick = tokio::time::interval(Duration::from_secs(2));
    let mut ticks: u32 = 0;
    loop {
        tokio::select! {
            Some(cmd) = rx.recv() => {
                match cmd {
                    Cmd::Request(req, reply) => { let r = e.handle_request(req); let _ = reply.send(r); }
                    Cmd::Dial(ev) => e.on_dial(ev),
                    Cmd::RasChanged => {}
                    Cmd::PingFail => e.on_ping_fail(),
                    Cmd::ProbePing { profile, ok } => {
                        if let Some(p) = e.probes.get_mut(&profile) {
                            p.pinging = false;
                            if p.connected {
                                if ok { p.stable_since.get_or_insert_with(Instant::now); } else { p.stable_since = None; }
                            }
                        }
                    }
                }
                e.reconcile();
                e.supervise();
                e.publish_snapshot();
            }
            _ = tick.tick() => { ticks = ticks.wrapping_add(1); if ticks % 8 == 0 { crate::i18n::set(&crate::i18n::service_lang()); } e.reconcile(); e.supervise(); e.sync_ping_route(); e.publish_snapshot(); }
            _ = shutdown.changed() => break,
        }
    }
    // Probe tunnels and routes must not outlive the service; real connections stay up.
    e.stop_probes();
    tracing::info!("engine stopped (connections left up)");
}

#[cfg(test)]
mod tests {
    use super::*;

    fn chain() -> Vec<String> {
        vec!["main".into(), "reserve".into(), "cold".into()]
    }

    #[test]
    fn next_down_walks_the_chain_and_wraps() {
        let c = chain();
        assert_eq!(next_down(&c, "main").as_deref(), Some("reserve"));
        assert_eq!(next_down(&c, "reserve").as_deref(), Some("cold"));
        assert_eq!(next_down(&c, "cold").as_deref(), Some("main"));
    }

    #[test]
    fn next_down_needs_two_or_more_and_membership() {
        assert_eq!(next_down(&["only".to_string()], "only"), None);
        assert_eq!(next_down(&chain(), "manual-profile"), None);
    }

    #[test]
    fn failback_targets_are_everything_above() {
        let c = chain();
        assert!(failback_targets(&c, "main").is_empty());
        assert_eq!(failback_targets(&c, "reserve"), vec!["main"]);
        assert_eq!(failback_targets(&c, "cold"), vec!["main", "reserve"]);
        assert!(failback_targets(&c, "nope").is_empty());
    }

    #[test]
    fn failback_picks_highest_priority_stable_one() {
        let c = chain();
        // on cold: both stable -> main wins
        assert_eq!(pick_failback(&c, "cold", &|_| true).as_deref(), Some("main"));
        // main not stable yet, reserve is -> go to reserve (and keep probing main from there)
        assert_eq!(pick_failback(&c, "cold", &|n| n == "reserve").as_deref(), Some("reserve"));
        // nothing stable -> stay
        assert_eq!(pick_failback(&c, "cold", &|_| false), None);
        // already on main -> nothing to do
        assert_eq!(pick_failback(&c, "main", &|_| true), None);
    }

    #[test]
    fn stability_window_doubles_per_penalty_up_to_8x() {
        assert_eq!(stable_window(5, 0), Duration::from_secs(300));
        assert_eq!(stable_window(5, 1), Duration::from_secs(600));
        assert_eq!(stable_window(5, 3), Duration::from_secs(2400));
        assert_eq!(stable_window(5, 9), Duration::from_secs(2400));
    }

    #[test]
    fn a_lone_profile_is_redialed_with_short_constant_pauses() {
        // nowhere to go: 5, 5, 10, 10, 10... forever
        assert_eq!(retry_wait(1, false, false), Duration::from_secs(5));
        assert_eq!(retry_wait(2, false, false), Duration::from_secs(5));
        assert_eq!(retry_wait(3, false, false), Duration::from_secs(10));
        assert_eq!(retry_wait(4, false, false), Duration::from_secs(10));
        assert_eq!(retry_wait(500, false, false), Duration::from_secs(10));
        // an alternative exists: the growing steps stay (the failover moves on)
        assert_eq!(retry_wait(6, true, false), Duration::from_secs(60));
        // wrong credentials / account problems are never hammered
        assert_eq!(retry_wait(6, false, true), Duration::from_secs(60));
        assert!(is_account_error(691) && is_account_error(647) && !is_account_error(807) && !is_account_error(868));
    }

    #[test]
    fn backoffs_grow_and_cap() {
        assert_eq!(backoff(1), Duration::from_secs(2));
        assert_eq!(backoff(99), Duration::from_secs(60));
        assert_eq!(probe_backoff(1), Duration::from_secs(15));
        assert_eq!(probe_backoff(99), Duration::from_secs(120));
    }
}

/// The ping monitor is what notices a tunnel that is "up" but dead; failover without it
/// only reacts to a clean hang-up. So it cannot be switched off while the automation is on.
fn monitor_off_refusal(monitor_on: bool, failover_on: bool) -> Option<String> {
    if !monitor_on && failover_on {
        Some(t("The connectivity check (ping) cannot be switched off while auto-switching is on: without it the service will not notice a tunnel that is connected but passes no traffic. Switch auto-switching off first."))
    } else {
        None
    }
}

#[cfg(test)]
mod monitor_rule_tests {
    use super::monitor_off_refusal;

    #[test]
    fn ping_cannot_be_switched_off_while_failover_is_on() {
        assert!(monitor_off_refusal(false, true).is_some());
        assert!(monitor_off_refusal(true, true).is_none());
        assert!(monitor_off_refusal(false, false).is_none());
        assert!(monitor_off_refusal(true, false).is_none());
    }
}

/// What the engine does when the ping through the current tunnel keeps failing.
#[derive(Debug, PartialEq)]
enum PingAction {
    /// Another profile of the automation chain can take over.
    Failover,
    /// Nothing to switch to: behave like a lone tunnel. Hanging it up and dialling it again
    /// would not mend a dead ping target or a dead uplink and only drops a tunnel that may
    /// well be fine; if the connection really breaks, Windows reports it and it is redialled.
    Keep,
}

fn ping_fail_action(auto_active: bool, chain_len: usize) -> PingAction {
    if auto_active && chain_len > 1 {
        PingAction::Failover
    } else {
        PingAction::Keep
    }
}

#[cfg(test)]
mod ping_action_tests {
    use super::*;

    #[test]
    fn only_a_real_chain_switches_a_lone_tunnel_is_left_alone() {
        assert_eq!(ping_fail_action(true, 3), PingAction::Failover);
        assert_eq!(ping_fail_action(true, 2), PingAction::Failover);
        assert_eq!(ping_fail_action(true, 1), PingAction::Keep, "automation on, but one profile");
        assert_eq!(ping_fail_action(true, 0), PingAction::Keep);
        assert_eq!(ping_fail_action(false, 3), PingAction::Keep, "profile is outside the chain / automation off");
    }
}
