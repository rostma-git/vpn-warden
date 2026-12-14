//! Connectivity monitor: pings a host while a VPN is desired. On a sustained
//! outage it mails (if enabled) and tells the engine, which decides what to do
//! (fail over, or nothing). While the outage lasts the engine is told
//! again every `fail_threshold` probes, so a failover that did not help gets
//! another chance. Runs independently of the engine, reading its published
//! snapshot and settings.
use crate::engine::{Cmd, Snapshot};
use crate::proto::Settings;
use std::time::{Duration, Instant};
use tokio::sync::{mpsc::UnboundedSender, watch};

/// What the status panel shows about the checks.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct MonitorStats {
    pub active: bool,
    pub host: String,
    /// Result of the last probe (None until the first one).
    pub last_ok: Option<bool>,
    pub fails: u32,
    pub threshold: u32,
}

fn hostname() -> String {
    std::env::var("COMPUTERNAME").unwrap_or_else(|_| "unknown".into())
}

async fn notify(st: &Settings, subject: &str, body: String) {
    tracing::warn!("alert: {} | {}", subject, body.replace('\n', " | "));
    if !st.mail.enabled || !st.mail.events.outage {
        tracing::info!("mail disabled for this event, alert not sent");
        return;
    }
    let subj = format!("{} {}", st.mail.subject, subject);
    match crate::mail::send(st.mail.clone(), st.mail_password.clone(), subj, body).await {
        Ok(()) => tracing::info!("alert mail sent"),
        Err(e) => tracing::error!("alert mail failed: {:#}", e),
    }
}

fn describe(sn: &Snapshot) -> String {
    format!(
        "VPN: {}\nState: {}\nLast error: {}\nServer: {}",
        sn.desired.clone().unwrap_or_else(|| "-".into()),
        sn.phase,
        sn.last_error.clone().unwrap_or_else(|| "-".into()),
        hostname()
    )
}

/// Should the engine be told about the outage at this probe count?
/// First at the threshold, then again after every further `threshold` probes.
pub fn should_signal(fails: u32, threshold: u32) -> bool {
    let t = threshold.max(1);
    fails >= t && (fails - t) % t == 0
}

pub async fn run(
    snap: watch::Receiver<Snapshot>,
    settings: watch::Receiver<Settings>,
    engine: UnboundedSender<Cmd>,
    stats: watch::Sender<MonitorStats>,
) {
    let mut fails = 0u32;
    let mut alerted = false;
    let mut down_since: Option<Instant> = None;
    let mut last_desired: Option<String> = None;
    let publish = |s: MonitorStats| {
        stats.send_if_modified(|cur| {
            if *cur != s {
                *cur = s;
                true
            } else {
                false
            }
        });
    };
    loop {
        let st = settings.borrow().clone();
        tokio::time::sleep(Duration::from_secs(st.monitor.interval_s.clamp(3, 3600))).await;
        let st = settings.borrow().clone();
        let sn = snap.borrow().clone();
        let active = st.monitor.enabled && sn.desired.is_some();
        let base = MonitorStats {
            active,
            host: sn.ping_host.clone().unwrap_or_else(|| st.monitor.host.clone()),
            last_ok: None,
            fails: 0,
            threshold: st.monitor.fail_threshold,
        };

        // A different profile became desired (manual switch, failover, failback):
        // everything learned about the previous tunnel is void.
        if sn.desired != last_desired {
            last_desired = sn.desired.clone();
            fails = 0;
            alerted = false;
            down_since = None;
            publish(base);
            continue;
        }

        if !active {
            // Nothing to watch (monitor off, or admin turned the VPN off): no alerts.
            fails = 0;
            alerted = false;
            down_since = None;
            publish(base);
            continue;
        }

        let label = base.host.clone();
        // The engine routes the ping host through the current tunnel and tells us its address.
        // While connected without that route (just connected, or the host cannot be resolved)
        // there is nothing meaningful to measure; before a connection exists we ping as before.
        let via_tunnel = sn.ping_ip;
        if sn.phase == "connected" && via_tunnel.is_none() {
            continue;
        }
        let host = label.clone();
        let ok = tokio::task::spawn_blocking(move || match via_tunnel {
            Some(ip) => crate::icmp::ping_ip(ip, 3000),
            None => crate::icmp::ping(&host, 3000),
        })
        .await
        .unwrap_or(false);

        if ok {
            if alerted {
                let mins = down_since.map(|t| t.elapsed().as_secs() / 60).unwrap_or(0);
                notify(
                    &st,
                    "restored",
                    format!("Connectivity restored after ~{} min.\nPing host: {}\n{}", mins, label, describe(&sn)),
                )
                .await;
            }
            fails = 0;
            alerted = false;
            down_since = None;
            publish(MonitorStats { last_ok: Some(true), ..base });
        } else {
            fails += 1;
            if down_since.is_none() {
                down_since = Some(Instant::now());
            }
            tracing::warn!("ping {} failed ({}/{})", label, fails, st.monitor.fail_threshold);
            publish(MonitorStats { last_ok: Some(false), fails, ..base });
            if should_signal(fails, st.monitor.fail_threshold) {
                // Let the engine react first (it may fail over), then mail.
                let _ = engine.send(Cmd::PingFail);
            }
            if fails >= st.monitor.fail_threshold && !alerted {
                alerted = true;
                notify(
                    &st,
                    "no connectivity",
                    format!(
                        "No reply from {} for {} consecutive probes (~{} s).\n{}",
                        label,
                        fails,
                        fails as u64 * st.monitor.interval_s,
                        describe(&sn)
                    ),
                )
                .await;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signals_at_threshold_and_every_threshold_after() {
        let s: Vec<u32> = (1..=13).filter(|f| should_signal(*f, 4)).collect();
        assert_eq!(s, vec![4, 8, 12]);
        let s: Vec<u32> = (1..=4).filter(|f| should_signal(*f, 1)).collect();
        assert_eq!(s, vec![1, 2, 3, 4]);
        assert!(!should_signal(0, 0));
    }
}
