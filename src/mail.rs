//! SMTP alerts (Schannel TLS via native-tls, no bundled crypto).
use crate::proto::MailCfg;
use anyhow::{anyhow, bail, Result};
use lettre::message::Mailbox;
use lettre::transport::smtp::authentication::Credentials;
use lettre::{Message, SmtpTransport, Transport};
use std::time::Duration;

fn send_blocking(cfg: &MailCfg, password: Option<&str>, subject: &str, body: &str) -> Result<()> {
    if cfg.smtp.is_empty() || cfg.from.is_empty() || cfg.to.is_empty() {
        bail!("mail is not configured (smtp, from and at least one recipient are required)");
    }
    let mut b = Message::builder()
        .from(cfg.from.parse::<Mailbox>().map_err(|e| anyhow!("bad From address: {}", e))?)
        .subject(subject);
    for t in &cfg.to {
        b = b.to(t.parse::<Mailbox>().map_err(|e| anyhow!("bad To address '{}': {}", t, e))?);
    }
    for c in &cfg.cc {
        b = b.cc(c.parse::<Mailbox>().map_err(|e| anyhow!("bad Cc address '{}': {}", c, e))?);
    }
    let email = b.body(body.to_string())?;

    let builder = match cfg.security.as_str() {
        "tls" => SmtpTransport::relay(&cfg.smtp)?,
        "starttls" => SmtpTransport::starttls_relay(&cfg.smtp)?,
        "none" => SmtpTransport::builder_dangerous(&cfg.smtp),
        other => bail!("unknown security mode '{}', use none|starttls|tls", other),
    };
    let mut builder = builder.port(cfg.port).timeout(Some(Duration::from_secs(20)));
    if !cfg.user.is_empty() {
        builder = builder.credentials(Credentials::new(cfg.user.clone(), password.unwrap_or("").to_string()));
    }
    builder.build().send(&email)?;
    Ok(())
}

pub async fn send(cfg: MailCfg, password: Option<String>, subject: String, body: String) -> Result<()> {
    tokio::task::spawn_blocking(move || send_blocking(&cfg, password.as_deref(), &subject, &body))
        .await
        .map_err(|e| anyhow!("mail task failed: {}", e))?
}
