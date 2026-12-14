//! Persistent state: config.json, state.json (desired state), secrets.json (DPAPI blobs).
use crate::paths;
use crate::proto::{Config, Profile, State};
use crate::secrets;
use anyhow::Result;
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

#[derive(Serialize, Deserialize, Default, Clone)]
struct SecretEntry {
    /// base64(DPAPI(password))
    pass: String,
    /// base64(DPAPI(psk))
    #[serde(default)]
    psk: Option<String>,
}

pub struct Store {
    pub config: Config,
    pub state: State,
    secrets: HashMap<String, SecretEntry>,
}

fn load_json<T: serde::de::DeserializeOwned + Default>(p: &std::path::Path) -> T {
    match std::fs::read(p) {
        Ok(b) => serde_json::from_slice(&b).unwrap_or_else(|e| {
            tracing::error!("cannot parse {}: {} (using defaults)", p.display(), e);
            T::default()
        }),
        Err(_) => T::default(),
    }
}

impl Store {
    pub fn load() -> Result<Self> {
        let mut s = Self {
            config: load_json(&paths::config_path()),
            state: load_json(&paths::state_path()),
            secrets: load_json(&paths::secrets_path()),
        };
        if s.config.repair_ping_for_failover() {
            tracing::warn!("failover was on with the ping monitor off: switched the ping on (the automation cannot see a dead tunnel without it)");
            if let Err(e) = s.save_config() {
                tracing::error!("cannot save the repaired config: {:#}", e);
            }
        }
        Ok(s)
    }

    pub fn save_config(&self) -> Result<()> {
        paths::write_atomic(&paths::config_path(), &serde_json::to_vec_pretty(&self.config)?)?;
        Ok(())
    }

    pub fn has_psk(&self, name: &str) -> bool {
        self.secrets.get(name).map(|e| e.psk.is_some()).unwrap_or(false)
    }

    /// Regenerate the phonebook from config + stored secrets. `probes` lists the
    /// profiles whose temporary probe entry must exist right now.
    pub fn write_pbk(&self, probes: &[String], addr_override: &std::collections::HashMap<String, String>) -> std::io::Result<Vec<String>> {
        crate::pbk::write(&self.config.profiles, &|n| self.has_psk(n), probes, addr_override)
    }

    pub fn save_state(&self) -> Result<()> {
        paths::write_atomic(&paths::state_path(), &serde_json::to_vec_pretty(&self.state)?)?;
        Ok(())
    }

    fn save_secrets(&self) -> Result<()> {
        paths::write_atomic(&paths::secrets_path(), &serde_json::to_vec_pretty(&self.secrets)?)?;
        Ok(())
    }

    pub fn profile(&self, name: &str) -> Option<&Profile> {
        self.config.profiles.iter().find(|p| p.name == name)
    }

    pub fn upsert_profile(&mut self, p: Profile) {
        match self.config.profiles.iter_mut().find(|x| x.name == p.name) {
            Some(x) => *x = p,
            None => self.config.profiles.push(p),
        }
    }

    /// Rename a profile and move its stored secrets to the new key.
    pub fn rename_profile(&mut self, old: &str, new: &str) -> Result<()> {
        if let Some(p) = self.config.profiles.iter_mut().find(|p| p.name == old) {
            p.name = new.to_string();
        }
        if let Some(sec) = self.secrets.remove(old) {
            self.secrets.insert(new.to_string(), sec);
            self.save_secrets()?;
        }
        Ok(())
    }

    pub fn remove_profile(&mut self, name: &str) -> bool {
        let before = self.config.profiles.len();
        self.config.profiles.retain(|p| p.name != name);
        self.secrets.remove(name);
        let _ = self.save_secrets();
        before != self.config.profiles.len()
    }

    /// Replace only the parts that are Some.
    pub fn set_secret(&mut self, name: &str, pass: Option<&str>, psk: Option<&str>) -> Result<()> {
        let e = self.secrets.entry(name.to_string()).or_default();
        if let Some(p) = pass {
            e.pass = B64.encode(secrets::protect(p.as_bytes())?);
        }
        if let Some(k) = psk {
            e.psk = if k.is_empty() { None } else { Some(B64.encode(secrets::protect(k.as_bytes())?)) };
        }
        self.save_secrets()
    }

    pub fn get_secret(&self, name: &str) -> Result<(String, Option<String>)> {
        let e = self.secrets.get(name).cloned().unwrap_or_default();
        let pass = if e.pass.is_empty() {
            String::new()
        } else {
            String::from_utf8(secrets::unprotect(&B64.decode(&e.pass)?)?)?
        };
        let psk = match e.psk {
            Some(k) => Some(String::from_utf8(secrets::unprotect(&B64.decode(&k)?)?)?),
            None => None,
        };
        Ok((pass, psk))
    }

    pub fn has_secret(&self, name: &str) -> bool {
        self.secrets.get(name).map(|e| !e.pass.is_empty()).unwrap_or(false)
    }
}
