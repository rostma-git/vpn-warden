//! Blocking named-pipe client used by vpnctl and the GUI.
use crate::paths::PIPE_NAME;
use crate::proto::{Request, Response};
use anyhow::{anyhow, bail, Result};
use std::fs::OpenOptions;
use std::io::{BufRead, BufReader, Write};

pub fn call(req: &Request) -> Result<Response> {
    let mut tries = 0;
    let pipe = loop {
        match OpenOptions::new().read(true).write(true).open(PIPE_NAME) {
            Ok(f) => break f,
            Err(e) if e.raw_os_error() == Some(231) && tries < 20 => {
                // ERROR_PIPE_BUSY: all instances in use, retry briefly
                tries += 1;
                std::thread::sleep(std::time::Duration::from_millis(100));
            }
            Err(e) if e.raw_os_error() == Some(2) => bail!("The vpnd service is not running"),
            Err(e) if e.raw_os_error() == Some(5) => bail!("Access denied: run as administrator"),
            Err(e) => return Err(e.into()),
        }
    };
    let mut w = pipe.try_clone()?;
    let mut line = serde_json::to_vec(req)?;
    line.push(b'\n');
    w.write_all(&line)?;
    let mut resp = String::new();
    BufReader::new(pipe).read_line(&mut resp)?;
    serde_json::from_str(&resp).map_err(|e| anyhow!("bad response: {}", e))
}
