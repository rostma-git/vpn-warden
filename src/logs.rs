//! The service log: two small files (`vpnd.log` and the previous one `vpnd.1.log`), each at
//! most `FILE_CAP` bytes, so the log can never take more than twice that on disk. Shared by
//! the service (writing) and the GUI/CLI (reading).
use crate::paths::log_dir;
use std::io::Write;
use std::path::PathBuf;

/// Size at which the current file becomes the previous one. Two files: at most 512 KB in total.
pub const FILE_CAP: u64 = 256 * 1024;

pub struct CappedLog {
    dir: PathBuf,
    file: Option<std::fs::File>,
    size: u64,
}

fn open_append(p: &std::path::Path) -> std::io::Result<std::fs::File> {
    std::fs::OpenOptions::new().create(true).append(true).open(p)
}

impl CappedLog {
    /// Open the log in `dir`. Files of the older daily-rotation scheme (`vpnd.2026-..log`) are removed.
    pub fn open(dir: PathBuf) -> std::io::Result<Self> {
        std::fs::create_dir_all(&dir)?;
        if let Ok(rd) = std::fs::read_dir(&dir) {
            for e in rd.filter_map(|e| e.ok()) {
                let n = e.file_name().to_string_lossy().to_string();
                if n.starts_with("vpnd.20") && n.ends_with(".log") {
                    let _ = std::fs::remove_file(e.path());
                }
            }
        }
        let f = open_append(&dir.join("vpnd.log"))?;
        let size = f.metadata().map(|m| m.len()).unwrap_or(0);
        Ok(Self { dir, file: Some(f), size })
    }

    fn rotate(&mut self) -> std::io::Result<()> {
        self.file = None; // close before renaming
        let cur = self.dir.join("vpnd.log");
        let prev = self.dir.join("vpnd.1.log");
        let _ = std::fs::remove_file(&prev);
        let _ = std::fs::rename(&cur, &prev);
        self.file = Some(open_append(&cur)?);
        self.size = 0;
        Ok(())
    }
}

impl Write for CappedLog {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        if self.size > 0 && self.size + buf.len() as u64 > FILE_CAP {
            self.rotate()?;
        }
        let f = self.file.as_mut().ok_or_else(|| std::io::Error::new(std::io::ErrorKind::Other, "log closed"))?;
        let n = f.write(buf)?;
        self.size += n as u64;
        Ok(n)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        match self.file.as_mut() {
            Some(f) => f.flush(),
            None => Ok(()),
        }
    }
}

/// Last `lines` lines of the log (the previous file is read too, when the current one is short).
pub fn tail(lines: usize) -> Result<String, String> {
    let dir = log_dir();
    let mut text = String::new();
    for name in ["vpnd.1.log", "vpnd.log"] {
        if let Ok(t) = std::fs::read_to_string(dir.join(name)) {
            text.push_str(&t);
            if !text.ends_with('\n') {
                text.push('\n');
            }
        }
    }
    let all: Vec<&str> = text.lines().collect();
    let from = all.len().saturating_sub(lines.clamp(10, 2000));
    Ok(all[from..].join("\n"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn two_files_never_exceed_twice_the_cap_and_the_old_scheme_is_cleaned() {
        let dir = std::env::temp_dir().join(format!("vpnm-log-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("vpnd.2026-11-01.log"), b"old").unwrap();
        let mut l = CappedLog::open(dir.clone()).unwrap();
        assert!(!dir.join("vpnd.2026-11-01.log").exists(), "old daily file removed");
        let line = vec![b'x'; 999];
        for _ in 0..2000 {
            l.write_all(&line).unwrap();
            l.write_all(b"\n").unwrap();
        }
        let total: u64 = ["vpnd.log", "vpnd.1.log"].iter().filter_map(|n| std::fs::metadata(dir.join(n)).ok()).map(|m| m.len()).sum();
        assert!(total <= 2 * FILE_CAP, "total {total}");
        assert!(dir.join("vpnd.1.log").exists());
        let files = std::fs::read_dir(&dir).unwrap().count();
        assert_eq!(files, 2, "only the two files");
        drop(l);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
