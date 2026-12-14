//! Thin safe wrapper over the Win32 RAS API (rasapi32).
use std::ffi::c_void;
use std::mem::{size_of, zeroed};
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::NetworkManagement::Rras::*;
use windows_sys::Win32::System::Threading::{CreateEventW, WaitForSingleObject};

pub const ERROR_BUFFER_TOO_SMALL: u32 = 603;
pub const ERROR_INVALID_HANDLE: u32 = 6;

pub fn state_connected() -> i64 {
    RASCS_Connected as i64
}
pub fn state_disconnected() -> i64 {
    RASCS_Disconnected as i64
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn copy_wide(dst: &mut [u16], s: &str) {
    let w: Vec<u16> = s.encode_utf16().collect();
    let n = w.len().min(dst.len() - 1);
    dst[..n].copy_from_slice(&w[..n]);
    dst[n] = 0;
}

fn from_wide(buf: &[u16]) -> String {
    let n = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    String::from_utf16_lossy(&buf[..n])
}

// ---------- dial state callback ----------

#[derive(Debug, Clone, Copy)]
pub struct DialEvent {
    pub hconn: isize,
    pub state: i64,
    pub error: u32,
}

type DialSink = Box<dyn Fn(DialEvent) + Send + Sync>;
static DIAL_SINK: Mutex<Option<DialSink>> = Mutex::new(None);

pub fn set_dial_sink(f: DialSink) {
    *DIAL_SINK.lock().unwrap() = Some(f);
}

unsafe extern "system" fn dial_cb(hconn: HRASCONN, _msg: u32, state: i32, error: u32, _ext: u32) {
    if let Some(f) = DIAL_SINK.lock().unwrap().as_ref() {
        f(DialEvent { hconn: hconn as isize, state: state as i64, error });
    }
}

// ---------- connections ----------

#[derive(Debug, Clone)]
pub struct Conn {
    pub hconn: isize,
    pub entry: String,
    pub pbk: String,
    pub state: i64,
    /// Actual RAS device the connection runs on, e.g. "WAN Miniport (L2TP)".
    pub device: String,
}

pub fn conn_state(h: isize) -> Option<(i64, u32)> {
    unsafe {
        let mut st: RASCONNSTATUSW = zeroed();
        st.dwSize = size_of::<RASCONNSTATUSW>() as u32;
        let r = RasGetConnectStatusW(h as HRASCONN, &mut st);
        if r != 0 {
            return None;
        }
        let s = st.rasconnstate;
        let e = st.dwError;
        Some((s as i64, e))
    }
}

pub fn enum_connections() -> Vec<Conn> {
    unsafe {
        let mut cap = 16usize;
        loop {
            let mut buf: Vec<RASCONNW> = vec![zeroed(); cap];
            buf[0].dwSize = size_of::<RASCONNW>() as u32;
            let mut cb = (cap * size_of::<RASCONNW>()) as u32;
            let mut n = 0u32;
            let r = RasEnumConnectionsW(buf.as_mut_ptr(), &mut cb, &mut n);
            if r == ERROR_BUFFER_TOO_SMALL {
                cap = (cb as usize / size_of::<RASCONNW>()) + 4;
                continue;
            }
            if r != 0 {
                return Vec::new();
            }
            let mut out = Vec::new();
            for c in buf.iter().take(n as usize) {
                let h = c.hrasconn as isize;
                let entry = c.szEntryName;
                let pbk = c.szPhonebook;
                let dev = c.szDeviceName;
                let state = conn_state(h).map(|s| s.0).unwrap_or(state_disconnected());
                out.push(Conn {
                    hconn: h,
                    entry: from_wide(&entry),
                    pbk: from_wide(&pbk),
                    state,
                    device: from_wide(&dev),
                });
            }
            return out;
        }
    }
}

/// Blocking hang-up for one-shot tools (uninstall), where the process must not exit
/// before the teardown is done.
pub fn hangup_blocking(h: isize) -> u32 {
    unsafe { RasHangUpW(h as HRASCONN) }
}

/// Hang a connection up without blocking the caller: RasHangUp waits for the
/// protocol teardown (seconds for L2TP/IPsec), which would stall the engine actor
/// and delay the next dial. Progress is observed through enumeration/notifications.
pub fn hangup(h: isize) {
    std::thread::spawn(move || unsafe {
        RasHangUpW(h as HRASCONN);
    });
}

// ---------- dialing ----------

/// Store the pre-shared key for an entry (L2TP/IPsec, IKEv2).
pub fn set_psk(pbk: &str, entry: &str, psk: &str) -> Result<(), u32> {
    unsafe {
        let mut c: RASCREDENTIALSW = zeroed();
        c.dwSize = size_of::<RASCREDENTIALSW>() as u32;
        c.dwMask = RASCM_PreSharedKey;
        copy_wide(&mut c.szPassword, psk);
        let r = RasSetCredentialsW(wide(pbk).as_ptr(), wide(entry).as_ptr(), &c, 0);
        if r == 0 { Ok(()) } else { Err(r) }
    }
}

/// Read back whether RAS holds a pre-shared key for the entry (never returns the key).
pub fn psk_present(pbk: &str, entry: &str) -> Result<bool, u32> {
    unsafe {
        let mut c: RASCREDENTIALSW = zeroed();
        c.dwSize = size_of::<RASCREDENTIALSW>() as u32;
        c.dwMask = RASCM_PreSharedKey;
        let r = RasGetCredentialsW(wide(pbk).as_ptr(), wide(entry).as_ptr(), &mut c);
        if r != 0 {
            return Err(r);
        }
        Ok(c.dwMask & RASCM_PreSharedKey != 0)
    }
}

/// RASDIALPARAMSW as ras.h lays it out: the header is compiled with 4-byte packing
/// (pshpack4.h). windows-sys declares the 64-bit struct unpacked (2112 bytes instead of 2108);
/// Windows 10 tolerates that, Windows 7 / Server 2008 R2 answers ERROR_INVALID_SIZE (632).
#[repr(C, packed(4))]
struct DialParams {
    dw_size: u32,
    entry_name: [u16; 257],
    phone_number: [u16; 129],
    callback_number: [u16; 129],
    user_name: [u16; 257],
    password: [u16; 257],
    domain: [u16; 16],
    sub_entry: u32,
    callback_id: usize,
}

/// Start an asynchronous dial. Progress arrives through the dial sink.
pub fn dial_start(pbk: &str, entry: &str, user: &str, pass: &str) -> Result<isize, u32> {
    unsafe {
        let mut p: DialParams = zeroed();
        p.dw_size = size_of::<DialParams>() as u32;
        copy_wide(&mut p.entry_name, entry);
        copy_wide(&mut p.user_name, user);
        copy_wide(&mut p.password, pass);
        let mut h: HRASCONN = null_mut();
        let cb = dial_cb as unsafe extern "system" fn(HRASCONN, u32, i32, u32, u32);
        // dwNotifierType 1 = RasDialFunc1
        let r = RasDialW(null(), wide(pbk).as_ptr(), &p as *const DialParams as *const RASDIALPARAMSW, 1, cb as usize as *const c_void, &mut h);
        if r != 0 {
            if !h.is_null() {
                RasHangUpW(h);
            }
            return Err(r);
        }
        Ok(h as isize)
    }
}

pub fn explain(code: u32) -> String {
    // Winsock errors arrive as HRESULTs (0x8007xxxx); unwrap to the Win32 code.
    let code = if code & 0xFFFF_0000 == 0x8007_0000 { code & 0xFFFF } else { code };
    let hint = match code {
        10060 => "connection to the server timed out (server down or filtered)",
        10061 => "connection refused by the server",
        619 => "port disconnected",
        691 => "authentication failed (wrong user/password)",
        721 => "remote computer did not respond",
        789 => "L2TP/IPsec negotiation failed (check PSK / NAT-T / ports 500,4500)",
        800 => "VPN server unreachable (check address, firewall, protocol)",
        809 => "network connection could not be established (firewall/NAT blocking the VPN)",
        807 => "connection to the VPN server was interrupted or refused",
        868 =>"remote server name could not be resolved",
        _ => "",
    };
    if hint.is_empty() { format!("RAS error {}", code) } else { format!("RAS error {}: {}", code, hint) }
}

// ---------- change notifications ----------

pub struct Watcher {
    stop: Arc<AtomicBool>,
}

impl Watcher {
    pub fn stop(&self) {
        self.stop.store(true, Ordering::SeqCst);
    }
}

/// Calls `f` whenever any RAS connection appears or disappears.
pub fn spawn_change_watcher(f: Box<dyn Fn() + Send + Sync>) -> Watcher {
    let stop = Arc::new(AtomicBool::new(false));
    let st = stop.clone();
    std::thread::spawn(move || unsafe {
        let ev: HANDLE = CreateEventW(null(), 0, 0, null());
        if ev.is_null() {
            return;
        }
        let r = RasConnectionNotificationW(INVALID_HANDLE_VALUE as HRASCONN, ev, RASCN_Connection | RASCN_Disconnection);
        if r != 0 {
            tracing::warn!("RasConnectionNotification failed: {}", r);
        }
        while !st.load(Ordering::SeqCst) {
            // 0 = WAIT_OBJECT_0
            if WaitForSingleObject(ev, 1000) == 0 {
                f();
            }
        }
        CloseHandle(ev);
    });
    Watcher { stop }
}
