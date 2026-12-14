//! State of a Windows service by name (used to see whether our own service is running).
use std::ptr::null;
use windows_sys::Win32::System::Services::{
    CloseServiceHandle, OpenSCManagerW, OpenServiceW, QueryServiceStatus, SC_MANAGER_CONNECT, SERVICE_QUERY_STATUS,
    SERVICE_STATUS,
};

pub const SERVICE_RUNNING: u32 = 4;

/// Current state of a Windows service (4 = running, 1 = stopped, ...), None if it
/// is not installed.
pub fn service_state(name: &str) -> Option<u32> {
    unsafe {
        let scm = OpenSCManagerW(null(), null(), SC_MANAGER_CONNECT);
        if scm.is_null() {
            return None;
        }
        let w: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
        let svc = OpenServiceW(scm, w.as_ptr(), SERVICE_QUERY_STATUS);
        let mut state = None;
        if !svc.is_null() {
            let mut st: SERVICE_STATUS = std::mem::zeroed();
            if QueryServiceStatus(svc, &mut st) != 0 {
                state = Some(st.dwCurrentState);
            }
            CloseServiceHandle(svc);
        }
        CloseServiceHandle(scm);
        state
    }
}
