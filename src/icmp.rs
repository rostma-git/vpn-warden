//! ICMP echo through the Windows IP helper API (no child processes).
use std::mem::size_of;
use std::net::{Ipv4Addr, SocketAddr, ToSocketAddrs};
use std::ptr::null;
use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
use windows_sys::Win32::NetworkManagement::IpHelper::{
    IcmpCloseHandle, IcmpCreateFile, IcmpSendEcho, ICMP_ECHO_REPLY,
};

/// First IPv4 address of `host` (literal or by name). Blocking.
pub fn resolve_v4(host: &str) -> Option<Ipv4Addr> {
    resolve_all_v4(host).into_iter().next()
}

/// Run `f` on its own thread and give up waiting after `d` (the thread then finishes
/// on its own): a DNS server that does not answer must not stall the dial.
fn timed<T: Send + 'static>(d: std::time::Duration, f: impl FnOnce() -> T + Send + 'static) -> Option<T> {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(f());
    });
    rx.recv_timeout(d).ok()
}

/// Addresses of a VPN SERVER's name. Asked in this order, first answer wins:
///  1. `preferred`: the DNS servers set on the profile (the internal ones),
///  2. the DNS servers of the real network cards (never the servers a tunnel pushes),
///  3. whatever the system resolver would do.
/// Needed because while a tunnel is up the system prefers the tunnel's DNS, which
/// usually does not know the (internal) name of the VPN server.
pub fn resolve_server_v4(host: &str, preferred: &[Ipv4Addr]) -> Vec<Ipv4Addr> {
    use std::time::Duration;
    if let Ok(ip) = host.parse::<Ipv4Addr>() {
        return vec![ip];
    }
    let mut sets: Vec<Vec<Ipv4Addr>> = Vec::new();
    if !preferred.is_empty() {
        sets.push(preferred.to_vec());
    }
    let phys = crate::net::physical_dns_servers();
    if !phys.is_empty() && phys != preferred {
        sets.push(phys);
    }
    for set in sets {
        let h = host.to_string();
        let s2 = set.clone();
        if let Some(v) = timed(Duration::from_secs(4), move || dns_query_v4(&h, &s2)) {
            if !v.is_empty() {
                tracing::info!("'{}' resolved through {:?}: {:?}", host, set, v);
                return v;
            }
        }
    }
    let h = host.to_string();
    timed(Duration::from_secs(8), move || resolve_all_v4(&h)).unwrap_or_default()
}

/// Drop the DNS client cache, negative answers included. A name that could not be
/// resolved while there was no route stays "no data" for minutes, and RAS would keep
/// failing with 868 after we added the route. Same call `ipconfig /flushdns` makes.
pub fn flush_dns_cache() {
    use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};
    unsafe {
        let lib: Vec<u16> = "dnsapi.dll".encode_utf16().chain(std::iter::once(0)).collect();
        let h = LoadLibraryW(lib.as_ptr());
        if h.is_null() {
            return;
        }
        if let Some(f) = GetProcAddress(h, b"DnsFlushResolverCache\0".as_ptr()) {
            let f: extern "system" fn() -> i32 = std::mem::transmute(f);
            f();
        }
    }
}

/// A-records of `host` straight from the DNS client (same engine as Resolve-DnsName:
/// resolver cache, hosts file, the DNS servers of the network cards).
///
/// Not getaddrinfo: on a machine with no default gateway getaddrinfo (and RAS, which
/// uses it) answers "no data" for every name whose addresses have no route, although
/// the DNS server answered fine. Exactly the servers we must add a route for.
fn dns_query_v4(host: &str, servers: &[Ipv4Addr]) -> Vec<Ipv4Addr> {
    use windows_sys::Win32::NetworkManagement::Dns::{
        DnsFree, DnsFreeRecordList, DnsQuery_W, DNS_QUERY_BYPASS_CACHE, DNS_QUERY_STANDARD, DNS_RECORDA, DNS_TYPE_A,
    };
    let w: Vec<u16> = host.encode_utf16().chain(std::iter::once(0)).collect();
    let mut out: Vec<Ipv4Addr> = Vec::new();
    // IP4_ARRAY: a count, then the addresses in network byte order
    let mut list: Vec<u32> = Vec::new();
    if !servers.is_empty() {
        list.push(servers.len() as u32);
        list.extend(servers.iter().map(|s| u32::from_ne_bytes(s.octets())));
    }
    unsafe {
        let mut rec: *mut DNS_RECORDA = std::ptr::null_mut();
        let (opts, extra) = if servers.is_empty() {
            (DNS_QUERY_STANDARD, std::ptr::null_mut())
        } else {
            (DNS_QUERY_BYPASS_CACHE, list.as_mut_ptr() as *mut core::ffi::c_void)
        };
        let st = DnsQuery_W(w.as_ptr(), DNS_TYPE_A, opts, extra, &mut rec, std::ptr::null_mut());
        if st != 0 || rec.is_null() {
            return out;
        }
        let mut p = rec;
        while !p.is_null() {
            let r = &*p;
            if r.wType == DNS_TYPE_A {
                // IP4_ADDRESS is kept in network byte order, i.e. as the bytes a.b.c.d
                let ip = Ipv4Addr::from(r.Data.A.IpAddress.to_ne_bytes());
                if !out.contains(&ip) && out.len() < 8 {
                    out.push(ip);
                }
            }
            p = r.pNext;
        }
        DnsFree(rec as *const _, DnsFreeRecordList);
    }
    out
}

/// Every IPv4 address of a host name through the system resolver (the DNS servers of
/// the network cards), in resolver order, at most 8. A literal address answers itself.
pub fn resolve_all_v4(host: &str) -> Vec<Ipv4Addr> {
    if let Ok(ip) = host.parse::<Ipv4Addr>() {
        return vec![ip];
    }
    let mut out = dns_query_v4(host, &[]);
    if out.is_empty() {
        // not a DNS name (single label, NetBIOS...): let the system resolver try
        if let Ok(it) = (host, 0).to_socket_addrs() {
            for a in it {
                if let SocketAddr::V4(v4) = a {
                    let ip = *v4.ip();
                    if !out.contains(&ip) && out.len() < 8 {
                        out.push(ip);
                    }
                }
            }
        }
    }
    out
}

/// Blocking: true if an echo reply arrived from `ip` within `timeout_ms`.
pub fn ping_ip(ip: Ipv4Addr, timeout_ms: u32) -> bool {
    unsafe {
        let h = IcmpCreateFile();
        if h == INVALID_HANDLE_VALUE {
            return false;
        }
        let payload = [0x61u8; 32];
        // u64 buffer keeps the reply struct aligned.
        let mut reply = vec![0u64; (size_of::<ICMP_ECHO_REPLY>() + 64 + 7) / 8];
        let n = IcmpSendEcho(
            h,
            u32::from_ne_bytes(ip.octets()),
            payload.as_ptr() as *const _,
            payload.len() as u16,
            null(),
            reply.as_mut_ptr() as *mut _,
            (reply.len() * 8) as u32,
            timeout_ms,
        );
        let ok = n > 0 && (*(reply.as_ptr() as *const ICMP_ECHO_REPLY)).Status == 0;
        IcmpCloseHandle(h);
        ok
    }
}

/// Blocking: resolve `host` and ping it.
pub fn ping(host: &str, timeout_ms: u32) -> bool {
    match resolve_v4(host) {
        Some(ip) => ping_ip(ip, timeout_ms),
        None => false,
    }
}
