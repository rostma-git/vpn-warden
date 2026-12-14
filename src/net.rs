//! Routing helpers over the IP Helper API. Used by failback probes, which need two
//! temporary /32 host routes (never a default route):
//!   * probe server  -> via the physical gateway (so the probe tunnel is dialed over
//!     the real network, not through the tunnel currently in use);
//!   * ping target   -> via the probe interface (so the ping proves that very tunnel).
//! Routes carry a marker (protocol NETMGMT, metric 7, /32) so leftovers of a
//! crashed service can be removed on start.
use std::ffi::c_void;
use std::mem::zeroed;
use std::net::Ipv4Addr;
use std::ptr::null_mut;
use windows_sys::Win32::NetworkManagement::IpHelper::{
    ConvertInterfaceAliasToLuid, ConvertInterfaceLuidToIndex, CreateIpForwardEntry2, DeleteIpForwardEntry2,
    FreeMibTable, GetBestRoute2, GetIfEntry2, GetIpForwardTable2, InitializeIpForwardEntry, MIB_IF_ROW2,
    MIB_IPFORWARD_ROW2, MIB_IPFORWARD_TABLE2,
};
use windows_sys::Win32::NetworkManagement::Ndis::NET_LUID_LH;
use windows_sys::Win32::Networking::WinSock::{AF_INET, SOCKADDR_INET};

/// Deliberately unusual route metric that marks the host routes we created, so
/// leftovers of a crashed service can be recognised (and nothing of the admin's).
pub const MARKER_METRIC: u32 = 4219;
const IF_TYPE_PPP: u32 = 23;
const IF_TYPE_LOOPBACK: u32 = 24;
const PROTO_NETMGMT: i32 = 3;
const ERROR_OBJECT_ALREADY_EXISTS: u32 = 5010;

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Route {
    pub dest: Ipv4Addr,
    pub if_index: u32,
    pub next_hop: Ipv4Addr,
}

fn s_addr(ip: Ipv4Addr) -> u32 {
    u32::from_ne_bytes(ip.octets())
}

fn from_s_addr(v: u32) -> Ipv4Addr {
    Ipv4Addr::from(v.to_ne_bytes())
}

fn fill(row: &mut MIB_IPFORWARD_ROW2, r: &Route) {
    unsafe {
        InitializeIpForwardEntry(row);
        row.InterfaceIndex = r.if_index;
        row.DestinationPrefix.Prefix.Ipv4.sin_family = AF_INET;
        row.DestinationPrefix.Prefix.Ipv4.sin_addr.S_un.S_addr = s_addr(r.dest);
        row.DestinationPrefix.PrefixLength = 32;
        row.NextHop.Ipv4.sin_family = AF_INET;
        row.NextHop.Ipv4.sin_addr.S_un.S_addr = s_addr(r.next_hop);
        row.Metric = MARKER_METRIC;
        row.Protocol = PROTO_NETMGMT as _;
        row.Origin = 0 as _; // NlroManual
    }
}

/// Ok(true) = we created the route (and must delete it later), Ok(false) = an
/// identical route (same prefix, interface and next hop) already existed, typically
/// the administrator's own static route: it is used as is and must NEVER be deleted.
pub fn add_route(r: &Route) -> Result<bool, u32> {
    unsafe {
        let mut row: MIB_IPFORWARD_ROW2 = zeroed();
        fill(&mut row, r);
        let e = CreateIpForwardEntry2(&row);
        if e == 0 {
            Ok(true)
        } else if e == ERROR_OBJECT_ALREADY_EXISTS {
            Ok(false)
        } else {
            Err(e)
        }
    }
}

pub fn del_route(r: &Route) {
    unsafe {
        let mut row: MIB_IPFORWARD_ROW2 = zeroed();
        fill(&mut row, r);
        DeleteIpForwardEntry2(&row);
    }
}

/// Interface index of a connected RAS interface; its alias equals the entry name.
pub fn if_index_by_alias(alias: &str) -> Option<u32> {
    unsafe {
        let w: Vec<u16> = alias.encode_utf16().chain(std::iter::once(0)).collect();
        let mut luid: NET_LUID_LH = zeroed();
        if ConvertInterfaceAliasToLuid(w.as_ptr(), &mut luid) != 0 {
            return None;
        }
        let mut idx = 0u32;
        if ConvertInterfaceLuidToIndex(&luid, &mut idx) != 0 {
            return None;
        }
        Some(idx)
    }
}

/// Interfaces that are up and are not tunnels (PPP) or loopback: the "real network".
fn physical_interfaces() -> Vec<u32> {
    unsafe {
        let mut tbl: *mut MIB_IPFORWARD_TABLE2 = null_mut();
        if GetIpForwardTable2(AF_INET, &mut tbl) != 0 || tbl.is_null() {
            return Vec::new();
        }
        let n = (*tbl).NumEntries as usize;
        let rows = (*tbl).Table.as_ptr();
        let mut idx: Vec<u32> = Vec::new();
        for i in 0..n {
            let ifi = (*rows.add(i)).InterfaceIndex;
            if idx.contains(&ifi) {
                continue;
            }
            let mut ifr: MIB_IF_ROW2 = zeroed();
            ifr.InterfaceIndex = ifi;
            if GetIfEntry2(&mut ifr) != 0 {
                continue;
            }
            if ifr.Type == IF_TYPE_PPP || ifr.Type == IF_TYPE_LOOPBACK || ifr.OperStatus != 1 {
                continue;
            }
            idx.push(ifi);
        }
        FreeMibTable(tbl as *const c_void);
        idx
    }
}

/// How the OS would reach `dest` if there were no tunnels: the route to pin so a
/// probe tunnel is dialed over the real network instead of through the tunnel in use.
/// Asks Windows (GetBestRoute2 restricted to each real interface), so it works for a
/// default gateway, a static host/network route, or an on-link server alike. The
/// answer with the longest prefix wins, then the lowest metric. None = the server is
/// reachable only through a tunnel (e.g. servers without a default gateway whose VPN
/// server is not routed on the real NIC).
pub fn route_outside_tunnels(dest: Ipv4Addr) -> Option<Route> {
    let mut best: Option<(u8, u32, Route)> = None;
    for idx in physical_interfaces() {
        unsafe {
            let mut dst: SOCKADDR_INET = zeroed();
            dst.Ipv4.sin_family = AF_INET;
            dst.Ipv4.sin_addr.S_un.S_addr = s_addr(dest);
            let mut row: MIB_IPFORWARD_ROW2 = zeroed();
            let mut src: SOCKADDR_INET = zeroed();
            if GetBestRoute2(std::ptr::null(), idx, std::ptr::null(), &dst, 0, &mut row, &mut src) != 0 {
                continue; // no route to dest on this interface
            }
            let prefix = row.DestinationPrefix.PrefixLength;
            let metric = row.Metric;
            let next_hop = from_s_addr(row.NextHop.Ipv4.sin_addr.S_un.S_addr);
            let r = Route { dest, if_index: idx, next_hop };
            if best.map_or(true, |(p, m, _)| prefix > p || (prefix == p && metric < m)) {
                best = Some((prefix, metric, r));
            }
        }
    }
    best.map(|b| b.2)
}

/// DNS servers configured on the REAL network cards (up, not PPP/tunnel/loopback), in
/// the order Windows lists them: set by hand or handed out by DHCP. These are asked for
/// the VPN server's own name, never the servers a tunnel pushes.
pub fn physical_dns_servers() -> Vec<Ipv4Addr> {
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetAdaptersAddresses, GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_MULTICAST, IP_ADAPTER_ADDRESSES_LH,
    };
    use windows_sys::Win32::Networking::WinSock::SOCKADDR_IN;
    const IF_TYPE_TUNNEL: u32 = 131;
    const ERROR_BUFFER_OVERFLOW: u32 = 111;
    let mut out: Vec<Ipv4Addr> = Vec::new();
    unsafe {
        let mut len: u32 = 16 * 1024;
        let mut buf: Vec<u64> = vec![0; (len as usize) / 8 + 1]; // u64: the structs want 8-byte alignment
        let mut rc;
        loop {
            rc = GetAdaptersAddresses(
                AF_INET as u32,
                GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST,
                std::ptr::null(),
                buf.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH,
                &mut len,
            );
            if rc == ERROR_BUFFER_OVERFLOW {
                buf = vec![0; (len as usize) / 8 + 1];
                continue;
            }
            break;
        }
        if rc != 0 {
            return out;
        }
        let mut a = buf.as_ptr() as *const IP_ADAPTER_ADDRESSES_LH;
        while !a.is_null() {
            let ad = &*a;
            if ad.OperStatus == 1 && ad.IfType != IF_TYPE_PPP && ad.IfType != IF_TYPE_LOOPBACK && ad.IfType != IF_TYPE_TUNNEL {
                let mut d = ad.FirstDnsServerAddress;
                while !d.is_null() {
                    let dns = &*d;
                    let sa = dns.Address.lpSockaddr;
                    if !sa.is_null() && (*sa).sa_family == AF_INET {
                        let sin = &*(sa as *const SOCKADDR_IN);
                        let ip = from_s_addr(sin.sin_addr.S_un.S_addr);
                        if !ip.is_unspecified() && !out.contains(&ip) {
                            out.push(ip);
                        }
                    }
                    d = dns.Next;
                }
            }
            a = ad.Next;
        }
    }
    out
}

/// Which gateway a host route to a VPN server can safely use when the machine has no
/// route to that server at all (no default gateway; only a few static routes for the LAN).
#[derive(Debug, PartialEq)]
pub enum Gateway {
    /// Exactly one next hop on the real network: the only sensible way out.
    One { if_index: u32, next_hop: Ipv4Addr },
    /// No gateway known on any real interface (only on-link networks).
    None,
    /// Several different gateways: a guess could send traffic the wrong way.
    Many(usize),
}

/// Pure decision on the gateways found on real interfaces (duplicates collapsed).
pub fn choose_gateway(found: &[(u32, Ipv4Addr)]) -> Gateway {
    let mut u: Vec<(u32, Ipv4Addr)> = Vec::new();
    for g in found {
        if !u.contains(g) {
            u.push(*g);
        }
    }
    match u.len() {
        0 => Gateway::None,
        1 => Gateway::One { if_index: u[0].0, next_hop: u[0].1 },
        n => Gateway::Many(n),
    }
}

/// Gateways of the administrator's routes on real interfaces (static routes, a default
/// gateway if any), ours (marker metric) and tunnels excluded.
pub fn physical_gateway() -> Gateway {
    let phys = physical_interfaces();
    let mut found: Vec<(u32, Ipv4Addr)> = Vec::new();
    unsafe {
        let mut tbl: *mut MIB_IPFORWARD_TABLE2 = null_mut();
        if GetIpForwardTable2(AF_INET, &mut tbl) != 0 || tbl.is_null() {
            return Gateway::None;
        }
        let n = (*tbl).NumEntries as usize;
        let rows = (*tbl).Table.as_ptr();
        for i in 0..n {
            let r = &*rows.add(i);
            if !phys.contains(&r.InterfaceIndex) || r.Metric == MARKER_METRIC {
                continue;
            }
            let hop = from_s_addr(r.NextHop.Ipv4.sin_addr.S_un.S_addr);
            if !hop.is_unspecified() {
                found.push((r.InterfaceIndex, hop));
            }
        }
        FreeMibTable(tbl as *const c_void);
    }
    choose_gateway(&found)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gateway_choice() {
        let gw = Ipv4Addr::new(192, 168, 10, 254);
        assert_eq!(choose_gateway(&[]), Gateway::None);
        // one static route, listed twice (e.g. two prefixes via the same router): one gateway
        assert_eq!(choose_gateway(&[(5, gw), (5, gw)]), Gateway::One { if_index: 5, next_hop: gw });
        // two different routers: do not guess
        assert_eq!(choose_gateway(&[(5, gw), (5, Ipv4Addr::new(10, 0, 0, 1))]), Gateway::Many(2));
        // same router address on two NICs is two different ways out
        assert_eq!(choose_gateway(&[(5, gw), (7, gw)]), Gateway::Many(2));
    }
}

/// Remove marker routes left behind by a previous run. Returns how many.
pub fn cleanup_stale() -> usize {
    unsafe {
        let mut tbl: *mut MIB_IPFORWARD_TABLE2 = null_mut();
        if GetIpForwardTable2(AF_INET, &mut tbl) != 0 || tbl.is_null() {
            return 0;
        }
        let n = (*tbl).NumEntries as usize;
        let rows = (*tbl).Table.as_ptr();
        let mut stale: Vec<MIB_IPFORWARD_ROW2> = Vec::new();
        for i in 0..n {
            let r = &*rows.add(i);
            if r.DestinationPrefix.PrefixLength == 32 && r.Metric == MARKER_METRIC && (r.Protocol as i32) == PROTO_NETMGMT {
                stale.push(*r);
            }
        }
        FreeMibTable(tbl as *const c_void);
        for r in &stale {
            DeleteIpForwardEntry2(r);
        }
        stale.len()
    }
}
