//! Phonebook generation. The entry is the full set of keys Windows itself writes
//! for `Add-VpnConnection ... -AllUserConnection` (captured on Windows 10 LTSC),
//! with only our values substituted. A trimmed hand-made entry connected the link
//! but then failed in PPP (RAS 829) for L2TP; the complete native entry works.
//!
//! Deliberately absent: Port / PreferredPort. Miniport numbers (VPNn-0) differ per
//! machine and a wrong one makes RAS pick the wrong driver; RAS selects the port
//! from Device.
use crate::proto::{Profile, Proto};

/// Ownership marker written into the Comment key of every entry we create.
const MARK: &str = "vpnm-managed";

const TEMPLATE: &str ="[@NAME@]\r\n\
Encoding=1\r\nPBVersion=6\r\nType=2\r\nAutoLogon=0\r\nUseRasCredentials=1\r\n\
LowDateTime=0\r\nHighDateTime=0\r\nDialParamsUID=@UID@\r\nGuid=@GUID@\r\nVpnStrategy=@STRATEGY@\r\n\
ExcludedProtocols=8\r\nLcpExtensions=1\r\nDataEncryption=@ENC@\r\nSwCompression=0\r\nNegotiateMultilinkAlways=0\r\n\
SkipDoubleDialDialog=0\r\nDialMode=0\r\nOverridePref=15\r\nRedialAttempts=3\r\nRedialSeconds=60\r\n\
IdleDisconnectSeconds=0\r\nRedialOnLinkFailure=1\r\nCallbackMode=0\r\nCustomDialDll=\r\nCustomDialFunc=\r\n\
CustomRasDialDll=\r\nForceSecureCompartment=0\r\nDisableIKENameEkuCheck=0\r\nAuthenticateServer=0\r\n\
ShareMsFilePrint=1\r\nBindMsNetClient=1\r\nSharedPhoneNumbers=0\r\nGlobalDeviceSettings=0\r\n\
PrerequisiteEntry=\r\nPrerequisitePbk=\r\nPreferredDevice=@DEVICE@\r\nPreferredBps=0\r\nPreferredHwFlow=0\r\n\
PreferredProtocol=0\r\nPreferredCompression=0\r\nPreferredSpeaker=0\r\nPreferredMdmProtocol=0\r\n\
PreviewUserPw=1\r\nPreviewDomain=1\r\nPreviewPhoneNumber=0\r\nShowDialingProgress=1\r\nShowMonitorIconInTaskBar=1\r\n\
CustomAuthKey=0\r\nAuthRestrictions=512\r\nIpPrioritizeRemote=@GATEWAY@\r\nIpInterfaceMetric=@METRIC@\r\n\
IpHeaderCompression=0\r\nIpAddress=0.0.0.0\r\nIpDnsAddress=@DNS1@\r\nIpDns2Address=@DNS2@\r\n\
IpWinsAddress=0.0.0.0\r\nIpWins2Address=0.0.0.0\r\nIpAssign=1\r\nIpNameAssign=@NAMEASSIGN@\r\nIpDnsFlags=0\r\n\
IpNBTFlags=1\r\nTcpWindowSize=0\r\nUseFlags=2\r\nIpSecFlags=@IPSEC@\r\nIpDnsSuffix=\r\nIpv6Assign=1\r\n\
Ipv6Address=::\r\nIpv6PrefixLength=0\r\nIpv6PrioritizeRemote=@GATEWAY@\r\nIpv6InterfaceMetric=@METRIC@\r\n\
Ipv6NameAssign=1\r\nIpv6DnsAddress=::\r\nIpv6Dns2Address=::\r\nIpv6Prefix=0000000000000000\r\n\
Ipv6InterfaceId=0000000000000000\r\nDisableClassBasedDefaultRoute=0\r\nDisableMobility=0\r\n\
NetworkOutageTime=0\r\nIDI=\r\nIDR=\r\nImsConfig=0\r\nIdiType=0\r\nIdrType=0\r\nProvisionType=0\r\n\
PreSharedKey=\r\nCacheCredentials=0\r\nNumCustomPolicy=0\r\nNumEku=0\r\nUseMachineRootCert=0\r\n\
Disable_IKEv2_Fragmentation=0\r\nPlumbIKEv2TSAsRoutes=0\r\nNumServers=0\r\nRouteVersion=1\r\nNumRoutes=0\r\n\
NumNrptRules=0\r\nAutoTiggerCapable=0\r\nNumAppIds=0\r\nNumClassicAppIds=0\r\nSecurityDescriptor=\r\n\
DeviceComplianceEnabled=0\r\nDeviceComplianceSsoEnabled=0\r\nDeviceComplianceSsoEku=\r\n\
DeviceComplianceSsoIssuer=\r\nWebAuthEnabled=0\r\nWebAuthClientId=\r\nFlagsSet=0\r\nOptions=0\r\n\
DisableDefaultDnsSuffixes=0\r\nNumTrustedNetworks=0\r\nNumDnsSearchSuffixes=0\r\nProxyFlags=0\r\n\
ProxySettingsModified=0\r\nProvisioningAuthority=\r\nAuthTypeOTP=0\r\nGREKeyDefined=0\r\n\
NumPerAppTrafficFilters=0\r\nAlwaysOnCapable=0\r\nDeviceTunnel=0\r\nPrivateNetwork=0\r\nNETCOMPONENTS=\r\n\
ms_msclient=1\r\nms_server=1\r\nms_tcpip6=0\r\nMEDIA=rastapi\r\nDevice=@DEVICE@\r\nDEVICE=vpn\r\nPhoneNumber=@ADDR@\r\n\
AreaCode=\r\nCountryCode=0\r\nCountryID=0\r\nUseDialingRules=0\r\nComment=vpnm-managed\r\nFriendlyName=\r\n\
LastSelectedPhone=0\r\nPromoteAlternates=0\r\nTryNextAlternateOnFail=1\r\n\r\n";

// Interface policy baked into the template:
//  * IpDnsFlags=0            -> "Register this connection's addresses in DNS" OFF
//                               (and "use this connection's DNS suffix" OFF).
//  * ms_tcpip6=0 (NETCOMPONENTS) -> IPv6 protocol unbound from the connection (the
//    "Networking" tab checkbox). Enough for SSTP and L2TP on Windows 10, but a PPTP
//    tunnel on Server 2022 still got an IPv6 link-local interface, so PPP is told not
//    to negotiate IPv6 at all as well: ExcludedProtocols=8 (RASNP_Ipv6).
//  * DataEncryption=512 for every protocol: "Maximum strength (disconnect if no
//    encryption)". Values written by Windows: 0 none, 8 optional, 256 required,
//    512 maximum. Verified to connect with SSTP and L2TP/IPsec (PPTP untested).
//    NOTE: an earlier "L2TP + Maximum hangs" conclusion was wrong: it was caused by
//    a second session using the same credentials on the server.
fn encryption(_p: Proto) -> u32 {
    512
}

/// "Only" strategies: no silent fallback to another protocol, so a failing L2TP
/// shows up as an L2TP error instead of quietly becoming SSTP.
fn strategy(p: Proto) -> u32 {
    match p {
        Proto::Pptp => 1,  // VS_PptpOnly
        Proto::L2tp => 3,  // VS_L2tpOnly
        Proto::Sstp => 5,  // VS_SstpOnly
        Proto::Ikev2 => 7, // VS_Ikev2Only
    }
}

fn device(p: Proto) -> &'static str {
    match p {
        Proto::Pptp => "WAN Miniport (PPTP)",
        Proto::L2tp => "WAN Miniport (L2TP)",
        Proto::Sstp => "WAN Miniport (SSTP)",
        Proto::Ikev2 => "WAN Miniport (IKEv2)",
    }
}

fn fnv(name: &str, seed: u32) -> u32 {
    let mut h = seed;
    for b in name.bytes() {
        h ^= b as u32;
        h = h.wrapping_mul(0x01000193);
    }
    h
}

/// RAS treats DialParamsUID as a unique key (stored credentials, entry identity).
/// The legacy manager used 1 for every entry, which makes RAS merge/drop entries.
fn uid(name: &str) -> u32 {
    (fnv(name, 0x811c9dc5) & 0x7fff_ffff) | 0x1000
}

/// Stable 32-hex-digit entry GUID derived from the profile name.
fn guid(name: &str) -> String {
    [0x811c9dc5u32, 0x9747b28c, 0x85ebca6b, 0xc2b2ae35]
        .iter()
        .map(|s| format!("{:08X}", fnv(name, *s)))
        .collect()
}

/// `has_psk(name)` tells whether a pre-shared key is stored for the profile.
/// Windows marks PSK entries with IpSecFlags=1 (the only difference to a non-PSK
/// L2TP entry); without it RAS demands a machine certificate (error 766).
/// Suffix of the temporary entry used to probe a higher-priority profile while a
/// lower one is in use. Such an entry exists in the phonebook only during probing.
pub const PROBE_SUFFIX: &str = "~probe";

pub fn probe_entry(name: &str) -> String {
    format!("{}{}", name, PROBE_SUFFIX)
}

pub fn is_probe_entry(entry: &str) -> bool {
    entry.ends_with(PROBE_SUFFIX)
}

/// `dns` empty = the VPN server pushes the DNS servers (IpNameAssign=1); otherwise
/// "use the following DNS server addresses" (IpNameAssign=2) with the first two.
fn entry(p: &Profile, name: &str, gateway: bool, metric: u32, ipsec: bool, dns: &[std::net::Ipv4Addr], addr: &str) -> String {
    let (assign, d1, d2) = match dns {
        [] => (1, "0.0.0.0".to_string(), "0.0.0.0".to_string()),
        [a] => (2, a.to_string(), "0.0.0.0".to_string()),
        [a, b, ..] => (2, a.to_string(), b.to_string()),
    };
    TEMPLATE
        .replace("@NAMEASSIGN@", &assign.to_string())
        .replace("@DNS1@", &d1)
        .replace("@DNS2@", &d2)
        .replace("@NAME@", name)
        .replace("@UID@", &uid(name).to_string())
        .replace("@GUID@", &guid(name))
        .replace("@STRATEGY@", &strategy(p.proto).to_string())
        .replace("@ENC@", &encryption(p.proto).to_string())
        .replace("@DEVICE@", device(p.proto))
        .replace("@GATEWAY@", if gateway { "1" } else { "0" })
        .replace("@METRIC@", &metric.to_string())
        .replace("@IPSEC@", if ipsec { "1" } else { "0" })
        .replace("@ADDR@", addr)
}

/// `probes` = profile names whose probe entry must exist right now. A probe entry
/// has no default route and a huge interface metric so it never steals traffic or DNS.
/// Returns (entry name, rendered section) pairs.
///
/// `addr_override`: entry name -> address to dial instead of the profile's. For PPTP
/// and L2TP the engine resolves the server name itself (through the internal DNS) and
/// dials the IP, so RAS never has to ask the system resolver.
pub fn render_entries(
    profiles: &[Profile],
    has_psk: &dyn Fn(&str) -> bool,
    probes: &[String],
    addr_override: &std::collections::HashMap<String, String>,
) -> Vec<(String, String)> {
    let mut o = Vec::new();
    for p in profiles {
        let ipsec = matches!(p.proto, Proto::L2tp | Proto::Ikev2) && has_psk(&p.name);
        let main_addr = addr_override.get(&p.name).unwrap_or(&p.addr);
        o.push((p.name.clone(), entry(p, &p.name, p.default_gateway, 0, ipsec, &p.dns_servers(), main_addr)));
        if probes.iter().any(|n| n == &p.name) {
            let pe = probe_entry(&p.name);
            let probe_addr = addr_override.get(&pe).unwrap_or(&p.addr);
            // a probe tunnel never touches DNS (its servers stay whatever the VPN pushes)
            o.push((pe.clone(), entry(p, &pe, false, 9999, ipsec, &[], probe_addr)));
        }
    }
    o
}

// ------------------------------------------------------------------ shared phonebook
//
// Our entries live in the machine-wide rasphone.pbk, which also holds entries of
// other tools (the legacy manager wrote to this very file) and native Windows VPNs.
// We therefore never rewrite the file wholesale: only sections that are OURS are
// replaced, everything else is kept byte for byte.
//
// A section is ours if it carries `Comment=vpnm-managed`, or (to adopt entries of
// early builds without the marker) if its DialParamsUID equals the one we derive
// from the entry name. A foreign entry with the same name as one of our profiles is
// never overwritten: it is reported as a conflict and our entry is skipped.

struct Section {
    name: String,
    bytes: Vec<u8>,
}

fn split_sections(data: &[u8]) -> (Vec<u8>, Vec<Section>) {
    let mut preamble = Vec::new();
    let mut sections: Vec<Section> = Vec::new();
    for line in data.split_inclusive(|b| *b == b'\n') {
        let mut t = line;
        while let Some((last, rest)) = t.split_last() {
            if *last == b'\n' || *last == b'\r' {
                t = rest;
            } else {
                break;
            }
        }
        if t.len() >= 2 && t[0] == b'[' && t[t.len() - 1] == b']' {
            sections.push(Section { name: String::from_utf8_lossy(&t[1..t.len() - 1]).into_owned(), bytes: line.to_vec() });
        } else if let Some(s) = sections.last_mut() {
            s.bytes.extend_from_slice(line);
        } else {
            preamble.extend_from_slice(line);
        }
    }
    (preamble, sections)
}

fn is_ours(s: &Section) -> bool {
    let text = String::from_utf8_lossy(&s.bytes);
    let mark = format!("Comment={}", MARK);
    let uid_line = format!("DialParamsUID={}", uid(&s.name));
    text.lines().any(|l| {
        let l = l.trim();
        l == mark || l == uid_line
    })
}

fn ensure_newline(out: &mut Vec<u8>) {
    if !out.is_empty() && out.last() != Some(&b'\n') {
        out.extend_from_slice(b"\r\n");
    }
}

/// Pure merge: keep every foreign section byte for byte, drop all of our old
/// sections, append `wanted`. Returns the new file and the names of wanted entries
/// that were skipped because a foreign entry already uses the name.
pub fn merge(existing: &[u8], wanted: &[(String, String)]) -> (Vec<u8>, Vec<String>) {
    let (preamble, sections) = split_sections(existing);
    let mut out = preamble;
    let mut foreign: std::collections::HashSet<String> = std::collections::HashSet::new();
    for s in &sections {
        if !is_ours(s) {
            ensure_newline(&mut out);
            out.extend_from_slice(&s.bytes);
            foreign.insert(s.name.clone());
        }
    }
    let mut conflicts = Vec::new();
    for (name, text) in wanted {
        if foreign.contains(name) {
            conflicts.push(name.clone());
        } else {
            ensure_newline(&mut out);
            out.extend_from_slice(text.as_bytes());
        }
    }
    (out, conflicts)
}

/// Names of entries in the phonebook that are not ours.
pub fn foreign_names() -> std::collections::HashSet<String> {
    let data = std::fs::read(crate::paths::pbk_path()).unwrap_or_default();
    let (_, sections) = split_sections(&data);
    sections.into_iter().filter(|s| !is_ours(s)).map(|s| s.name).collect()
}

static BACKED_UP: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Copy the phonebook to `<data dir>\backup\rasphone-<unix time>.pbk` once per service
/// run, before the first change. The 10 newest copies are kept.
fn backup_once(existing: &[u8]) {
    use std::sync::atomic::Ordering;
    if existing.is_empty() || BACKED_UP.swap(true, Ordering::SeqCst) {
        return;
    }
    let dir = crate::paths::data_dir().join("backup");
    let _ = std::fs::create_dir_all(&dir);
    let ts = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    let _ = std::fs::write(dir.join(format!("rasphone-{}.pbk", ts)), existing);
    if let Ok(rd) = std::fs::read_dir(&dir) {
        let mut files: Vec<_> =
            rd.filter_map(|e| e.ok()).filter(|e| e.file_name().to_string_lossy().starts_with("rasphone-")).collect();
        files.sort_by_key(|e| e.file_name());
        while files.len() > 10 {
            let _ = std::fs::remove_file(files.remove(0).path());
        }
    }
}

/// Write our entries into the shared phonebook (merge, see above). Returns the
/// names that could not be written because a foreign entry has the same name.
pub fn write(
    profiles: &[Profile],
    has_psk: &dyn Fn(&str) -> bool,
    probes: &[String],
    addr_override: &std::collections::HashMap<String, String>,
) -> std::io::Result<Vec<String>> {
    let path = crate::paths::pbk_path();
    if let Some(d) = path.parent() {
        std::fs::create_dir_all(d)?;
    }
    let existing = std::fs::read(&path).unwrap_or_default();
    backup_once(&existing);
    let (merged, conflicts) = merge(&existing, &render_entries(profiles, has_psk, probes, addr_override));
    if merged != existing {
        crate::paths::write_atomic(&path, &merged)?;
    }
    Ok(conflicts)
}

/// Remove all of our entries from the shared phonebook (uninstall). Returns how many.
pub fn remove_ours() -> std::io::Result<usize> {
    let path = crate::paths::pbk_path();
    let existing = std::fs::read(&path).unwrap_or_default();
    let (_, sections) = split_sections(&existing);
    let ours = sections.iter().filter(|s| is_ours(s)).count();
    if ours > 0 {
        backup_once(&existing);
        let (merged, _) = merge(&existing, &[]);
        crate::paths::write_atomic(&path, &merged)?;
    }
    Ok(ours)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ours(name: &str) -> (String, String) {
        (name.to_string(), format!("[{}]\r\nComment={}\r\nX=1\r\n\r\n", name, MARK))
    }

    fn profile(json: &str) -> Profile {
        serde_json::from_str(json).unwrap()
    }

    #[test]
    fn profile_dns_goes_into_the_entry() {
        // the profile stores its DNS explicitly
        let p = profile(r#"{"name":"A","addr":"vpn.example.com","proto":"pptp","dns_use":true,"dns":"192.0.2.53,192.0.2.54"}"#);
        assert!(p.dns_use);
        let e = render_entries(&[p], &|_| false, &["A".to_string()], &Default::default());
        let main = &e[0].1;
        assert!(main.contains("IpNameAssign=2\r\n"), "{}", main);
        assert!(main.contains("IpDnsAddress=192.0.2.53\r\n"));
        assert!(main.contains("IpDns2Address=192.0.2.54\r\n"));
        // the probe entry never forces DNS
        let probe = &e[1].1;
        assert!(probe.contains("IpNameAssign=1\r\n") && probe.contains("IpDnsAddress=0.0.0.0\r\n"));

        // switched off, or one server only
        let off = profile(r#"{"name":"B","addr":"x.example.com","proto":"sstp","dns_use":false}"#);
        let one = profile(r#"{"name":"C","addr":"x.example.com","proto":"sstp","dns_use":true,"dns":"10.0.0.53"}"#);
        let e = render_entries(&[off, one], &|_| false, &[], &Default::default());
        assert!(e[0].1.contains("IpNameAssign=1\r\n") && e[0].1.contains("IpDnsAddress=0.0.0.0\r\n"));
        assert!(e[1].1.contains("IpNameAssign=2\r\n") && e[1].1.contains("IpDnsAddress=10.0.0.53\r\n"));
        assert!(e[1].1.contains("IpDns2Address=0.0.0.0\r\n"));
    }

    #[test]
    fn ipv6_is_switched_off_twice() {
        let p = profile(r#"{"name":"A","addr":"x.example.com","proto":"pptp"}"#);
        let e = render_entries(&[p], &|_| false, &["A".to_string()], &Default::default());
        for (_, text) in &e {
            assert!(text.contains("ExcludedProtocols=8\r\n"), "{}", text);
            assert!(text.contains("ms_tcpip6=0\r\n"));
        }
    }

    #[test]
    fn engine_can_dial_the_resolved_ip_instead_of_the_name() {
        let p = profile(r#"{"name":"A","addr":"vpn.example.com","proto":"pptp"}"#);
        let mut ov = std::collections::HashMap::new();
        ov.insert("A".to_string(), "198.51.100.24".to_string());
        let e = render_entries(&[p.clone()], &|_| false, &["A".to_string()], &ov);
        assert!(e[0].1.contains("PhoneNumber=198.51.100.24\r\n"));
        // the probe entry has its own key and keeps the name unless overridden
        assert!(e[1].1.contains("PhoneNumber=vpn.example.com\r\n"));
        ov.insert("A~probe".to_string(), "198.51.100.25".to_string());
        let e = render_entries(&[p], &|_| false, &["A".to_string()], &ov);
        assert!(e[1].1.contains("PhoneNumber=198.51.100.25\r\n"));
    }

    #[test]
    fn sstp_port_stays_in_the_phone_number() {
        let p = profile(r#"{"name":"S","addr":"vpn.example.com:4443","proto":"sstp"}"#);
        let e = render_entries(&[p], &|_| false, &[], &Default::default());
        assert!(e[0].1.contains("PhoneNumber=vpn.example.com:4443\r\n"));
    }

    #[test]
    fn foreign_sections_survive_byte_for_byte() {
        let mut existing: Vec<u8> = Vec::new();
        existing.extend_from_slice(b"[Old manager VPN]\r\nPhoneNumber=1.2.3.4\r\n\xE0\xE1\xE2=ansi bytes\r\n\r\n");
        existing.extend_from_slice(ours("Mine").1.as_bytes());
        let (out, conflicts) = merge(&existing, &[ours("Mine2")]);
        assert!(conflicts.is_empty());
        let foreign = b"[Old manager VPN]\r\nPhoneNumber=1.2.3.4\r\n\xE0\xE1\xE2=ansi bytes\r\n\r\n";
        assert!(out.windows(foreign.len()).any(|w| w == foreign));
        let text = String::from_utf8_lossy(&out);
        assert!(!text.contains("[Mine]"), "stale own entry must be removed");
        assert!(text.contains("[Mine2]"));
    }

    #[test]
    fn same_name_foreign_entry_is_never_overwritten() {
        let existing = b"[Office]\r\nPhoneNumber=9.9.9.9\r\n\r\n".to_vec();
        let (out, conflicts) = merge(&existing, &[ours("Office"), ours("Other")]);
        assert_eq!(conflicts, vec!["Office".to_string()]);
        let text = String::from_utf8_lossy(&out);
        assert!(text.contains("PhoneNumber=9.9.9.9"));
        assert!(text.contains("[Other]"));
        assert_eq!(text.matches("[Office]").count(), 1);
    }

    #[test]
    fn early_build_entries_without_marker_are_adopted_by_uid() {
        let legacy = format!("[Early]\r\nDialParamsUID={}\r\nPhoneNumber=1.1.1.1\r\n\r\n", uid("Early"));
        let (out, conflicts) = merge(legacy.as_bytes(), &[ours("Early")]);
        assert!(conflicts.is_empty(), "an entry with our own UID is ours, not a conflict");
        assert_eq!(String::from_utf8_lossy(&out).matches("[Early]").count(), 1);
    }

    #[test]
    fn merge_is_idempotent() {
        let existing = b"[Foreign]\r\nA=1\r\n\r\n".to_vec();
        let wanted = [ours("A"), ours("B")];
        let (once, _) = merge(&existing, &wanted);
        let (twice, _) = merge(&once, &wanted);
        assert_eq!(once, twice);
    }

    #[test]
    fn file_without_trailing_newline_is_handled() {
        let (out, _) = merge(b"[Foreign]\r\nA=1", &[ours("B")]);
        let text = String::from_utf8_lossy(&out);
        assert!(text.contains("[Foreign]\r\nA=1\r\n[B]"));
    }
}

#[cfg(test)]
mod name_roundtrip {
    use super::*;

    #[test]
    fn entries_with_brackets_and_cyrillic_are_found_again_as_ours() {
        let p: Profile = serde_json::from_str(r#"{"name":"Офис (резерв) +1","addr":"1.2.3.4","proto":"pptp","user":"u"}"#).unwrap();
        let text = render_entries(&[p], &|_| false, &[], &std::collections::HashMap::new());
        let blob: Vec<u8> = text.iter().flat_map(|(_, t)| t.as_bytes().to_vec()).collect();
        let (_, sections) = split_sections(&blob);
        let s = sections.iter().find(|s| s.name == "Офис (резерв) +1").expect("section header survives");
        assert!(is_ours(s));
        // merging the same entries into the file it produced changes nothing
        let (merged, conflicts) = merge(&blob, &text);
        assert!(conflicts.is_empty());
        assert_eq!(merged, blob);
    }
}
