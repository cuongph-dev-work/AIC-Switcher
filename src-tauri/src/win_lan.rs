use std::net::{IpAddr, Ipv4Addr};

#[cfg(windows)]
const INITIAL_ADAPTER_BUF_BYTES: usize = 16 * 1024;
#[cfg(windows)]
const MAX_ADAPTER_BUF_BYTES: usize = 4 * 1024 * 1024;
#[cfg(any(windows, target_os = "macos"))]
const MAX_WALK_NODES: usize = 4096;

/// Returns `true` when `ip` falls inside an RFC 1918 private IPv4 block
/// (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`).
/// Loopback (`127.0.0.0/8`), link-local (`169.254.0.0/16`), and CGNAT (`100.64.0.0/10`)
/// are deliberately excluded.
pub fn is_rfc1918_ipv4(ip: Ipv4Addr) -> bool {
    let [a, b, ..] = ip.octets();
    a == 10 || (a == 172 && (16..=31).contains(&b)) || (a == 192 && b == 168)
}

/// Unwraps native IPv4 or IPv4-mapped IPv6 (`::ffff:a.b.c.d`) socket peer addresses.
pub fn unwrap_ipv4_peer(addr: IpAddr) -> Option<Ipv4Addr> {
    match addr {
        IpAddr::V4(v4) => Some(v4),
        IpAddr::V6(v6) => v6.to_ipv4_mapped(),
    }
}

fn lan_priority_bucket(ip: Ipv4Addr) -> u8 {
    let [a, b, ..] = ip.octets();
    if a == 192 && b == 168 {
        0
    } else if a == 10 {
        1
    } else if a == 172 && (16..=31).contains(&b) {
        2
    } else {
        3
    }
}

/// Filters to RFC 1918 IPv4 addresses, deduplicates, and sorts by
/// `192.168.*` -> `10.*` -> `172.16-31.*`, ascending by 32-bit value within each group.
pub fn sort_and_dedup_lan_ips(ips: Vec<Ipv4Addr>) -> Vec<Ipv4Addr> {
    let mut filtered: Vec<Ipv4Addr> = ips.into_iter().filter(|ip| is_rfc1918_ipv4(*ip)).collect();
    filtered.sort_by_key(|ip| (lan_priority_bucket(*ip), u32::from(*ip)));
    filtered.dedup();
    filtered
}

/// Formats sorted RFC 1918 LAN IPv4 addresses into base URLs (`http://{ip}:{port}/v1`).
pub fn format_lan_base_urls(ips: &[Ipv4Addr], port: u16) -> Vec<String> {
    ips.iter()
        .map(|ip| format!("http://{ip}:{port}/v1"))
        .collect()
}

/// Queries active (`IfOperStatusUp`) Windows network adapters for unicast RFC 1918 IPv4 addresses.
/// Returns `Vec::new()` cleanly if OS enumeration fails.
#[cfg(windows)]
pub fn scan_active_lan_ipv4s() -> Vec<Ipv4Addr> {
    use std::mem::size_of;
    use std::ptr;
    use windows_sys::Win32::Foundation::{ERROR_BUFFER_OVERFLOW, NO_ERROR};
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetAdaptersAddresses, GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_DNS_SERVER,
        GAA_FLAG_SKIP_FRIENDLY_NAME, GAA_FLAG_SKIP_MULTICAST, IP_ADAPTER_ADDRESSES_LH,
        IP_ADAPTER_UNICAST_ADDRESS_LH,
    };
    use windows_sys::Win32::NetworkManagement::Ndis::IfOperStatusUp;
    use windows_sys::Win32::Networking::WinSock::{AF_INET, SOCKADDR_IN};

    let flags = GAA_FLAG_SKIP_ANYCAST
        | GAA_FLAG_SKIP_MULTICAST
        | GAA_FLAG_SKIP_DNS_SERVER
        | GAA_FLAG_SKIP_FRIENDLY_NAME;

    let mut buf_bytes = INITIAL_ADAPTER_BUF_BYTES;
    let mut words: Vec<u64> = Vec::new();
    let mut attempt = 0u8;

    loop {
        let word_len = buf_bytes.div_ceil(size_of::<u64>()).max(1);
        words.resize(word_len, 0);
        let mut size_ptr = match u32::try_from(words.len() * size_of::<u64>()) {
            Ok(v) => v,
            Err(_) => return Vec::new(),
        };

        let status = unsafe {
            GetAdaptersAddresses(
                u32::from(AF_INET),
                flags,
                ptr::null(),
                words.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH,
                &mut size_ptr,
            )
        };

        if status == NO_ERROR {
            if size_ptr == 0 {
                return Vec::new();
            }
            break;
        }

        if status == ERROR_BUFFER_OVERFLOW && attempt < 4 {
            let requested = usize::try_from(size_ptr).unwrap_or(MAX_ADAPTER_BUF_BYTES);
            if requested == 0 || requested > MAX_ADAPTER_BUF_BYTES {
                return Vec::new();
            }
            buf_bytes = requested.max(buf_bytes.saturating_mul(2));
            if buf_bytes > MAX_ADAPTER_BUF_BYTES {
                buf_bytes = MAX_ADAPTER_BUF_BYTES;
            }
            attempt += 1;
            continue;
        }

        return Vec::new();
    }

    let mut ips = Vec::new();
    let mut adapter = words.as_ptr() as *const IP_ADAPTER_ADDRESSES_LH;
    let mut adapter_steps = 0usize;

    while !adapter.is_null() && adapter_steps < MAX_WALK_NODES {
        adapter_steps += 1;
        // SAFETY: `GetAdaptersAddresses` populated the aligned buffer with valid linked structs.
        let adapter_ref = unsafe { &*adapter };
        if adapter_ref.OperStatus == IfOperStatusUp {
            let mut unicast: *const IP_ADAPTER_UNICAST_ADDRESS_LH =
                adapter_ref.FirstUnicastAddress;
            let mut unicast_steps = 0usize;
            while !unicast.is_null() && unicast_steps < MAX_WALK_NODES {
                unicast_steps += 1;
                // SAFETY: `unicast` points to an `IP_ADAPTER_UNICAST_ADDRESS_LH` inside `words`.
                let uni_ref = unsafe { &*unicast };
                let sa_ptr = uni_ref.Address.lpSockaddr;
                let sa_len = uni_ref.Address.iSockaddrLength;
                if !sa_ptr.is_null() && sa_len >= size_of::<SOCKADDR_IN>() as i32 {
                    // SAFETY: Verified non-null pointer and length >= size_of::<SOCKADDR_IN>().
                    let sin = unsafe { ptr::read_unaligned(sa_ptr as *const SOCKADDR_IN) };
                    if sin.sin_family == AF_INET {
                        // SAFETY: `IN_ADDR_0` holds raw IPv4 octets in `S_un_b` byte order.
                        let b = unsafe { sin.sin_addr.S_un.S_un_b };
                        ips.push(Ipv4Addr::new(b.s_b1, b.s_b2, b.s_b3, b.s_b4));
                    }
                }
                unicast = uni_ref.Next;
            }
        }
        adapter = adapter_ref.Next as *const _;
    }

    sort_and_dedup_lan_ips(ips)
}

/// Queries active (`IFF_UP | IFF_RUNNING`, non-loopback) macOS network interfaces
/// for unicast RFC 1918 IPv4 addresses via `getifaddrs`.
/// Returns `Vec::new()` cleanly if OS enumeration fails.
#[cfg(target_os = "macos")]
pub fn scan_active_lan_ipv4s() -> Vec<Ipv4Addr> {
    use std::ptr;

    struct IfAddrsGuard(*mut libc::ifaddrs);
    impl Drop for IfAddrsGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    libc::freeifaddrs(self.0);
                }
            }
        }
    }

    let mut head: *mut libc::ifaddrs = ptr::null_mut();
    if unsafe { libc::getifaddrs(&mut head) } != 0 {
        return Vec::new();
    }
    let _guard = IfAddrsGuard(head);

    let mut ips = Vec::new();
    let mut cur = head as *const libc::ifaddrs;
    let mut steps = 0usize;

    while !cur.is_null() && steps < MAX_WALK_NODES {
        steps += 1;
        // SAFETY: `getifaddrs` returned a valid linked list alive until `_guard` drops.
        let ifa = unsafe { &*cur };
        let flags = ifa.ifa_flags;
        let is_up = (flags & (libc::IFF_UP as u32)) != 0;
        let is_running = (flags & (libc::IFF_RUNNING as u32)) != 0;
        let is_loopback = (flags & (libc::IFF_LOOPBACK as u32)) != 0;

        if is_up && is_running && !is_loopback && !ifa.ifa_addr.is_null() {
            // SAFETY: Non-null `ifa_addr` populated by `getifaddrs`.
            let family = i32::from(unsafe { (*ifa.ifa_addr).sa_family });
            if family == libc::AF_INET {
                // SAFETY: Verified `sa_family == AF_INET`.
                let sin = unsafe { ptr::read_unaligned(ifa.ifa_addr as *const libc::sockaddr_in) };
                ips.push(Ipv4Addr::from(sin.sin_addr.s_addr.to_ne_bytes()));
            }
        }
        cur = ifa.ifa_next as *const _;
    }

    sort_and_dedup_lan_ips(ips)
}

#[cfg(not(any(windows, target_os = "macos")))]
pub fn scan_active_lan_ipv4s() -> Vec<Ipv4Addr> {
    Vec::new()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv6Addr;

    #[test]
    fn rfc1918_and_sort_dedup_filter_special_ranges() {
        let input = vec![
            Ipv4Addr::new(127, 0, 0, 1),
            Ipv4Addr::new(169, 254, 10, 5),
            Ipv4Addr::new(100, 64, 0, 1),
            Ipv4Addr::new(8, 8, 8, 8),
            Ipv4Addr::new(172, 15, 0, 1),
            Ipv4Addr::new(172, 32, 0, 1),
            Ipv4Addr::new(172, 31, 255, 2),
            Ipv4Addr::new(172, 16, 0, 5),
            Ipv4Addr::new(10, 20, 0, 2),
            Ipv4Addr::new(10, 0, 0, 1),
            Ipv4Addr::new(192, 168, 2, 10),
            Ipv4Addr::new(192, 168, 1, 50),
            Ipv4Addr::new(192, 168, 1, 50),
        ];

        let sorted = sort_and_dedup_lan_ips(input);
        assert_eq!(
            sorted,
            vec![
                Ipv4Addr::new(192, 168, 1, 50),
                Ipv4Addr::new(192, 168, 2, 10),
                Ipv4Addr::new(10, 0, 0, 1),
                Ipv4Addr::new(10, 20, 0, 2),
                Ipv4Addr::new(172, 16, 0, 5),
                Ipv4Addr::new(172, 31, 255, 2),
            ]
        );
        assert_eq!(
            format_lan_base_urls(&sorted[..2], 8783),
            vec![
                "http://192.168.1.50:8783/v1".to_string(),
                "http://192.168.2.10:8783/v1".to_string(),
            ]
        );
    }

    #[test]
    fn unwrap_ipv4_peer_unwraps_only_v4_and_v4_mapped_v6() {
        assert_eq!(
            unwrap_ipv4_peer(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 9))),
            Some(Ipv4Addr::new(192, 168, 1, 9))
        );
        let mapped: Ipv6Addr = "::ffff:127.0.0.1".parse().unwrap();
        assert_eq!(
            unwrap_ipv4_peer(IpAddr::V6(mapped)),
            Some(Ipv4Addr::new(127, 0, 0, 1))
        );
        let pure_v6: Ipv6Addr = "::1".parse().unwrap();
        assert_eq!(unwrap_ipv4_peer(IpAddr::V6(pure_v6)), None);
        let compat_v6: Ipv6Addr = "::127.0.0.1".parse().unwrap();
        assert_eq!(unwrap_ipv4_peer(IpAddr::V6(compat_v6)), None);
    }

    #[test]
    fn scan_active_lan_ipv4s_succeeds_and_returns_valid_rfc1918_list() {
        let ips = scan_active_lan_ipv4s();
        for ip in &ips {
            assert!(is_rfc1918_ipv4(*ip), "non-RFC1918 IP leaked: {ip}");
            assert!(!ip.is_loopback());
            assert!(!ip.is_link_local());
        }
    }
}
