//! Address classification, in one place. Used on addresses that come from API
//! responses (untrusted text) and on connection peers: it parses, it never slices.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

fn private_v4(a: Ipv4Addr) -> bool {
    a.is_loopback() || a.is_private() || a.is_link_local()
}

fn private_v6(a: Ipv6Addr) -> bool {
    if let Some(v4) = a.to_ipv4_mapped() {
        return private_v4(v4);
    }
    let first = a.segments()[0];
    a.is_loopback() || (first & 0xfe00) == 0xfc00 || (first & 0xffc0) == 0xfe80
}

/// Loopback, RFC 1918, link-local (IPv4 169.254/16, IPv6 fe80::/10) and IPv6
/// unique-local (fc00::/7) addresses; IPv4-mapped IPv6 addresses are judged as IPv4.
pub fn is_private_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(a) => private_v4(a),
        IpAddr::V6(a) => private_v6(a),
    }
}

/// The same for text: anything that does not parse as an address is not private.
/// Never panics, whatever the input.
pub fn is_private_address(addr: &str) -> bool {
    let t = addr.trim().trim_start_matches('[').trim_end_matches(']');
    t.parse::<IpAddr>().is_ok_and(is_private_ip)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_by_parsed_bits() {
        for ok in [
            "127.0.0.1",
            "10.1.2.3",
            "172.16.0.1",
            "172.31.255.255",
            "192.168.0.9",
            "169.254.1.1",
            "::1",
            "fc00::1",
            "fdff::1",
            "fe80::1",
            "febf::1",
            "::ffff:192.168.1.5",
            "[::1]",
        ] {
            assert!(is_private_address(ok), "{ok}");
        }
        for bad in [
            "8.8.8.8",
            "172.32.0.1",
            "172.15.0.1",
            "1.1.1.1",
            "2001:db8::1",
            "::ffff:8.8.8.8",
            "fec0::1",
            "fb00::1",
            "fe00::1",
        ] {
            assert!(!is_private_address(bad), "{bad}");
        }
    }

    #[test]
    fn hostile_text_never_panics() {
        let long = "f".repeat(100_000);
        for s in [
            "",
            " ",
            "f",
            "fc",
            "fcé:",
            "é",
            "ｆｃ00::1",
            "fc\u{0}00::",
            "[",
            "]",
            "[]",
            "::ffff:",
            "999.999.999.999",
            "fd",
            "fd:",
            "fc0",
            long.as_str(),
            "\u{202e}fc00::1",
            "1.2.3",
            "::::",
        ] {
            let _ = is_private_address(s);
        }
    }
}
