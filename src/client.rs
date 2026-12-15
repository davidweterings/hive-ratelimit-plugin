//! Finds the client IP address, which identifies callers that have no
//! trusted header or verified JWT.
use std::net::{IpAddr, SocketAddr};

use ipnet::{IpNet, Ipv6Net};

/// Parses a CIDR network, such as `10.0.0.0/8`, or a single address.
pub fn parse_network(text: &str) -> Result<IpNet, String> {
    text.parse::<IpNet>()
        .or_else(|_| text.parse::<IpAddr>().map(IpNet::from))
        .map_err(|_| format!("Invalid network or IP address '{text}'"))
}

/// Returns the client IP address for a request from `peer`.
///
/// While the current address is a trusted proxy, this steps one entry left in
/// `X-Forwarded-For`, starting from the right. Clients can add any entries
/// on the left, so only entries added by trusted proxies are used. An entry
/// that can't be parsed stops the walk at the last trusted hop. Pass one
/// item per header line, with `None` for a line that isn't valid text.
pub fn resolve<'a>(
    peer: IpAddr,
    forwarded: impl DoubleEndedIterator<Item = Option<&'a str>>,
    trusted: &[IpNet],
) -> IpAddr {
    let is_trusted = |ip: &IpAddr| trusted.iter().any(|net| net.contains(ip));
    let mut client = peer.to_canonical();
    let mut hops = forwarded.rev().flat_map(|line| {
        line.map_or_else(
            || vec![None],
            |line| line.rsplit(',').map(parse_hop).collect(),
        )
    });
    while is_trusted(&client) {
        match hops.next() {
            Some(Some(hop)) => client = hop,
            _ => break,
        }
    }
    client
}

/// Parses one `X-Forwarded-For` entry, with or without a port.
fn parse_hop(hop: &str) -> Option<IpAddr> {
    let hop = hop.trim();
    hop.parse::<IpAddr>()
        .or_else(|_| hop.parse::<SocketAddr>().map(|addr| addr.ip()))
        .ok()
        .map(|ip| ip.to_canonical())
}

/// The address that identifies a caller. An IPv6 address is cut to its
/// network prefix, because one host usually controls a whole prefix. An IPv4
/// address is used as it is.
pub fn address_key(ip: IpAddr, ipv6_prefix: u8) -> String {
    match ip {
        IpAddr::V4(v4) => v4.to_string(),
        // `ipv6_prefix` is checked to be 1 to 128 at startup.
        IpAddr::V6(v6) => Ipv6Net::new(v6, ipv6_prefix).unwrap().trunc().to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn only_trusted_hops_are_skipped() {
        let trusted = [
            parse_network("10.0.0.0/8").unwrap(),
            parse_network("127.0.0.1").unwrap(),
        ];
        let lines = |l: &[&'static str]| l.iter().map(|s| Some(*s)).collect::<Vec<_>>();
        let walk = |peer, l: &[Option<&str>]| resolve(ip(peer), l.iter().copied(), &trusted);

        // An untrusted peer can't choose its identity with a header.
        assert_eq!(
            walk("192.0.2.9", &lines(&["198.51.100.1"])),
            ip("192.0.2.9")
        );
        // A prepended, spoofed entry is ignored.
        let spoofed = lines(&["6.6.6.6, 192.0.2.1, 10.0.0.2"]);
        assert_eq!(walk("127.0.0.1", &spoofed), ip("192.0.2.1"));
        // Multiple header lines read as one list, right-most last.
        let split = lines(&["6.6.6.6, 192.0.2.1", "10.0.0.2"]);
        assert_eq!(walk("10.0.0.3", &split), ip("192.0.2.1"));
        // Ports and IPv4-mapped IPv6 are accepted.
        let ports = lines(&["[::ffff:192.0.2.5]:443, 10.0.0.2:80"]);
        assert_eq!(walk("::ffff:127.0.0.1", &ports), ip("192.0.2.5"));
        // Garbage stops at the last trusted hop instead of trusting it.
        let garbage = lines(&["192.0.2.1, unknown, 10.0.0.2"]);
        assert_eq!(walk("127.0.0.1", &garbage), ip("10.0.0.2"));
        assert_eq!(walk("127.0.0.1", &[None]), ip("127.0.0.1"));
        // A chain made only of proxies resolves to the left-most proxy.
        assert_eq!(walk("127.0.0.1", &lines(&["10.0.0.1"])), ip("10.0.0.1"));
        assert!(parse_network("nonsense").is_err());
    }

    #[test]
    fn ipv6_hosts_share_their_prefix() {
        let a = address_key(ip("2001:db8:1:2:aaaa::1"), 64);
        assert_eq!(a, "2001:db8:1:2::/64");
        assert_eq!(a, address_key(ip("2001:db8:1:2:ffff::9"), 64));
        assert_ne!(a, address_key(ip("2001:db8:1:3::1"), 64));
        assert_eq!(address_key(ip("192.0.2.1"), 64), "192.0.2.1");
        assert_eq!(address_key(ip("2001:db8::1"), 128), "2001:db8::1/128");
    }

    mod properties {
        use super::super::*;
        use proptest::prelude::*;

        fn hop() -> impl Strategy<Value = String> {
            prop_oneof![
                prop::sample::select(vec![
                    "192.0.2.1",
                    "10.0.0.7",
                    "127.0.0.1",
                    "2001:db8::1",
                    "[::1]:80",
                    "::ffff:10.1.2.3",
                    "unknown",
                    "",
                    " 10.0.0.1 ",
                    "1.2.3.4:5",
                ])
                .prop_map(String::from),
                any::<String>(),
            ]
        }

        proptest! {
            #![proptest_config(ProptestConfig::with_cases(5000))]
            // Whatever the headers say, the result is the peer or an address
            // a header listed, and an untrusted peer is always used as is.
            #[test]
            fn resolution_only_returns_listed_addresses(
                peer in prop::sample::select(vec!["127.0.0.1", "10.9.9.9", "192.0.2.50", "::1", "::ffff:10.0.0.1"]),
                lines in prop::collection::vec(prop::collection::vec(hop(), 0..4), 0..3),
                invalid in any::<bool>(),
            ) {
                let trusted = [parse_network("10.0.0.0/8").unwrap(), parse_network("127.0.0.1").unwrap()];
                let peer: IpAddr = peer.parse().unwrap();
                let joined: Vec<String> = lines.iter().map(|hops| hops.join(",")).collect();
                let mut headers: Vec<Option<&str>> = joined.iter().map(|l| Some(l.as_str())).collect();
                if invalid {
                    headers.push(None);
                }
                let got = resolve(peer, headers.iter().copied(), &trusted);
                let listed: Vec<IpAddr> = lines.iter().flatten().filter_map(|h| parse_hop(h)).collect();
                prop_assert!(got == peer.to_canonical() || listed.contains(&got));
                if !trusted.iter().any(|net| net.contains(&peer.to_canonical())) {
                    prop_assert_eq!(got, peer.to_canonical());
                }
                prop_assert!(!(invalid && got != peer.to_canonical()));
            }
        }
    }
}
