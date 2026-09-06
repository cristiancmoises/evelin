// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial

//! Pre-handshake CIDR allow/deny list.
//!
//! Evaluated at TCP-accept time, *before* the per-IP rate limiter, so a
//! deny-listed peer never even consumes a token in the rate-limit
//! state. Two ordered passes:
//!
//! 1. If `deny` matches → reject (`"denied by deny-list"`).
//! 2. Else if `allow` is non-empty and does not match → reject
//!    (`"not on allow-list"`).
//! 3. Else admit.
//!
//! Empty deny + empty allow is permissive (matches v1.2.x behaviour;
//! upgrades that don't set `[network_acl]` see no change).
//!
//! # Wire format
//!
//! Each list entry is a string. Accepted forms:
//!
//! - `IPv4/N` where `0 <= N <= 32`, e.g. `10.0.0.0/8`.
//! - `IPv6/N` where `0 <= N <= 128`, e.g. `2001:db8::/32`.
//! - Bare `IPv4` — treated as `/32` (host route).
//! - Bare `IPv6` — treated as `/128` (host route).
//!
//! IPv4-mapped IPv6 addresses (`::ffff:1.2.3.4`) are parsed as IPv6
//! and only ever match IPv6 entries. They do **not** silently match
//! IPv4 entries — that asymmetry trips up many ACL implementations
//! and is one of our adversarial-test scenarios.
//!
//! # Errors
//!
//! Parsing is strict: a malformed entry yields a `(index, raw, error)`
//! tuple at config-load time and the daemon refuses to start. We do
//! not silently drop bad entries — a typo must not result in a silent
//! open door.
//!
//! # Security
//!
//! Matching is constant-time *per entry* (bitwise mask + compare) and
//! O(N) overall. Lists are expected to be short (tens to hundreds of
//! entries). The list is parsed once at startup; matching at accept
//! time touches no allocator and no syscalls.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// One parsed entry: `(network bytes, prefix-length-in-bits)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CidrEntry {
    V4 { net: u32, prefix: u8 },
    V6 { net: u128, prefix: u8 },
}

impl CidrEntry {
    /// Parse one textual entry. Returns the parsed entry on success
    /// or a human-readable error message on failure.
    pub fn parse(s: &str) -> Result<Self, String> {
        let s = s.trim();
        if s.is_empty() {
            return Err("empty entry".into());
        }
        // Split on the *last* '/'. IPv6 addresses contain ':' but no
        // '/'; IPv4 addresses contain '.' but no '/'. The CIDR slash
        // is unambiguous.
        let (addr_part, prefix_opt) = match s.rsplit_once('/') {
            Some((a, p)) => (a, Some(p)),
            None => (s, None),
        };
        // Try IPv6 first if it contains a colon, else IPv4.
        if addr_part.contains(':') {
            let v6: Ipv6Addr = addr_part
                .parse()
                .map_err(|e| format!("invalid IPv6 address {addr_part:?}: {e}"))?;
            let prefix = match prefix_opt {
                Some(p) => p
                    .parse::<u8>()
                    .map_err(|e| format!("invalid IPv6 prefix {p:?}: {e}"))?,
                None => 128,
            };
            if prefix > 128 {
                return Err(format!("IPv6 prefix {prefix} > 128"));
            }
            let raw = u128::from_be_bytes(v6.octets());
            let mask = if prefix == 0 {
                0u128
            } else {
                u128::MAX << (128 - prefix)
            };
            // Reject entries with non-zero host bits — they're almost
            // always typos. (192.168.1.5/24 means "the /24 containing
            // .5", but operators usually mean 192.168.1.0/24 and the
            // .5 is a copy-paste mistake.) Mask, then check the host
            // portion is zero.
            let net = raw & mask;
            if net != raw {
                return Err(format!(
                    "IPv6 entry {s:?} has non-zero host bits beyond /{prefix}; \
                     did you mean {}/{prefix}?",
                    Ipv6Addr::from(net.to_be_bytes())
                ));
            }
            Ok(CidrEntry::V6 { net, prefix })
        } else {
            let v4: Ipv4Addr = addr_part
                .parse()
                .map_err(|e| format!("invalid IPv4 address {addr_part:?}: {e}"))?;
            let prefix = match prefix_opt {
                Some(p) => p
                    .parse::<u8>()
                    .map_err(|e| format!("invalid IPv4 prefix {p:?}: {e}"))?,
                None => 32,
            };
            if prefix > 32 {
                return Err(format!("IPv4 prefix {prefix} > 32"));
            }
            let raw = u32::from_be_bytes(v4.octets());
            let mask = if prefix == 0 {
                0u32
            } else {
                u32::MAX << (32 - prefix)
            };
            let net = raw & mask;
            if net != raw {
                return Err(format!(
                    "IPv4 entry {s:?} has non-zero host bits beyond /{prefix}; \
                     did you mean {}/{prefix}?",
                    Ipv4Addr::from(net.to_be_bytes())
                ));
            }
            Ok(CidrEntry::V4 { net, prefix })
        }
    }

    /// Does this entry contain `addr`?
    ///
    /// IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`) are matched as
    /// IPv6 only. They do **not** match IPv4 entries. Operators who
    /// want to allow both must list both forms explicitly.
    pub fn contains(&self, addr: IpAddr) -> bool {
        match (self, addr) {
            (CidrEntry::V4 { net, prefix }, IpAddr::V4(a)) => {
                let raw = u32::from_be_bytes(a.octets());
                let mask = if *prefix == 0 {
                    0u32
                } else {
                    u32::MAX << (32 - *prefix)
                };
                (raw & mask) == *net
            }
            (CidrEntry::V6 { net, prefix }, IpAddr::V6(a)) => {
                let raw = u128::from_be_bytes(a.octets());
                let mask = if *prefix == 0 {
                    0u128
                } else {
                    u128::MAX << (128 - *prefix)
                };
                (raw & mask) == *net
            }
            // V4 entry vs V6 address (or vice versa): no match.
            _ => false,
        }
    }
}

/// Compiled CIDR policy. Holds parsed deny + allow lists.
#[derive(Debug, Default)]
pub struct CidrPolicy {
    deny: Vec<CidrEntry>,
    allow: Vec<CidrEntry>,
}

impl CidrPolicy {
    /// Build from string lists. Returns `(index, raw, message)` on
    /// the first parse failure; the index distinguishes deny[i] from
    /// allow[i] by encoding "deny" / "allow" in the second tuple
    /// element.
    pub fn build(
        deny_strs: &[String],
        allow_strs: &[String],
    ) -> Result<Self, (usize, String, String)> {
        let mut deny = Vec::with_capacity(deny_strs.len());
        for (i, s) in deny_strs.iter().enumerate() {
            match CidrEntry::parse(s) {
                Ok(e) => deny.push(e),
                Err(m) => return Err((i, format!("deny[{i}]={s:?}"), m)),
            }
        }
        let mut allow = Vec::with_capacity(allow_strs.len());
        for (i, s) in allow_strs.iter().enumerate() {
            match CidrEntry::parse(s) {
                Ok(e) => allow.push(e),
                Err(m) => return Err((i, format!("allow[{i}]={s:?}"), m)),
            }
        }
        Ok(Self { deny, allow })
    }

    /// True iff the policy has no entries (== "no ACL configured" ==
    /// permissive default, matches v1.2.x).
    pub fn is_empty(&self) -> bool {
        self.deny.is_empty() && self.allow.is_empty()
    }

    /// Decide whether `addr` is admitted. Returns `None` for admit,
    /// or `Some(reason)` for reject (suitable for logging).
    pub fn check(&self, addr: IpAddr) -> Option<&'static str> {
        for d in &self.deny {
            if d.contains(addr) {
                return Some("denied by deny-list");
            }
        }
        if !self.allow.is_empty() {
            let any = self.allow.iter().any(|e| e.contains(addr));
            if !any {
                return Some("not on allow-list");
            }
        }
        None
    }

    pub fn deny_count(&self) -> usize {
        self.deny.len()
    }

    pub fn allow_count(&self) -> usize {
        self.allow.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    fn v4(s: &str) -> IpAddr {
        IpAddr::V4(s.parse::<Ipv4Addr>().unwrap())
    }
    fn v6(s: &str) -> IpAddr {
        IpAddr::V6(s.parse::<Ipv6Addr>().unwrap())
    }

    #[test]
    fn parses_ipv4_with_prefix() {
        let e = CidrEntry::parse("10.0.0.0/8").unwrap();
        assert!(e.contains(v4("10.255.255.255")));
        assert!(!e.contains(v4("11.0.0.0")));
    }

    #[test]
    fn parses_bare_ipv4_as_host_route() {
        let e = CidrEntry::parse("127.0.0.1").unwrap();
        assert!(e.contains(v4("127.0.0.1")));
        assert!(!e.contains(v4("127.0.0.2")));
        assert!(!e.contains(v4("127.0.0.0")));
    }

    #[test]
    fn parses_ipv6_with_prefix() {
        let e = CidrEntry::parse("2001:db8::/32").unwrap();
        assert!(e.contains(v6("2001:db8::1")));
        assert!(e.contains(v6("2001:db8:ffff::1")));
        assert!(!e.contains(v6("2001:db9::1")));
    }

    #[test]
    fn parses_bare_ipv6_as_host_route() {
        let e = CidrEntry::parse("::1").unwrap();
        assert!(e.contains(v6("::1")));
        assert!(!e.contains(v6("::2")));
    }

    #[test]
    fn rejects_invalid_prefix() {
        assert!(CidrEntry::parse("10.0.0.0/33").is_err());
        assert!(CidrEntry::parse("::/129").is_err());
        assert!(CidrEntry::parse("10.0.0.0/abc").is_err());
    }

    #[test]
    fn rejects_invalid_address() {
        assert!(CidrEntry::parse("not-an-address").is_err());
        assert!(CidrEntry::parse("999.0.0.0/8").is_err());
        assert!(CidrEntry::parse("/8").is_err());
        assert!(CidrEntry::parse("").is_err());
    }

    #[test]
    fn rejects_nonzero_host_bits_v4() {
        // 192.168.1.5/24 has the .5 in the host portion — typo.
        let r = CidrEntry::parse("192.168.1.5/24");
        assert!(r.is_err(), "{:?}", r);
        assert!(format!("{:?}", r).contains("host bits"));
    }

    #[test]
    fn rejects_nonzero_host_bits_v6() {
        let r = CidrEntry::parse("2001:db8::1/32");
        assert!(r.is_err());
    }

    #[test]
    fn zero_prefix_matches_everything_v4() {
        let e = CidrEntry::parse("0.0.0.0/0").unwrap();
        assert!(e.contains(v4("0.0.0.0")));
        assert!(e.contains(v4("255.255.255.255")));
        // But not v6:
        assert!(!e.contains(v6("::1")));
    }

    #[test]
    fn zero_prefix_matches_everything_v6() {
        let e = CidrEntry::parse("::/0").unwrap();
        assert!(e.contains(v6("::1")));
        assert!(e.contains(v6("ffff::")));
        assert!(!e.contains(v4("1.2.3.4")));
    }

    #[test]
    fn deny_then_allow_evaluation_order() {
        let p = CidrPolicy::build(
            &["10.0.0.0/8".into()],
            &["10.5.0.0/16".into(), "192.168.0.0/16".into()],
        )
        .unwrap();
        // Deny matches first — 10.5.x.x is denied even though it's
        // also on the allow list. (deny wins.)
        assert_eq!(p.check(v4("10.5.6.7")), Some("denied by deny-list"));
        // 192.168.x.x: not denied, on allow list → admit.
        assert_eq!(p.check(v4("192.168.1.1")), None);
        // 8.8.8.8: not denied, allow non-empty + no match → reject.
        assert_eq!(p.check(v4("8.8.8.8")), Some("not on allow-list"));
    }

    #[test]
    fn empty_lists_admit_all() {
        let p = CidrPolicy::build(&[], &[]).unwrap();
        assert!(p.is_empty());
        assert_eq!(p.check(v4("1.2.3.4")), None);
        assert_eq!(p.check(v6("::1")), None);
    }

    #[test]
    fn allow_only_admits_only_listed() {
        let p = CidrPolicy::build(&[], &["192.0.2.0/24".into()]).unwrap();
        assert_eq!(p.check(v4("192.0.2.5")), None);
        assert_eq!(p.check(v4("192.0.3.5")), Some("not on allow-list"));
    }

    #[test]
    fn deny_only_denies_listed() {
        let p = CidrPolicy::build(&["10.0.0.0/8".into()], &[]).unwrap();
        assert_eq!(p.check(v4("10.1.2.3")), Some("denied by deny-list"));
        assert_eq!(p.check(v4("11.1.2.3")), None);
    }

    #[test]
    fn build_reports_bad_index() {
        let r = CidrPolicy::build(&["10.0.0.0/8".into(), "garbage".into()], &[]);
        let (idx, raw, _msg) = r.unwrap_err();
        assert_eq!(idx, 1);
        assert!(raw.contains("deny[1]"), "raw was {raw:?}");
    }

    // === Adversarial tests ===

    #[test]
    fn adversarial_ipv4_mapped_ipv6_does_not_match_ipv4_entries() {
        // ::ffff:127.0.0.1 visually contains 127.0.0.1 but is an
        // IPv6 address. It must NOT match an IPv4 entry; if it did,
        // an attacker presenting ::ffff:127.0.0.1 could bypass an
        // IPv4-only deny-list for 127.0.0.0/8.
        let p = CidrPolicy::build(&["127.0.0.0/8".into()], &[]).unwrap();
        let mapped: IpAddr = "::ffff:127.0.0.1".parse().unwrap();
        assert!(matches!(mapped, IpAddr::V6(_)));
        assert_eq!(
            p.check(mapped),
            None,
            "IPv4-mapped IPv6 must NOT match IPv4 deny entry"
        );
    }

    #[test]
    fn adversarial_bare_v4_is_host_route_not_classful() {
        // A naive parser might treat 10.0.0.0 as 10.0.0.0/8 (classful
        // network). We treat it as /32 — host route.
        let p = CidrPolicy::build(&["10.0.0.0".into()], &[]).unwrap();
        assert_eq!(p.check(v4("10.0.0.0")), Some("denied by deny-list"));
        assert_eq!(p.check(v4("10.0.0.1")), None);
    }

    #[test]
    fn adversarial_v6_with_v4_lookalike_segment() {
        // 2001:db8::1.2.3.4 is parseable as IPv6 in some flavours.
        // Whatever stdlib does, the result must be self-consistent:
        // a /128 of the parsed address matches itself and nothing
        // else, and never matches an IPv4 address with similar
        // octets.
        let parsed: Result<Ipv6Addr, _> = "2001:db8::102:304".parse();
        if parsed.is_ok() {
            let p = CidrPolicy::build(&["2001:db8::102:304".into()], &[]).unwrap();
            assert_eq!(
                p.check(v4("1.2.3.4")),
                None,
                "IPv6 host route must not match similar-looking IPv4"
            );
        }
    }
}
