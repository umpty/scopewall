use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub const ETHERTYPE_IPV4: u16 = 0x0800;
pub const ETHERTYPE_ARP: u16 = 0x0806;
pub const ETHERTYPE_IPV6: u16 = 0x86dd;
const MAX_V6_HEADERS: usize = 8;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum L4 {
    Tcp {
        source: u16,
        destination: u16,
        syn: bool,
        ack: bool,
    },
    Udp {
        source: u16,
        destination: u16,
    },
    Icmp {
        kind: u8,
        code: u8,
    },
    Other,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ip {
    pub source: IpAddr,
    pub destination: IpAddr,
    pub protocol: u8,
    pub l4: L4,
    pub fragment: bool,
    pub later: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Body {
    Ip(Ip),
    Arp,
    Other(u16),
    Broken,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Frame {
    pub destination_mac: [u8; 6],
    pub source_mac: [u8; 6],
    pub body: Body,
}

/// Reads the headers of an ethernet frame. Only headers are read and none of the payload is kept.
#[must_use]
pub fn parse(frame: &[u8]) -> Option<Frame> {
    let destination_mac: [u8; 6] = frame.get(0..6)?.try_into().ok()?;
    let source_mac: [u8; 6] = frame.get(6..12)?.try_into().ok()?;
    let mut ethertype = u16::from_be_bytes([*frame.get(12)?, *frame.get(13)?]);
    let mut at = 14;
    let mut tags = 0;
    while (ethertype == 0x8100 || ethertype == 0x88a8) && tags < 2 {
        ethertype = u16::from_be_bytes([*frame.get(at + 2)?, *frame.get(at + 3)?]);
        at += 4;
        tags += 1;
    }
    let rest = frame.get(at..).unwrap_or(&[]);
    let body = match ethertype {
        ETHERTYPE_IPV4 => ipv4(rest).map_or(Body::Broken, Body::Ip),
        ETHERTYPE_IPV6 => ipv6(rest).map_or(Body::Broken, Body::Ip),
        ETHERTYPE_ARP => Body::Arp,
        other => Body::Other(other),
    };
    Some(Frame {
        destination_mac,
        source_mac,
        body,
    })
}

fn ipv4(bytes: &[u8]) -> Option<Ip> {
    let first = *bytes.first()?;
    if first >> 4 != 4 {
        return None;
    }
    let header = usize::from(first & 0xf) * 4;
    if header < 20 || bytes.len() < header {
        return None;
    }
    let protocol = *bytes.get(9)?;
    let offset = u16::from_be_bytes([*bytes.get(6)?, *bytes.get(7)?]);
    let fragment = offset & 0x3fff != 0;
    let source = Ipv4Addr::new(bytes[12], bytes[13], bytes[14], bytes[15]);
    let destination = Ipv4Addr::new(bytes[16], bytes[17], bytes[18], bytes[19]);
    let first_fragment = offset.trailing_zeros() >= 13;
    let l4 = if first_fragment {
        transport(protocol, bytes.get(header..).unwrap_or(&[]))
    } else {
        L4::Other
    };
    Some(Ip {
        source: IpAddr::V4(source),
        destination: IpAddr::V4(destination),
        protocol,
        l4,
        fragment,
        later: !first_fragment,
    })
}

fn ipv6(bytes: &[u8]) -> Option<Ip> {
    if bytes.len() < 40 || bytes[0] >> 4 != 6 {
        return None;
    }
    let mut source = [0u8; 16];
    let mut destination = [0u8; 16];
    source.copy_from_slice(&bytes[8..24]);
    destination.copy_from_slice(&bytes[24..40]);
    let mut next = bytes[6];
    let mut at = 40;
    let mut fragment = false;
    let mut first_fragment = true;
    for _ in 0..MAX_V6_HEADERS {
        match next {
            0 | 43 | 60 => {
                let length = usize::from(*bytes.get(at + 1)?) * 8 + 8;
                next = *bytes.get(at)?;
                at += length;
            }
            51 => {
                let length = usize::from(*bytes.get(at + 1)?) * 4 + 8;
                next = *bytes.get(at)?;
                at += length;
            }
            44 => {
                let offset = u16::from_be_bytes([*bytes.get(at + 2)?, *bytes.get(at + 3)?]);
                fragment = true;
                first_fragment = offset >> 3 == 0;
                next = *bytes.get(at)?;
                at += 8;
            }
            _ => break,
        }
    }
    let l4 = if first_fragment {
        transport(next, bytes.get(at..).unwrap_or(&[]))
    } else {
        L4::Other
    };
    Some(Ip {
        source: IpAddr::V6(Ipv6Addr::from(source)),
        destination: IpAddr::V6(Ipv6Addr::from(destination)),
        protocol: next,
        l4,
        fragment,
        later: !first_fragment,
    })
}

fn transport(protocol: u8, bytes: &[u8]) -> L4 {
    match protocol {
        6 => match (bytes.get(0..4), bytes.get(13)) {
            (Some(ports), Some(&flags)) => L4::Tcp {
                source: u16::from_be_bytes([ports[0], ports[1]]),
                destination: u16::from_be_bytes([ports[2], ports[3]]),
                syn: flags & 0x02 != 0,
                ack: flags & 0x10 != 0,
            },
            _ => L4::Other,
        },
        17 => match bytes.get(0..4) {
            Some(ports) => L4::Udp {
                source: u16::from_be_bytes([ports[0], ports[1]]),
                destination: u16::from_be_bytes([ports[2], ports[3]]),
            },
            None => L4::Other,
        },
        1 | 58 => match (bytes.first(), bytes.get(1)) {
            (Some(&kind), Some(&code)) => L4::Icmp { kind, code },
            _ => L4::Other,
        },
        _ => L4::Other,
    }
}

#[cfg(test)]
pub(crate) mod build {
    use super::*;

    pub(crate) const P: [u8; 6] = [2, 0, 0, 0, 0, 2];
    pub(crate) const W: [u8; 6] = [2, 0, 0, 0, 0, 1];

    pub(crate) fn ethernet(
        source: [u8; 6],
        destination: [u8; 6],
        ethertype: u16,
        payload: &[u8],
    ) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&destination);
        out.extend_from_slice(&source);
        out.extend_from_slice(&ethertype.to_be_bytes());
        out.extend_from_slice(payload);
        out
    }

    pub(crate) fn ip4(source: Ipv4Addr, destination: Ipv4Addr, protocol: u8, l4: &[u8]) -> Vec<u8> {
        let mut out = vec![0x45, 0, 0, 0, 0, 0, 0, 0, 64, protocol, 0, 0];
        out.extend_from_slice(&source.octets());
        out.extend_from_slice(&destination.octets());
        out.extend_from_slice(l4);
        out
    }

    pub(crate) fn ip6(source: Ipv6Addr, destination: Ipv6Addr, next: u8, l4: &[u8]) -> Vec<u8> {
        let mut out = vec![0x60, 0, 0, 0, 0, 0, next, 64];
        out.extend_from_slice(&source.octets());
        out.extend_from_slice(&destination.octets());
        out.extend_from_slice(l4);
        out
    }

    pub(crate) fn tcp(source: u16, destination: u16, flags: u8) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&source.to_be_bytes());
        out.extend_from_slice(&destination.to_be_bytes());
        out.extend_from_slice(&[0; 8]);
        out.push(0x50);
        out.push(flags);
        out.extend_from_slice(&[0; 6]);
        out
    }

    pub(crate) fn udp(source: u16, destination: u16) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&source.to_be_bytes());
        out.extend_from_slice(&destination.to_be_bytes());
        out.extend_from_slice(&[0, 8, 0, 0]);
        out
    }
}

#[cfg(test)]
mod tests {
    use super::build::*;
    use super::*;

    fn v4(text: &str) -> Ipv4Addr {
        text.parse().unwrap()
    }

    fn v6(text: &str) -> Ipv6Addr {
        text.parse().unwrap()
    }

    #[test]
    fn reads_a_tcp_syn() {
        let frame = ethernet(
            P,
            W,
            ETHERTYPE_IPV4,
            &ip4(
                v4("100.64.0.2"),
                v4("203.0.113.9"),
                6,
                &tcp(40000, 443, 0x02),
            ),
        );
        let parsed = parse(&frame).unwrap();
        assert_eq!(parsed.source_mac, P);
        let Body::Ip(ip) = parsed.body else {
            panic!("not ip")
        };
        assert_eq!(ip.destination, IpAddr::V4(v4("203.0.113.9")));
        assert_eq!(
            ip.l4,
            L4::Tcp {
                source: 40000,
                destination: 443,
                syn: true,
                ack: false
            }
        );
        assert!(!ip.fragment);
    }

    #[test]
    fn reads_udp_icmp_and_other_protocols() {
        let udp_frame = ethernet(
            P,
            W,
            ETHERTYPE_IPV4,
            &ip4(v4("1.1.1.1"), v4("1.1.1.2"), 17, &udp(5000, 53)),
        );
        assert!(matches!(
            parse(&udp_frame).unwrap().body,
            Body::Ip(Ip {
                l4: L4::Udp {
                    source: 5000,
                    destination: 53
                },
                ..
            })
        ));
        let icmp = ethernet(
            P,
            W,
            ETHERTYPE_IPV4,
            &ip4(v4("1.1.1.1"), v4("1.1.1.2"), 1, &[8, 0, 0, 0]),
        );
        assert!(matches!(
            parse(&icmp).unwrap().body,
            Body::Ip(Ip {
                l4: L4::Icmp { kind: 8, code: 0 },
                ..
            })
        ));
        let gre = ethernet(
            P,
            W,
            ETHERTYPE_IPV4,
            &ip4(v4("1.1.1.1"), v4("1.1.1.2"), 47, &[0; 8]),
        );
        assert!(matches!(
            parse(&gre).unwrap().body,
            Body::Ip(Ip {
                protocol: 47,
                l4: L4::Other,
                ..
            })
        ));
    }

    #[test]
    fn reads_ipv6_with_extension_headers() {
        let plain = ethernet(
            P,
            W,
            ETHERTYPE_IPV6,
            &ip6(v6("fd00::2"), v6("2001:db8::9"), 17, &udp(1, 2)),
        );
        assert!(matches!(
            parse(&plain).unwrap().body,
            Body::Ip(Ip {
                l4: L4::Udp {
                    source: 1,
                    destination: 2
                },
                ..
            })
        ));
        let mut hop = vec![17, 0, 0, 0, 0, 0, 0, 0];
        hop.extend_from_slice(&udp(7, 8));
        let wrapped = ethernet(
            P,
            W,
            ETHERTYPE_IPV6,
            &ip6(v6("fd00::2"), v6("2001:db8::9"), 0, &hop),
        );
        assert!(matches!(
            parse(&wrapped).unwrap().body,
            Body::Ip(Ip {
                l4: L4::Udp {
                    source: 7,
                    destination: 8
                },
                protocol: 17,
                ..
            })
        ));
        let mut fragment = vec![17, 0, 0, 8, 0, 0, 0, 1];
        fragment.extend_from_slice(&udp(7, 8));
        let later = ethernet(
            P,
            W,
            ETHERTYPE_IPV6,
            &ip6(v6("fd00::2"), v6("2001:db8::9"), 44, &fragment),
        );
        let Body::Ip(ip) = parse(&later).unwrap().body else {
            panic!()
        };
        assert!(ip.fragment);
        assert_eq!(ip.l4, L4::Other);
    }

    #[test]
    fn fragments_after_the_first_have_no_ports() {
        let mut header = ip4(v4("1.1.1.1"), v4("1.1.1.2"), 6, &tcp(1, 2, 2));
        header[6] = 0x00;
        header[7] = 0x10;
        let Body::Ip(ip) = parse(&ethernet(P, W, ETHERTYPE_IPV4, &header))
            .unwrap()
            .body
        else {
            panic!()
        };
        assert!(ip.fragment);
        assert_eq!(ip.l4, L4::Other);
    }

    #[test]
    fn vlan_tags_are_skipped() {
        let inner = ip4(v4("1.1.1.1"), v4("1.1.1.2"), 17, &udp(1, 2));
        let mut payload = vec![0, 5];
        payload.extend_from_slice(&ETHERTYPE_IPV4.to_be_bytes());
        payload.extend_from_slice(&inner);
        let frame = ethernet(P, W, 0x8100, &payload);
        assert!(matches!(parse(&frame).unwrap().body, Body::Ip(_)));
    }

    #[test]
    fn arp_and_unknown_ethertypes_are_named() {
        assert_eq!(
            parse(&ethernet(P, W, ETHERTYPE_ARP, &[0; 28]))
                .unwrap()
                .body,
            Body::Arp
        );
        assert_eq!(
            parse(&ethernet(P, W, 0x88b5, &[0; 10])).unwrap().body,
            Body::Other(0x88b5)
        );
    }

    #[test]
    fn short_and_wrong_packets_are_broken_not_panics() {
        assert!(parse(&[1, 2, 3]).is_none());
        assert_eq!(
            parse(&ethernet(P, W, ETHERTYPE_IPV4, &[0x45, 0, 0]))
                .unwrap()
                .body,
            Body::Broken
        );
        assert_eq!(
            parse(&ethernet(P, W, ETHERTYPE_IPV4, &[0x65; 40]))
                .unwrap()
                .body,
            Body::Broken
        );
        assert_eq!(
            parse(&ethernet(P, W, ETHERTYPE_IPV6, &[0x60; 20]))
                .unwrap()
                .body,
            Body::Broken
        );
        let mut short_header = ip4(v4("1.1.1.1"), v4("1.1.1.2"), 6, &[]);
        short_header[0] = 0x4f;
        assert_eq!(
            parse(&ethernet(P, W, ETHERTYPE_IPV4, &short_header))
                .unwrap()
                .body,
            Body::Broken
        );
        let truncated_tcp = ethernet(
            P,
            W,
            ETHERTYPE_IPV4,
            &ip4(v4("1.1.1.1"), v4("1.1.1.2"), 6, &[0, 1, 0]),
        );
        assert!(matches!(
            parse(&truncated_tcp).unwrap().body,
            Body::Ip(Ip { l4: L4::Other, .. })
        ));
    }

    mod property {
        use super::*;
        use proptest::prelude::*;

        proptest! {
            #[test]
            fn nothing_makes_the_parser_panic(bytes in proptest::collection::vec(any::<u8>(), 0..200), ethertype in prop_oneof![Just(0x0800u16), Just(0x86ddu16), Just(0x8100u16), any::<u16>()]) {
                let mut frame = ethernet(P, W, ethertype, &bytes);
                let _ = parse(&frame);
                frame.truncate(frame.len() / 2);
                let _ = parse(&frame);
            }
        }
    }
}
