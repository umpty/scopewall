use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use serde::{Deserialize, Serialize};

use crate::packet::{self, Body, Frame, Ip, L4};
use crate::ranges::SpanSet;

const MAX_KEYS: usize = 262_144;
const MAX_GROUPS: usize = 20_000;
const MAX_VIOLATIONS: usize = 100;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Proto {
    Tcp,
    Udp,
    Icmp,
    Icmp6,
    Other(u8),
    Ethertype(u16),
}

impl Proto {
    #[must_use]
    pub fn name(self) -> String {
        match self {
            Proto::Tcp => "tcp".to_owned(),
            Proto::Udp => "udp".to_owned(),
            Proto::Icmp => "icmp".to_owned(),
            Proto::Icmp6 => "icmp6".to_owned(),
            Proto::Other(number) => format!("proto {number}"),
            Proto::Ethertype(number) => format!("ethertype 0x{number:04x}"),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Target {
    pub proto: Proto,
    pub destination: Option<IpAddr>,
    pub port: Option<u16>,
}

impl Target {
    #[must_use]
    pub fn describe(&self) -> String {
        match (self.destination, self.port) {
            (Some(IpAddr::V6(address)), Some(port)) => format!("[{address}]:{port}"),
            (Some(address), Some(port)) => format!("{address}:{port}"),
            (Some(address), None) => format!("{address} ({})", self.proto.name()),
            (None, _) => self.proto.name(),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Verdict {
    Allowed,
    Refused,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Event {
    Connection { target: Target, verdict: Verdict },
    Violation { target: Target },
    Unexpected { what: String },
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Counts {
    pub from_program: u64,
    pub infra_from_program: u64,
    pub to_resolver: u64,
    pub unreadable_from_program: u64,
    pub left_the_wall: u64,
    pub answers_from_host: u64,
    pub unexpected_on_uplink: u64,
    pub violations: u64,
    pub allowed: u64,
    pub refused: u64,
    pub approximate: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Addresses {
    pub program_v4: Ipv4Addr,
    pub program_v6: Option<Ipv6Addr>,
    pub resolvers: Vec<IpAddr>,
}

/// Looks at every frame on both sides of the wall and decides what each one is.
pub struct Observer {
    allowed: SpanSet,
    addresses: Addresses,
    counts: Counts,
    seen: HashSet<(Target, u16)>,
    groups: BTreeMap<(Target, Verdict), u64>,
    other_groups: u64,
    violations: Vec<Target>,
}

impl Observer {
    #[must_use]
    pub fn new(allowed: SpanSet, addresses: Addresses) -> Observer {
        Observer {
            allowed,
            addresses,
            counts: Counts::default(),
            seen: HashSet::new(),
            groups: BTreeMap::new(),
            other_groups: 0,
            violations: Vec::new(),
        }
    }

    /// Forgets the connections of the probes that the wall sends itself before the program starts. The frames stay counted:
    /// the kernel counts them from the first one on, and the two have to agree at the end.
    pub fn forget_connections(&mut self) {
        self.counts.allowed = 0;
        self.counts.refused = 0;
        self.counts.approximate = false;
        self.seen.clear();
        self.groups.clear();
        self.other_groups = 0;
    }

    #[must_use]
    pub fn counts(&self) -> Counts {
        self.counts
    }

    #[must_use]
    pub fn groups(&self) -> &BTreeMap<(Target, Verdict), u64> {
        &self.groups
    }

    #[must_use]
    pub fn other_groups(&self) -> u64 {
        self.other_groups
    }

    #[must_use]
    pub fn violations(&self) -> &[Target] {
        &self.violations
    }

    /// The pieces of a split packet after the first are read from memory that the wall goes on to rewrite while they wait to be
    /// read, so their source is not trusted: they belong to the packet that was judged by its first piece and by its destination.
    fn is_the_programs(&self, ip: &Ip) -> bool {
        ip.later || self.is_program_address(ip.source)
    }

    fn is_program_address(&self, address: IpAddr) -> bool {
        match address {
            IpAddr::V4(v4) => v4 == self.addresses.program_v4,
            IpAddr::V6(v6) => self.addresses.program_v6 == Some(v6),
        }
    }

    /// A frame that arrived at the wall from the program, as the kernel reports it: received on the inner link.
    pub fn watch_program(&mut self, bytes: &[u8]) -> Option<Event> {
        self.counts.from_program += 1;
        let Some(frame) = packet::parse(bytes) else {
            self.counts.unreadable_from_program += 1;
            return None;
        };
        match frame.body {
            Body::Arp => {
                self.counts.infra_from_program += 1;
                None
            }
            Body::Broken => {
                self.counts.unreadable_from_program += 1;
                None
            }
            Body::Other(ethertype) => {
                let target = Target {
                    proto: Proto::Ethertype(ethertype),
                    destination: None,
                    port: None,
                };
                self.connection(target, 0, Verdict::Refused)
            }
            Body::Ip(ip) => {
                if is_neighbour_chatter(&ip) {
                    self.counts.infra_from_program += 1;
                    return None;
                }
                let (target, key) = describe(&ip);
                if self.addresses.resolvers.contains(&ip.destination)
                    && matches!(
                        ip.l4,
                        L4::Udp {
                            destination: 53,
                            ..
                        } | L4::Tcp {
                            destination: 53,
                            ..
                        }
                    )
                    && self.is_the_programs(&ip)
                {
                    self.counts.to_resolver += 1;
                    return None;
                }
                let verdict = if self.allowed.contains(ip.destination) && self.is_the_programs(&ip)
                {
                    Verdict::Allowed
                } else {
                    Verdict::Refused
                };
                match key {
                    Some(key) => self.connection(target, key, verdict),
                    None => Some(self.packet_connection(target, verdict)),
                }
            }
        }
    }

    fn connection(&mut self, target: Target, key: u16, verdict: Verdict) -> Option<Event> {
        if self.seen.len() >= MAX_KEYS {
            self.counts.approximate = true;
            return Some(self.packet_connection(target, verdict));
        }
        if !self.seen.insert((target, key)) {
            return None;
        }
        Some(self.packet_connection(target, verdict))
    }

    fn packet_connection(&mut self, target: Target, verdict: Verdict) -> Event {
        match verdict {
            Verdict::Allowed => self.counts.allowed += 1,
            Verdict::Refused => self.counts.refused += 1,
        }
        if self.groups.len() < MAX_GROUPS || self.groups.contains_key(&(target, verdict)) {
            *self.groups.entry((target, verdict)).or_insert(0) += 1;
        } else {
            self.other_groups += 1;
        }
        Event::Connection { target, verdict }
    }

    /// A frame that the wall sent out on the side of the host, as the kernel reports it: sent on the uplink.
    pub fn watch_uplink(&mut self, bytes: &[u8]) -> Option<Event> {
        let Some(frame) = packet::parse(bytes) else {
            return Some(self.unexpected("a frame that cannot be read"));
        };
        self.leaving(&frame)
    }

    /// A frame that came back from the host on the uplink. It is an answer only when it comes from an address on the list:
    /// the machine itself announces its names on a new link, and its firewall sends refusals of its own.
    pub fn watch_downlink(&mut self, bytes: &[u8]) {
        if let Some(frame) = packet::parse(bytes)
            && let Body::Ip(ip) = frame.body
            && self.allowed.contains(ip.source)
        {
            self.counts.answers_from_host += 1;
        }
    }

    fn leaving(&mut self, frame: &Frame) -> Option<Event> {
        match frame.body {
            Body::Ip(ip) if self.is_the_programs(&ip) => {
                self.counts.left_the_wall += 1;
                if self.allowed.contains(ip.destination) {
                    return None;
                }
                self.counts.violations += 1;
                let (target, _) = describe(&ip);
                if self.violations.len() < MAX_VIOLATIONS {
                    self.violations.push(target);
                }
                Some(Event::Violation { target })
            }
            Body::Ip(ip) => Some(self.unexpected(&format!(
                "a packet from {} that is not the program's",
                ip.source
            ))),
            Body::Arp => Some(self.unexpected("an ARP frame")),
            Body::Other(ethertype) => {
                Some(self.unexpected(&format!("a frame of type 0x{ethertype:04x}")))
            }
            Body::Broken => Some(self.unexpected("a frame that cannot be read")),
        }
    }

    fn unexpected(&mut self, what: &str) -> Event {
        self.counts.unexpected_on_uplink += 1;
        Event::Unexpected {
            what: format!("{what} on the uplink"),
        }
    }
}

fn is_neighbour_chatter(ip: &Ip) -> bool {
    let IpAddr::V6(destination) = ip.destination else {
        return false;
    };
    let local = destination.segments()[0] & 0xffc0 == 0xfe80 || destination.octets()[0] == 0xff;
    local
        && ip.protocol == 58
        && matches!(
            ip.l4,
            L4::Icmp {
                kind: 130..=137 | 143,
                ..
            }
        )
}

fn describe(ip: &Ip) -> (Target, Option<u16>) {
    let destination = Some(ip.destination);
    match ip.l4 {
        L4::Tcp {
            source,
            destination: port,
            ..
        } => (
            Target {
                proto: Proto::Tcp,
                destination,
                port: Some(port),
            },
            Some(source),
        ),
        L4::Udp {
            source,
            destination: port,
        } => (
            Target {
                proto: Proto::Udp,
                destination,
                port: Some(port),
            },
            Some(source),
        ),
        L4::Icmp { .. } => {
            let proto = if ip.protocol == 58 {
                Proto::Icmp6
            } else {
                Proto::Icmp
            };
            (
                Target {
                    proto,
                    destination,
                    port: None,
                },
                None,
            )
        }
        L4::Other => {
            let proto = match ip.protocol {
                6 => Proto::Tcp,
                17 => Proto::Udp,
                1 => Proto::Icmp,
                58 => Proto::Icmp6,
                other => Proto::Other(other),
            };
            (
                Target {
                    proto,
                    destination,
                    port: None,
                },
                None,
            )
        }
    }
}

/// The count of every refused target, largest first, for the line a person reads.
#[must_use]
pub fn refused_by_target(groups: &BTreeMap<(Target, Verdict), u64>) -> Vec<(Target, u64)> {
    let mut merged: HashMap<Target, u64> = HashMap::new();
    for ((target, verdict), count) in groups {
        if *verdict == Verdict::Refused {
            *merged.entry(*target).or_insert(0) += count;
        }
    }
    let mut list: Vec<(Target, u64)> = merged.into_iter().collect();
    list.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
    list
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::packet::build::{P, W, ethernet, ip4, ip6, tcp, udp};
    use crate::ranges::Span;

    const UP: [u8; 6] = [2, 0, 0, 0, 0, 9];

    fn observer() -> Observer {
        let mut allowed = SpanSet::new();
        allowed.add(Span::from_prefix("10.20.0.0".parse().unwrap(), 16).unwrap());
        allowed.add(Span::from_prefix("2001:db8::".parse().unwrap(), 32).unwrap());
        Observer::new(
            allowed,
            Addresses {
                program_v4: "100.64.0.2".parse().unwrap(),
                program_v6: Some("fd00::2".parse().unwrap()),
                resolvers: vec!["100.64.0.1".parse().unwrap(), "fd00::1".parse().unwrap()],
            },
        )
    }

    fn v4(text: &str) -> Ipv4Addr {
        text.parse().unwrap()
    }

    fn syn(source_port: u16, destination: &str, port: u16) -> Vec<u8> {
        ethernet(
            P,
            W,
            0x0800,
            &ip4(
                v4("100.64.0.2"),
                v4(destination),
                6,
                &tcp(source_port, port, 0x02),
            ),
        )
    }

    #[test]
    fn allowed_and_refused_are_told_apart() {
        let mut observer = observer();
        assert!(matches!(
            observer.watch_program(&syn(1000, "10.20.0.5", 80)),
            Some(Event::Connection {
                verdict: Verdict::Allowed,
                ..
            })
        ));
        assert!(matches!(
            observer.watch_program(&syn(1000, "203.0.113.9", 443)),
            Some(Event::Connection {
                verdict: Verdict::Refused,
                ..
            })
        ));
        let counts = observer.counts();
        assert_eq!((counts.allowed, counts.refused), (1, 1));
    }

    #[test]
    fn a_retransmitted_syn_is_the_same_connection() {
        let mut observer = observer();
        assert!(
            observer
                .watch_program(&syn(1000, "203.0.113.9", 443))
                .is_some()
        );
        assert!(
            observer
                .watch_program(&syn(1000, "203.0.113.9", 443))
                .is_none()
        );
        assert!(
            observer
                .watch_program(&syn(1001, "203.0.113.9", 443))
                .is_some()
        );
        let refused = refused_by_target(observer.groups());
        assert_eq!(refused.len(), 1);
        assert_eq!(refused[0].1, 2);
        assert_eq!(refused[0].0.describe(), "203.0.113.9:443");
    }

    #[test]
    fn a_source_address_that_is_not_the_programs_is_refused_even_to_an_allowed_host() {
        let mut observer = observer();
        let frame = ethernet(
            P,
            W,
            0x0800,
            &ip4(v4("10.20.0.99"), v4("10.20.0.5"), 17, &udp(5, 6)),
        );
        assert!(matches!(
            observer.watch_program(&frame),
            Some(Event::Connection {
                verdict: Verdict::Refused,
                ..
            })
        ));
    }

    #[test]
    fn every_icmp_packet_counts() {
        let mut observer = observer();
        let ping = ethernet(
            P,
            W,
            0x0800,
            &ip4(
                v4("100.64.0.2"),
                v4("203.0.113.9"),
                1,
                &[8, 0, 0, 0, 0, 1, 0, 1],
            ),
        );
        assert!(observer.watch_program(&ping).is_some());
        assert!(observer.watch_program(&ping).is_some());
        assert_eq!(observer.counts().refused, 2);
    }

    #[test]
    fn neighbour_discovery_is_not_a_connection() {
        let mut observer = observer();
        let solicitation = ethernet(
            P,
            W,
            0x86dd,
            &ip6(
                "fd00::2".parse().unwrap(),
                "ff02::1:ff00:1".parse().unwrap(),
                58,
                &[135, 0, 0, 0],
            ),
        );
        assert!(observer.watch_program(&solicitation).is_none());
        let echo_to_multicast = ethernet(
            P,
            W,
            0x86dd,
            &ip6(
                "fd00::2".parse().unwrap(),
                "ff02::1".parse().unwrap(),
                58,
                &[128, 0, 0, 0],
            ),
        );
        assert!(observer.watch_program(&echo_to_multicast).is_some());
        assert_eq!(observer.counts().infra_from_program, 1);
    }

    #[test]
    fn questions_to_the_resolver_of_the_wall_are_not_connections_but_other_things_to_the_wall_are()
    {
        let mut observer = observer();
        let question = ethernet(
            P,
            W,
            0x0800,
            &ip4(v4("100.64.0.2"), v4("100.64.0.1"), 17, &udp(4000, 53)),
        );
        assert!(observer.watch_program(&question).is_none());
        assert_eq!(observer.counts().to_resolver, 1);
        assert_eq!(observer.counts().refused, 0);
        let other_port = ethernet(
            P,
            W,
            0x0800,
            &ip4(v4("100.64.0.2"), v4("100.64.0.1"), 17, &udp(4000, 54)),
        );
        assert!(matches!(
            observer.watch_program(&other_port),
            Some(Event::Connection {
                verdict: Verdict::Refused,
                ..
            })
        ));
        let spoofed = ethernet(
            P,
            W,
            0x0800,
            &ip4(v4("10.20.0.9"), v4("100.64.0.1"), 17, &udp(4000, 53)),
        );
        assert!(matches!(
            observer.watch_program(&spoofed),
            Some(Event::Connection {
                verdict: Verdict::Refused,
                ..
            })
        ));
    }

    #[test]
    fn a_frame_with_a_forged_hardware_address_is_still_the_programs() {
        let mut observer = observer();
        let forged = ethernet(
            [9; 6],
            W,
            0x0800,
            &ip4(v4("100.64.0.2"), v4("203.0.113.9"), 6, &tcp(1, 80, 2)),
        );
        assert!(matches!(
            observer.watch_program(&forged),
            Some(Event::Connection {
                verdict: Verdict::Refused,
                ..
            })
        ));
        let as_the_wall = ethernet(
            W,
            W,
            0x0800,
            &ip4(v4("100.64.0.2"), v4("203.0.113.9"), 6, &tcp(2, 80, 2)),
        );
        assert!(matches!(
            observer.watch_program(&as_the_wall),
            Some(Event::Connection {
                verdict: Verdict::Refused,
                ..
            })
        ));
        assert_eq!(observer.counts().from_program, 2);
    }

    #[test]
    fn later_pieces_of_a_split_packet_are_judged_by_their_destination_only() {
        let mut observer = observer();
        let mut piece = ethernet(
            P,
            W,
            0x0800,
            &ip4(v4("10.20.0.99"), v4("10.20.0.5"), 1, &[0; 40]),
        );
        piece[14 + 6] = 0x00;
        piece[14 + 7] = 0xb9;
        assert!(matches!(
            observer.watch_program(&piece),
            Some(Event::Connection {
                verdict: Verdict::Allowed,
                ..
            })
        ));
        assert!(observer.watch_uplink(&piece).is_none());
        assert_eq!(observer.counts().left_the_wall, 1);
        let mut elsewhere = ethernet(
            P,
            W,
            0x0800,
            &ip4(v4("10.20.0.99"), v4("203.0.113.9"), 1, &[0; 40]),
        );
        elsewhere[14 + 6] = 0x00;
        elsewhere[14 + 7] = 0xb9;
        assert!(matches!(
            observer.watch_uplink(&elsewhere),
            Some(Event::Violation { .. })
        ));
        let first = ethernet(
            P,
            W,
            0x0800,
            &ip4(v4("10.20.0.99"), v4("10.20.0.5"), 1, &[0; 40]),
        );
        assert!(matches!(
            observer.watch_program(&first),
            Some(Event::Connection {
                verdict: Verdict::Refused,
                ..
            })
        ));
    }

    #[test]
    fn only_packets_from_addresses_on_the_list_count_as_answers() {
        let mut observer = observer();
        let from = |source: &str| {
            ethernet(
                W,
                P,
                0x0800,
                &ip4(v4(source), v4("100.64.0.2"), 1, &[3, 10, 0, 0, 0, 0, 0, 0]),
            )
        };
        observer.watch_downlink(&from("100.64.9.1"));
        observer.watch_downlink(&from("203.0.113.9"));
        assert_eq!(observer.counts().answers_from_host, 0);
        observer.watch_downlink(&from("10.20.0.5"));
        assert_eq!(observer.counts().answers_from_host, 1);
    }

    #[test]
    fn unknown_ethertypes_are_refused_connections() {
        let mut observer = observer();
        let frame = ethernet(P, W, 0x88b5, &[0; 20]);
        let Some(Event::Connection { target, verdict }) = observer.watch_program(&frame) else {
            panic!()
        };
        assert_eq!(verdict, Verdict::Refused);
        assert_eq!(target.describe(), "ethertype 0x88b5");
    }

    #[test]
    fn a_packet_to_an_allowed_host_that_leaves_is_fine() {
        let mut observer = observer();
        let out = ethernet(
            UP,
            [2; 6],
            0x0800,
            &ip4(v4("100.64.0.2"), v4("10.20.0.5"), 6, &tcp(1, 80, 2)),
        );
        assert!(observer.watch_uplink(&out).is_none());
        assert_eq!(observer.counts().left_the_wall, 1);
        assert_eq!(observer.counts().violations, 0);
    }

    #[test]
    fn a_packet_to_a_refused_host_that_leaves_is_a_violation() {
        let mut observer = observer();
        let out = ethernet(
            UP,
            [2; 6],
            0x0800,
            &ip4(v4("100.64.0.2"), v4("203.0.113.9"), 6, &tcp(1, 80, 2)),
        );
        let Some(Event::Violation { target }) = observer.watch_uplink(&out) else {
            panic!()
        };
        assert_eq!(target.describe(), "203.0.113.9:80");
        assert_eq!(observer.counts().violations, 1);
        assert_eq!(observer.violations().len(), 1);
    }

    #[test]
    fn the_other_address_family_is_judged_on_its_own() {
        let mut observer = observer();
        let allowed = ethernet(
            UP,
            [2; 6],
            0x86dd,
            &ip6(
                "fd00::2".parse().unwrap(),
                "2001:db8::5".parse().unwrap(),
                6,
                &tcp(1, 80, 2),
            ),
        );
        assert!(observer.watch_uplink(&allowed).is_none());
        let outside = ethernet(
            UP,
            [2; 6],
            0x86dd,
            &ip6(
                "fd00::2".parse().unwrap(),
                "2001:4860::1".parse().unwrap(),
                6,
                &tcp(1, 80, 2),
            ),
        );
        assert!(matches!(
            observer.watch_uplink(&outside),
            Some(Event::Violation { .. })
        ));
    }

    #[test]
    fn anything_else_on_the_uplink_is_unexpected() {
        let mut observer = observer();
        let arp = ethernet(UP, [0xff; 6], 0x0806, &[0; 28]);
        assert!(matches!(
            observer.watch_uplink(&arp),
            Some(Event::Unexpected { .. })
        ));
        let foreign = ethernet(
            UP,
            [2; 6],
            0x0800,
            &ip4(v4("100.64.0.1"), v4("10.20.0.5"), 17, &udp(1, 2)),
        );
        assert!(matches!(
            observer.watch_uplink(&foreign),
            Some(Event::Unexpected { .. })
        ));
        assert_eq!(observer.counts().unexpected_on_uplink, 2);
    }

    #[test]
    fn memory_is_bounded() {
        let mut observer = observer();
        for index in 0..(MAX_KEYS + 10) {
            let port = u16::try_from(index % 60000).unwrap();
            let destination =
                Ipv4Addr::from(0xcb00_7100_u32 + u32::try_from(index / 60000).unwrap());
            let frame = ethernet(
                P,
                W,
                0x0800,
                &ip4(v4("100.64.0.2"), destination, 6, &tcp(port, 1, 2)),
            );
            let _ = observer.watch_program(&frame);
        }
        assert!(observer.counts().approximate);
        assert!(observer.groups().len() <= MAX_GROUPS);
    }
}
