use std::net::{Ipv4Addr, Ipv6Addr};

use serde::{Deserialize, Serialize};

use crate::ranges::{Family, Span, SpanSet};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct V4Plan {
    pub wall_inner: Ipv4Addr,
    pub program: Ipv4Addr,
    pub host_up: Ipv4Addr,
    pub wall_up: Ipv4Addr,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct V6Plan {
    pub wall_inner: Ipv6Addr,
    pub program: Ipv6Addr,
    pub host_up: Ipv6Addr,
    pub wall_up: Ipv6Addr,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Macs {
    pub program: [u8; 6],
    pub wall_inner: [u8; 6],
    pub wall_up: [u8; 6],
    pub host_up: [u8; 6],
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Plan {
    pub v4: V4Plan,
    pub v6: Option<V6Plan>,
    pub macs: Macs,
}

const POOLS: [(u32, u8); 4] = [
    (0x6440_0000, 10),
    (0xc612_0000, 15),
    (0xac10_0000, 12),
    (0x0a00_0000, 8),
];
const SLOT: u32 = 8;
const TRIES: u32 = 4096;

/// Picks addresses for the two links that no scope range and no route of the host uses.
pub fn plan(
    seed: u64,
    avoid: &SpanSet,
    want_v6: bool,
    random: &mut dyn FnMut() -> u64,
) -> Result<Plan, String> {
    let v4 = plan_v4(seed, avoid)?;
    let v6 = if want_v6 {
        Some(plan_v6(avoid, random)?)
    } else {
        None
    };
    let macs = macs(random);
    Ok(Plan { v4, v6, macs })
}

fn plan_v4(seed: u64, avoid: &SpanSet) -> Result<V4Plan, String> {
    for (base, prefix) in POOLS {
        let size = 1u64 << (32 - prefix);
        let slots = u32::try_from(size / u64::from(SLOT)).unwrap_or(1);
        let start = u32::try_from(seed % u64::from(slots)).unwrap_or(0);
        for step in 0..TRIES.min(slots) {
            let slot = (start + step) % slots;
            let first = base + slot * SLOT;
            let span = Span {
                family: Family::V4,
                lo: u128::from(first),
                hi: u128::from(first + SLOT - 1),
            };
            if avoid.overlaps(&span) {
                continue;
            }
            return Ok(V4Plan {
                wall_inner: Ipv4Addr::from(first + 1),
                program: Ipv4Addr::from(first + 2),
                host_up: Ipv4Addr::from(first + 5),
                wall_up: Ipv4Addr::from(first + 6),
            });
        }
    }
    Err("no free IPv4 addresses for the two links of the wall".to_owned())
}

fn plan_v6(avoid: &SpanSet, random: &mut dyn FnMut() -> u64) -> Result<V6Plan, String> {
    for _ in 0..16 {
        let bits = u128::from(random()) & 0xff_ffff_ffff;
        let prefix: u128 = (0xfd00_0000_0000_0000_0000_0000_0000_0000u128) | (bits << 80);
        let span = Span {
            family: Family::V6,
            lo: prefix,
            hi: prefix | ((1u128 << 80) - 1),
        };
        if avoid.overlaps(&span) {
            continue;
        }
        let inner = prefix | (1u128 << 64);
        let up = prefix | (2u128 << 64);
        return Ok(V6Plan {
            wall_inner: Ipv6Addr::from(inner | 1),
            program: Ipv6Addr::from(inner | 2),
            host_up: Ipv6Addr::from(up | 1),
            wall_up: Ipv6Addr::from(up | 2),
        });
    }
    Err("no free IPv6 addresses for the two links of the wall".to_owned())
}

fn macs(random: &mut dyn FnMut() -> u64) -> Macs {
    let base = random();
    let make = |index: u8| -> [u8; 6] {
        let bytes = base.to_be_bytes();
        [0x02, 0x5c, bytes[0], bytes[1], bytes[2], index]
    };
    Macs {
        program: make(1),
        wall_inner: make(2),
        wall_up: make(3),
        host_up: make(4),
    }
}

#[must_use]
pub fn mac_text(mac: [u8; 6]) -> String {
    mac.iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<Vec<_>>()
        .join(":")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn counter() -> impl FnMut() -> u64 {
        let mut state = 0x1234_5678_9abc_def0_u64;
        move || {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            state >> 8
        }
    }

    #[test]
    fn links_come_from_the_shared_address_space() {
        let plan = plan(7, &SpanSet::new(), false, &mut counter()).unwrap();
        assert_eq!(plan.v4.wall_inner.octets()[0], 100);
        assert_eq!(
            u32::from(plan.v4.program) - u32::from(plan.v4.wall_inner),
            1
        );
        assert_eq!(u32::from(plan.v4.wall_up) - u32::from(plan.v4.host_up), 1);
        assert!(plan.v6.is_none());
    }

    #[test]
    fn a_scope_that_holds_the_pool_moves_the_links() {
        let mut avoid = SpanSet::new();
        avoid.add(Span::from_prefix("100.64.0.0".parse().unwrap(), 10).unwrap());
        let plan = plan(7, &avoid, false, &mut counter()).unwrap();
        assert_eq!(plan.v4.wall_inner.octets()[..2], [198, 18]);
    }

    #[test]
    fn a_single_address_in_the_way_moves_the_slot() {
        let first = plan(0, &SpanSet::new(), false, &mut counter()).unwrap();
        let mut avoid = SpanSet::new();
        avoid.add(Span::single(first.v4.program.into()));
        let second = plan(0, &avoid, false, &mut counter()).unwrap();
        assert_ne!(first.v4, second.v4);
        let taken = [
            second.v4.wall_inner,
            second.v4.program,
            second.v4.host_up,
            second.v4.wall_up,
        ];
        assert!(!taken.contains(&first.v4.program));
    }

    #[test]
    fn everything_taken_is_an_error() {
        let mut avoid = SpanSet::new();
        avoid.add(Span {
            family: Family::V4,
            lo: 0,
            hi: u128::from(u32::MAX),
        });
        assert!(plan(0, &avoid, false, &mut counter()).is_err());
    }

    #[test]
    fn ipv6_links_are_unique_local_and_avoid_the_scope() {
        let plan = plan(1, &SpanSet::new(), true, &mut counter()).unwrap();
        let v6 = plan.v6.unwrap();
        assert_eq!(v6.wall_inner.octets()[0], 0xfd);
        assert_ne!(v6.wall_inner, v6.program);
        let mut avoid = SpanSet::new();
        avoid.add(Span::from_prefix("fd00::".parse().unwrap(), 8).unwrap());
        assert!(super::plan(1, &avoid, true, &mut counter()).is_err());
    }

    #[test]
    fn macs_are_local_unicast_and_differ() {
        let macs = plan(1, &SpanSet::new(), false, &mut counter())
            .unwrap()
            .macs;
        let all = [macs.program, macs.wall_inner, macs.wall_up, macs.host_up];
        for mac in all {
            assert_eq!(mac[0] & 0x03, 0x02);
        }
        for (index, mac) in all.iter().enumerate() {
            assert!(!all[index + 1..].contains(mac));
        }
        assert_eq!(mac_text([2, 0x5c, 0xab, 1, 2, 3]), "02:5c:ab:01:02:03");
    }
}
