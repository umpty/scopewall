use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Family {
    V4,
    V6,
}

impl Family {
    #[must_use]
    pub fn bits(self) -> u8 {
        match self {
            Family::V4 => 32,
            Family::V6 => 128,
        }
    }

    #[must_use]
    pub fn max(self) -> u128 {
        match self {
            Family::V4 => u128::from(u32::MAX),
            Family::V6 => u128::MAX,
        }
    }
}

#[must_use]
pub fn canonical(address: IpAddr) -> IpAddr {
    match address {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
        IpAddr::V4(_) => address,
    }
}

#[must_use]
pub fn value_of(address: IpAddr) -> (Family, u128) {
    match address {
        IpAddr::V4(v4) => (Family::V4, u128::from(u32::from(v4))),
        IpAddr::V6(v6) => (Family::V6, u128::from(v6)),
    }
}

#[must_use]
pub fn address_of(family: Family, value: u128) -> IpAddr {
    match family {
        Family::V4 => IpAddr::V4(Ipv4Addr::from(
            u32::try_from(value & u128::from(u32::MAX)).unwrap_or(0),
        )),
        Family::V6 => IpAddr::V6(Ipv6Addr::from(value)),
    }
}

/// An inclusive run of addresses of one family.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Span {
    pub family: Family,
    pub lo: u128,
    pub hi: u128,
}

impl Span {
    #[must_use]
    pub fn single(address: IpAddr) -> Span {
        let (family, value) = value_of(canonical(address));
        Span {
            family,
            lo: value,
            hi: value,
        }
    }

    /// The network of a prefix. Fails when host bits are set or the prefix is too long.
    pub fn from_prefix(address: IpAddr, prefix: u8) -> Result<Span, PrefixError> {
        let (family, value) = value_of(address);
        if prefix > family.bits() {
            return Err(PrefixError::TooLong);
        }
        let host_bits = u32::from(family.bits() - prefix);
        let mask = host_mask(host_bits);
        if value & mask != 0 {
            return Err(PrefixError::HostBits {
                network: address_of(family, value & !mask & family.max()),
            });
        }
        Ok(Span {
            family,
            lo: value,
            hi: value | mask,
        })
    }

    #[must_use]
    pub fn contains(&self, address: IpAddr) -> bool {
        let (family, value) = value_of(canonical(address));
        family == self.family && value >= self.lo && value <= self.hi
    }

    #[must_use]
    pub fn overlaps(&self, other: &Span) -> bool {
        self.family == other.family && self.lo <= other.hi && other.lo <= self.hi
    }

    #[must_use]
    pub fn first(&self) -> IpAddr {
        address_of(self.family, self.lo)
    }

    #[must_use]
    pub fn last(&self) -> IpAddr {
        address_of(self.family, self.hi)
    }

    /// The shortest list of prefixes that covers exactly this span.
    #[must_use]
    pub fn prefixes(&self) -> Vec<(IpAddr, u8)> {
        let mut out = Vec::new();
        let bits = u32::from(self.family.bits());
        let mut lo = self.lo;
        loop {
            let align = if lo == 0 {
                bits
            } else {
                lo.trailing_zeros().min(bits)
            };
            let remaining = self.hi - lo;
            let fit = if remaining == u128::MAX {
                128
            } else {
                127 - (remaining + 1).leading_zeros().min(127)
            };
            let host = align.min(fit);
            out.push((
                address_of(self.family, lo),
                u8::try_from(bits - host).unwrap_or(0),
            ));
            let size_minus_one = host_mask(host);
            let last = lo + size_minus_one;
            if last >= self.hi {
                break;
            }
            lo = last + 1;
        }
        out
    }
}

fn host_mask(host_bits: u32) -> u128 {
    if host_bits >= 128 {
        u128::MAX
    } else {
        (1u128 << host_bits) - 1
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum PrefixError {
    TooLong,
    HostBits { network: IpAddr },
}

/// Sorted, merged spans of both families.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SpanSet {
    v4: Vec<(u128, u128)>,
    v6: Vec<(u128, u128)>,
}

impl SpanSet {
    #[must_use]
    pub fn new() -> SpanSet {
        SpanSet::default()
    }

    fn list(&self, family: Family) -> &Vec<(u128, u128)> {
        match family {
            Family::V4 => &self.v4,
            Family::V6 => &self.v6,
        }
    }

    fn list_mut(&mut self, family: Family) -> &mut Vec<(u128, u128)> {
        match family {
            Family::V4 => &mut self.v4,
            Family::V6 => &mut self.v6,
        }
    }

    pub fn add(&mut self, span: Span) {
        let list = self.list_mut(span.family);
        list.push((span.lo, span.hi));
        list.sort_unstable();
        let mut merged: Vec<(u128, u128)> = Vec::with_capacity(list.len());
        for &(lo, hi) in list.iter() {
            match merged.last_mut() {
                Some(previous) if lo <= previous.1.saturating_add(1) => {
                    previous.1 = previous.1.max(hi);
                }
                _ => merged.push((lo, hi)),
            }
        }
        *list = merged;
    }

    pub fn subtract(&mut self, span: Span) {
        let list = self.list_mut(span.family);
        let mut out = Vec::with_capacity(list.len() + 1);
        for &(lo, hi) in list.iter() {
            if span.hi < lo || span.lo > hi {
                out.push((lo, hi));
                continue;
            }
            if lo < span.lo {
                out.push((lo, span.lo - 1));
            }
            if hi > span.hi {
                out.push((span.hi + 1, hi));
            }
        }
        *list = out;
    }

    #[must_use]
    pub fn contains(&self, address: IpAddr) -> bool {
        let (family, value) = value_of(canonical(address));
        let list = self.list(family);
        let index = list.partition_point(|&(lo, _)| lo <= value);
        index > 0 && list.get(index - 1).is_some_and(|&(_, hi)| value <= hi)
    }

    #[must_use]
    pub fn overlaps(&self, span: &Span) -> bool {
        self.list(span.family)
            .iter()
            .any(|&(lo, hi)| lo <= span.hi && span.lo <= hi)
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.v4.is_empty() && self.v6.is_empty()
    }

    #[must_use]
    pub fn has_family(&self, family: Family) -> bool {
        !self.list(family).is_empty()
    }

    #[must_use]
    pub fn spans(&self, family: Family) -> Vec<Span> {
        self.list(family)
            .iter()
            .map(|&(lo, hi)| Span { family, lo, hi })
            .collect()
    }

    #[must_use]
    pub fn all_spans(&self) -> Vec<Span> {
        let mut out = self.spans(Family::V4);
        out.extend(self.spans(Family::V6));
        out
    }

    #[must_use]
    pub fn prefix_count(&self, family: Family) -> usize {
        self.spans(family)
            .iter()
            .map(|span| span.prefixes().len())
            .sum()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    fn net(text: &str) -> Span {
        let (address, prefix) = text.split_once('/').unwrap();
        Span::from_prefix(ip(address), prefix.parse().unwrap()).unwrap()
    }

    #[test]
    fn prefix_with_host_bits_is_refused_with_the_network() {
        let error = Span::from_prefix(ip("10.20.0.5"), 16).unwrap_err();
        assert_eq!(
            error,
            PrefixError::HostBits {
                network: ip("10.20.0.0")
            }
        );
        assert_eq!(
            Span::from_prefix(ip("10.0.0.0"), 33),
            Err(PrefixError::TooLong)
        );
    }

    #[test]
    fn prefix_zero_covers_everything() {
        let span = Span::from_prefix(ip("0.0.0.0"), 0).unwrap();
        assert_eq!((span.lo, span.hi), (0, u128::from(u32::MAX)));
        let span = Span::from_prefix(ip("::"), 0).unwrap();
        assert_eq!((span.lo, span.hi), (0, u128::MAX));
        assert_eq!(span.prefixes(), vec![(ip("::"), 0)]);
    }

    #[test]
    fn deny_cuts_a_hole_and_keeps_both_sides() {
        let mut set = SpanSet::new();
        set.add(net("10.20.0.0/16"));
        set.subtract(Span::single(ip("10.20.0.7")));
        assert!(set.contains(ip("10.20.0.6")));
        assert!(!set.contains(ip("10.20.0.7")));
        assert!(set.contains(ip("10.20.0.8")));
        assert!(!set.contains(ip("10.21.0.0")));
        assert_eq!(set.spans(Family::V4).len(), 2);
    }

    #[test]
    fn adjacent_spans_merge() {
        let mut set = SpanSet::new();
        set.add(net("10.0.0.0/25"));
        set.add(net("10.0.0.128/25"));
        assert_eq!(set.spans(Family::V4).len(), 1);
        assert_eq!(
            set.spans(Family::V4)[0].prefixes(),
            vec![(ip("10.0.0.0"), 24)]
        );
    }

    #[test]
    fn mapped_addresses_count_as_their_ipv4_form() {
        let mut set = SpanSet::new();
        set.add(net("10.0.0.0/8"));
        assert!(set.contains(ip("::ffff:10.1.2.3")));
        assert!(!set.contains(ip("::ffff:11.1.2.3")));
    }

    #[test]
    fn the_families_stay_apart() {
        let mut set = SpanSet::new();
        set.add(net("0.0.0.0/8"));
        assert!(!set.contains(ip("::1")));
        assert!(!set.contains(ip("::")));
    }

    #[test]
    fn prefixes_of_a_hole_are_exact() {
        let mut set = SpanSet::new();
        set.add(net("10.20.0.0/16"));
        set.subtract(Span::single(ip("10.20.0.7")));
        let mut covered = SpanSet::new();
        for span in set.spans(Family::V4) {
            for (address, prefix) in span.prefixes() {
                covered.add(Span::from_prefix(address, prefix).unwrap());
            }
        }
        assert_eq!(covered, set);
    }

    #[test]
    fn upper_end_of_each_family_works() {
        let mut set = SpanSet::new();
        set.add(Span::single(ip("255.255.255.255")));
        set.add(Span::single(ip("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff")));
        assert!(set.contains(ip("255.255.255.255")));
        assert!(set.contains(ip("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff")));
        assert_eq!(set.all_spans().len(), 2);
        assert_eq!(set.spans(Family::V6)[0].prefixes().len(), 1);
    }

    #[test]
    fn overlap_is_per_family() {
        let mut set = SpanSet::new();
        set.add(net("10.0.0.0/8"));
        assert!(set.overlaps(&net("10.5.0.0/16")));
        assert!(!set.overlaps(&net("11.0.0.0/8")));
        assert!(!set.overlaps(&net("fd00::/8")));
    }

    mod property {
        use super::*;
        use proptest::prelude::*;

        proptest! {
            #[test]
            fn prefixes_cover_exactly_the_span(a in any::<u32>(), b in any::<u32>()) {
                let (lo, hi) = (a.min(b), a.max(b));
                let span = Span { family: Family::V4, lo: u128::from(lo), hi: u128::from(hi) };
                let mut covered = SpanSet::new();
                for (address, prefix) in span.prefixes() {
                    covered.add(Span::from_prefix(address, prefix).unwrap());
                }
                let mut expected = SpanSet::new();
                expected.add(span);
                prop_assert_eq!(covered, expected);
            }

            #[test]
            fn subtract_removes_exactly_the_hole(a in any::<u16>(), b in any::<u16>(), c in any::<u16>(), d in any::<u16>(), probe in any::<u16>()) {
                let (lo, hi) = (a.min(b), a.max(b));
                let (hole_lo, hole_hi) = (c.min(d), c.max(d));
                let mut set = SpanSet::new();
                set.add(Span { family: Family::V4, lo: u128::from(lo), hi: u128::from(hi) });
                set.subtract(Span { family: Family::V4, lo: u128::from(hole_lo), hi: u128::from(hole_hi) });
                let address = address_of(Family::V4, u128::from(probe));
                let expected = probe >= lo && probe <= hi && !(probe >= hole_lo && probe <= hole_hi);
                prop_assert_eq!(set.contains(address), expected);
            }
        }
    }
}
