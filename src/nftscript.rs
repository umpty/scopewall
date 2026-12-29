use std::fmt::Write as _;
use std::net::{Ipv4Addr, Ipv6Addr};

use crate::ranges::{Family, SpanSet, address_of};

pub const TABLE: &str = "scopewall";
pub const INNER: &str = "swi";
pub const UPLINK: &str = "swu";
pub const COUNTER_REFUSED: &str = "refused";
pub const COUNTER_LOCAL: &str = "refused_local";
pub const COUNTER_RATE: &str = "ratelimited";
pub const COUNTER_INVALID: &str = "invalid";

#[derive(Clone, Debug)]
pub struct WallRules {
    pub program_v4: Ipv4Addr,
    pub wall_inner_v4: Ipv4Addr,
    pub program_v6: Option<Ipv6Addr>,
    pub wall_inner_v6: Option<Ipv6Addr>,
    pub allowed: SpanSet,
    pub rate: Option<u32>,
}

/// The rules of the wall: everything is dropped except what the list names.
#[must_use]
pub fn ruleset(rules: &WallRules) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "table inet {TABLE} {{");
    for counter in [
        COUNTER_REFUSED,
        COUNTER_LOCAL,
        COUNTER_RATE,
        COUNTER_INVALID,
    ] {
        let _ = writeln!(out, "  counter {counter} {{ }}");
    }
    let families = [
        (Family::V4, "allow4", "ipv4_addr", true),
        (
            Family::V6,
            "allow6",
            "ipv6_addr",
            rules.program_v6.is_some(),
        ),
    ];
    for (family, name, kind, wanted) in families {
        let spans = rules.allowed.spans(family);
        if !wanted || spans.is_empty() {
            continue;
        }
        let elements: Vec<String> = spans
            .iter()
            .map(|span| {
                if span.lo == span.hi {
                    address_of(family, span.lo).to_string()
                } else {
                    format!(
                        "{}-{}",
                        address_of(family, span.lo),
                        address_of(family, span.hi)
                    )
                }
            })
            .collect();
        let _ = writeln!(
            out,
            "  set {name} {{\n    type {kind}\n    flags interval\n    elements = {{ {} }}\n  }}",
            elements.join(", ")
        );
    }
    let has4 = !rules.allowed.spans(Family::V4).is_empty();
    let has6 = rules.program_v6.is_some() && !rules.allowed.spans(Family::V6).is_empty();

    let _ = writeln!(
        out,
        "  chain input {{\n    type filter hook input priority 0; policy drop;\n    iifname \"lo\" accept"
    );
    let _ = writeln!(
        out,
        "    iifname \"{INNER}\" ip saddr {} ip daddr {} udp dport 53 accept",
        rules.program_v4, rules.wall_inner_v4
    );
    let _ = writeln!(
        out,
        "    iifname \"{INNER}\" ip saddr {} ip daddr {} tcp dport 53 accept",
        rules.program_v4, rules.wall_inner_v4
    );
    if let (Some(program), Some(wall)) = (rules.program_v6, rules.wall_inner_v6) {
        let _ = writeln!(
            out,
            "    iifname \"{INNER}\" ip6 saddr {program} ip6 daddr {wall} udp dport 53 accept"
        );
        let _ = writeln!(
            out,
            "    iifname \"{INNER}\" ip6 saddr {program} ip6 daddr {wall} tcp dport 53 accept"
        );
    }
    let _ = writeln!(out, "    counter name \"{COUNTER_LOCAL}\" drop\n  }}");

    let _ = writeln!(
        out,
        "  chain output {{\n    type filter hook output priority 0; policy drop;\n    oifname \"lo\" accept\n    oifname \"{INNER}\" accept\n  }}"
    );

    forward_head(&mut out);
    if has4 {
        forward_family(
            &mut out,
            "ip",
            &rules.program_v4.to_string(),
            "allow4",
            rules.rate,
        );
    }
    if has6 && let Some(program) = rules.program_v6 {
        forward_family(&mut out, "ip6", &program.to_string(), "allow6", rules.rate);
    }
    let _ = writeln!(out, "    counter name \"{COUNTER_REFUSED}\" drop\n  }}\n}}");
    out
}

fn forward_head(out: &mut String) {
    let _ = writeln!(
        out,
        "  chain forward {{\n    type filter hook forward priority 0; policy drop;"
    );
    let _ = writeln!(
        out,
        "    iifname \"{UPLINK}\" oifname \"{INNER}\" ct state established,related accept"
    );
    let _ = writeln!(
        out,
        "    iifname \"{INNER}\" ct state invalid counter name \"{COUNTER_INVALID}\" drop"
    );
}

fn forward_family(out: &mut String, family: &str, program: &str, set: &str, rate: Option<u32>) {
    let head = format!(
        "    iifname \"{INNER}\" oifname \"{UPLINK}\" {family} saddr {program} {family} daddr @{set}"
    );
    if let Some(rate) = rate {
        let burst = rate.div_ceil(10).max(1);
        let _ = writeln!(
            out,
            "{head} ct state new limit rate over {rate}/second burst {burst} packets counter name \"{COUNTER_RATE}\" drop"
        );
    }
    let _ = writeln!(out, "{head} accept");
}

/// What the wall does when the scope ends: nothing is accepted any more.
#[must_use]
pub fn close_script() -> String {
    format!("flush chain inet {TABLE} forward\nflush chain inet {TABLE} input\n")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ranges::Span;

    fn rules(rate: Option<u32>, v6: bool) -> WallRules {
        let mut allowed = SpanSet::new();
        allowed.add(Span::from_prefix("10.20.0.0".parse().unwrap(), 16).unwrap());
        allowed.subtract(Span::single("10.20.0.7".parse().unwrap()));
        allowed.add(Span::from_prefix("2001:db8::".parse().unwrap(), 32).unwrap());
        WallRules {
            program_v4: "100.64.0.2".parse().unwrap(),
            wall_inner_v4: "100.64.0.1".parse().unwrap(),
            program_v6: v6.then(|| "fd00::2".parse().unwrap()),
            wall_inner_v6: v6.then(|| "fd00::1".parse().unwrap()),
            allowed,
            rate,
        }
    }

    #[test]
    fn the_default_of_every_chain_is_drop() {
        let text = ruleset(&rules(None, true));
        for chain in ["input", "output", "forward"] {
            let line =
                format!("chain {chain} {{\n    type filter hook {chain} priority 0; policy drop;");
            assert!(text.contains(&line), "{chain}\n{text}");
        }
    }

    #[test]
    fn the_allowed_addresses_are_spans_with_the_hole() {
        let text = ruleset(&rules(None, false));
        assert!(
            text.contains("10.20.0.0-10.20.0.6, 10.20.0.8-10.20.255.255"),
            "{text}"
        );
        assert!(!text.contains("allow6"));
        assert!(!text.contains("ip6"));
    }

    #[test]
    fn rate_limits_new_connections_before_they_are_accepted() {
        assert!(
            ruleset(&rules(Some(100), false))
                .contains("limit rate over 100/second burst 10 packets")
        );
        assert!(
            ruleset(&rules(Some(5), false)).contains("limit rate over 5/second burst 1 packets")
        );
        let text = ruleset(&rules(Some(100), true));
        let limit = text.find("limit rate over 100/second").unwrap();
        let accept = text.find("ip daddr @allow4 accept").unwrap();
        assert!(limit < accept);
        assert!(text.contains("ip6 daddr @allow6 ct state new limit rate over 100/second"));
        assert!(!ruleset(&rules(None, true)).contains("limit rate"));
    }

    #[test]
    fn the_program_may_only_talk_to_the_resolver_of_the_wall() {
        let text = ruleset(&rules(None, true));
        assert!(text.contains("ip saddr 100.64.0.2 ip daddr 100.64.0.1 udp dport 53 accept"));
        assert!(text.contains("ip6 saddr fd00::2 ip6 daddr fd00::1 tcp dport 53 accept"));
        assert!(text.contains("counter name \"refused_local\" drop"));
    }

    #[test]
    fn only_the_program_address_may_pass_and_the_last_rule_drops() {
        let text = ruleset(&rules(None, false));
        assert!(text.contains("ip saddr 100.64.0.2 ip daddr @allow4 accept"));
        let forward = &text[text.find("chain forward").unwrap()..];
        assert!(forward.contains("counter name \"refused\" drop"));
        assert!(forward.trim_end().ends_with("}\n}"));
    }

    #[test]
    fn replies_come_back_only_for_what_went_out() {
        let text = ruleset(&rules(None, false));
        assert!(
            text.contains("iifname \"swu\" oifname \"swi\" ct state established,related accept")
        );
        assert!(!text.contains("iifname \"swu\" oifname \"swi\" accept"));
    }

    #[test]
    fn closing_empties_the_chains_and_keeps_the_drop() {
        let script = close_script();
        assert!(script.contains("flush chain inet scopewall forward"));
        assert!(!script.contains("policy accept"));
    }
}
