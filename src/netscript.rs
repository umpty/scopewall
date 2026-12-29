use std::fmt::Write as _;
use std::net::{Ipv4Addr, Ipv6Addr};

use crate::addrplan::{Plan, mac_text};
use crate::ranges::{Family, SpanSet};

pub const INNER_IF: &str = crate::nftscript::INNER;
pub const UPLINK_IF: &str = crate::nftscript::UPLINK;
pub const PROGRAM_IF: &str = "eth0";

/// Addresses, links up and fixed neighbours in the wall, for `ip -batch`. Nothing is learned from the network.
#[must_use]
pub fn wall_addresses(plan: &Plan) -> String {
    let macs = &plan.macs;
    let mut out = String::new();
    let _ = writeln!(out, "addr add {}/30 dev {INNER_IF}", plan.v4.wall_inner);
    let _ = writeln!(out, "addr add {}/30 dev {UPLINK_IF}", plan.v4.wall_up);
    let _ = writeln!(out, "link set {INNER_IF} up");
    let _ = writeln!(out, "link set {UPLINK_IF} up");
    let _ = writeln!(
        out,
        "neigh replace {} lladdr {} dev {INNER_IF} nud permanent",
        plan.v4.program,
        mac_text(macs.program)
    );
    let _ = writeln!(
        out,
        "neigh replace {} lladdr {} dev {UPLINK_IF} nud permanent",
        plan.v4.host_up,
        mac_text(macs.host_up)
    );
    if let Some(v6) = &plan.v6 {
        let _ = writeln!(out, "addr add {}/64 dev {INNER_IF} nodad", v6.wall_inner);
        let _ = writeln!(out, "addr add {}/64 dev {UPLINK_IF} nodad", v6.wall_up);
        let _ = writeln!(
            out,
            "neigh replace {} lladdr {} dev {INNER_IF} nud permanent",
            v6.program,
            mac_text(macs.program)
        );
        let _ = writeln!(
            out,
            "neigh replace {} lladdr {} dev {UPLINK_IF} nud permanent",
            v6.host_up,
            mac_text(macs.host_up)
        );
    }
    out
}

/// One route for each prefix of the allowed addresses and no default route: what has no route cannot be reached.
#[must_use]
pub fn wall_routes(plan: &Plan, allowed: &SpanSet) -> String {
    let mut out = String::new();
    for span in allowed.spans(Family::V4) {
        for (address, prefix) in span.prefixes() {
            let _ = writeln!(
                out,
                "route add {address}/{prefix} via {} dev {UPLINK_IF} onlink",
                plan.v4.host_up
            );
        }
    }
    if let Some(v6) = &plan.v6 {
        for span in allowed.spans(Family::V6) {
            for (address, prefix) in span.prefixes() {
                let _ = writeln!(
                    out,
                    "route add {address}/{prefix} via {} dev {UPLINK_IF} onlink",
                    v6.host_up
                );
            }
        }
    }
    out
}

/// The program's side: one interface, one way out, the wall as the only neighbour.
#[must_use]
pub fn program_network(plan: &Plan) -> String {
    let wall_mac = mac_text(plan.macs.wall_inner);
    let mut out = String::from("link set lo up\n");
    let _ = writeln!(out, "addr add {}/30 dev {PROGRAM_IF}", plan.v4.program);
    let _ = writeln!(out, "link set {PROGRAM_IF} up");
    let _ = writeln!(
        out,
        "neigh replace {} lladdr {wall_mac} dev {PROGRAM_IF} nud permanent",
        plan.v4.wall_inner
    );
    let _ = writeln!(
        out,
        "route add default via {} dev {PROGRAM_IF} onlink",
        plan.v4.wall_inner
    );
    if let Some(v6) = &plan.v6 {
        let _ = writeln!(out, "addr add {}/64 dev {PROGRAM_IF} nodad", v6.program);
        let _ = writeln!(
            out,
            "neigh replace {} lladdr {wall_mac} dev {PROGRAM_IF} nud permanent",
            v6.wall_inner
        );
        let _ = writeln!(
            out,
            "route add default via {} dev {PROGRAM_IF} onlink",
            v6.wall_inner
        );
    }
    out
}

/// The host's side of the link to the wall, and the way back to the program's network.
#[must_use]
pub fn host_network(plan: &Plan, interface: &str) -> String {
    let inner = u32::from(plan.v4.program) & !3;
    let mut out = String::new();
    let _ = writeln!(out, "addr add {}/30 dev {interface}", plan.v4.host_up);
    let _ = writeln!(out, "link set {interface} up");
    let _ = writeln!(
        out,
        "neigh replace {} lladdr {} dev {interface} nud permanent",
        plan.v4.wall_up,
        mac_text(plan.macs.wall_up)
    );
    let _ = writeln!(
        out,
        "route add {}/30 via {} dev {interface}",
        Ipv4Addr::from(inner),
        plan.v4.wall_up
    );
    if let Some(v6) = &plan.v6 {
        let inner = u128::from(v6.program) & !((1u128 << 64) - 1);
        let _ = writeln!(out, "addr add {}/64 dev {interface} nodad", v6.host_up);
        let _ = writeln!(
            out,
            "neigh replace {} lladdr {} dev {interface} nud permanent",
            v6.wall_up,
            mac_text(plan.macs.wall_up)
        );
        let _ = writeln!(
            out,
            "route add {}/64 via {} dev {interface}",
            Ipv6Addr::from(inner),
            v6.wall_up
        );
    }
    out
}

/// The program must see the loopback and one working interface. The idle tunnel devices that the kernel
/// makes in every namespace may be there, as long as they are down and without addresses.
pub fn check_interfaces(listing: &str) -> Result<(), String> {
    let value: serde_json::Value = serde_json::from_str(listing)
        .map_err(|_| "the interfaces of the jail cannot be read".to_owned())?;
    let mut up = Vec::new();
    for link in value.as_array().into_iter().flatten() {
        let name = link
            .get("ifname")
            .and_then(|name| name.as_str())
            .unwrap_or("?");
        let is_up = link
            .get("flags")
            .and_then(|flags| flags.as_array())
            .is_some_and(|flags| flags.iter().any(|flag| flag.as_str() == Some("UP")));
        let addresses = link
            .get("addr_info")
            .and_then(|list| list.as_array())
            .map_or(0, Vec::len);
        if name != "lo" && name != "eth0" && (is_up || addresses > 0) {
            return Err(format!(
                "the jail has an active interface that it should not have: {}",
                crate::text::clean(name)
            ));
        }
        if is_up && name != "lo" {
            up.push(name.to_owned());
        }
    }
    if up != ["eth0"] {
        return Err("the jail has no working interface".to_owned());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::addrplan::{Macs, V4Plan, V6Plan};
    use crate::ranges::Span;

    fn plan(v6: bool) -> Plan {
        Plan {
            v4: V4Plan {
                wall_inner: "100.64.0.1".parse().unwrap(),
                program: "100.64.0.2".parse().unwrap(),
                host_up: "100.64.0.5".parse().unwrap(),
                wall_up: "100.64.0.6".parse().unwrap(),
            },
            v6: v6.then(|| V6Plan {
                wall_inner: "fd00:1::1".parse().unwrap(),
                program: "fd00:1::2".parse().unwrap(),
                host_up: "fd00:2::1".parse().unwrap(),
                wall_up: "fd00:2::2".parse().unwrap(),
            }),
            macs: Macs {
                program: [2, 0x5c, 0, 0, 0, 1],
                wall_inner: [2, 0x5c, 0, 0, 0, 2],
                wall_up: [2, 0x5c, 0, 0, 0, 3],
                host_up: [2, 0x5c, 0, 0, 0, 4],
            },
        }
    }

    #[test]
    fn nothing_is_learned_from_the_network() {
        let text = wall_addresses(&plan(true));
        assert_eq!(text.matches("nud permanent").count(), 4);
        assert!(
            text.contains(
                "neigh replace 100.64.0.2 lladdr 02:5c:00:00:00:01 dev swi nud permanent"
            )
        );
        assert!(text.contains("addr add fd00:2::2/64 dev swu nodad"));
        assert!(!wall_addresses(&plan(false)).contains("fd00"));
    }

    #[test]
    fn the_wall_has_a_route_for_each_allowed_prefix_and_no_default() {
        let mut allowed = SpanSet::new();
        allowed.add(Span::from_prefix("10.20.0.0".parse().unwrap(), 16).unwrap());
        allowed.subtract(Span::single("10.20.0.7".parse().unwrap()));
        allowed.add(Span::from_prefix("2001:db8::".parse().unwrap(), 32).unwrap());
        let routes = wall_routes(&plan(true), &allowed);
        for prefix in [
            "10.20.0.0/30",
            "10.20.0.4/31",
            "10.20.0.6/32",
            "10.20.0.8/29",
        ] {
            assert!(
                routes.contains(&format!("route add {prefix} via 100.64.0.5 dev swu onlink")),
                "{prefix}"
            );
        }
        assert!(routes.contains("route add 10.20.0.6/32 via 100.64.0.5 dev swu onlink"));
        assert!(!routes.contains("10.20.0.7/"));
        assert!(routes.contains("route add 2001:db8::/32 via fd00:2::1 dev swu onlink"));
        assert!(!routes.contains("default"));
        assert!(!wall_routes(&plan(false), &allowed).contains("2001"));
        assert_eq!(wall_routes(&plan(false), &SpanSet::new()), "");
    }

    #[test]
    fn the_program_has_one_way_out_and_the_wall_as_its_only_neighbour() {
        let text = program_network(&plan(true));
        assert_eq!(text.matches("route add default").count(), 2);
        assert!(text.contains("route add default via 100.64.0.1 dev eth0 onlink"));
        assert!(
            text.contains(
                "neigh replace 100.64.0.1 lladdr 02:5c:00:00:00:02 dev eth0 nud permanent"
            )
        );
        assert_eq!(
            program_network(&plan(false)).matches("route add").count(),
            1
        );
    }

    #[test]
    fn the_host_knows_the_way_back_to_the_network_of_the_program() {
        let text = host_network(&plan(true), "sw42");
        assert!(text.contains("route add 100.64.0.0/30 via 100.64.0.6 dev sw42"));
        assert!(text.contains("route add fd00:1::/64 via fd00:2::2 dev sw42"));
        assert!(text.contains("addr add 100.64.0.5/30 dev sw42"));
        assert!(!host_network(&plan(false), "sw42").contains("fd00"));
    }

    #[test]
    fn the_program_sees_the_loopback_one_working_interface_and_nothing_else_that_is_active() {
        let idle = r#"[{"ifname":"lo","flags":["LOOPBACK","UP"],"addr_info":[{}]},{"ifname":"tunl0","flags":["NOARP"],"addr_info":[]},{"ifname":"eth0","flags":["UP"],"addr_info":[{}]}]"#;
        assert_eq!(check_interfaces(idle), Ok(()));
        let extra = idle.replace(
            r#""ifname":"tunl0","flags":["NOARP"]"#,
            r#""ifname":"tunl0","flags":["UP"]"#,
        );
        assert!(check_interfaces(&extra).unwrap_err().contains("tunl0"));
        let addressed = idle.replace(
            r#""flags":["NOARP"],"addr_info":[]"#,
            r#""flags":["NOARP"],"addr_info":[{}]"#,
        );
        assert!(check_interfaces(&addressed).unwrap_err().contains("tunl0"));
        let none = idle.replace(
            r#""flags":["UP"],"addr_info":[{}]}]"#,
            r#""flags":[],"addr_info":[]}]"#,
        );
        assert!(check_interfaces(&none).unwrap_err().contains("no working"));
        assert!(check_interfaces("x").is_err());
    }
}
