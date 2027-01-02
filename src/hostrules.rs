//! Reads the firewall of the machine for the things that the wall cannot see past.

use serde_json::Value;

use crate::text::clean;

const FINAL: [&str; 2] = ["drop", "reject"];
const ALONGSIDE: [&str; 2] = ["counter", "log"];

fn text<'a>(value: &'a Value, key: &str) -> &'a str {
    value.get(key).and_then(Value::as_str).unwrap_or("?")
}

/// Whether a rule refuses every packet that reaches it.
fn refuses_all(rule: &Value) -> bool {
    let mut refuses = false;
    for expression in rule
        .get("expr")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let Some(kind) = expression
            .as_object()
            .and_then(|object| object.keys().next())
        else {
            return false;
        };
        if FINAL.contains(&kind.as_str()) {
            refuses = true;
        } else if !ALONGSIDE.contains(&kind.as_str()) {
            return false;
        }
    }
    refuses
}

/// The warnings for a listing of `nft -j list ruleset`.
#[must_use]
pub fn warnings(listing: &str) -> Vec<String> {
    let Ok(value) = serde_json::from_str::<Value>(listing) else {
        return Vec::new();
    };
    let items: Vec<&Value> = value
        .get("nftables")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .collect();
    let rules: Vec<&Value> = items.iter().filter_map(|item| item.get("rule")).collect();
    let mut found: Vec<String> = Vec::new();
    for chain in items.iter().filter_map(|item| item.get("chain")) {
        if chain.get("hook").and_then(Value::as_str) != Some("forward") {
            continue;
        }
        let (table, name) = (text(chain, "table"), text(chain, "name"));
        let how = if chain.get("policy").and_then(Value::as_str) == Some("drop") {
            "drops forwarded packets by default"
        } else if rules
            .iter()
            .rfind(|rule| {
                text(rule, "family") == text(chain, "family")
                    && text(rule, "table") == table
                    && text(rule, "chain") == name
            })
            .is_some_and(|rule| refuses_all(rule))
        {
            "refuses forwarded packets that no rule lets through"
        } else {
            continue;
        };
        let warning = format!(
            "this machine {how} (nft table {}, chain {}): hosts on the list may not answer unless the traffic of the wall is let through there",
            clean(table),
            clean(name)
        );
        if !found.contains(&warning) {
            found.push(warning);
        }
    }
    let rewriting = rules.iter().any(|rule| {
        rule.get("expr")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .any(|expression| {
                expression.get("dnat").is_some() || expression.get("redirect").is_some()
            })
    });
    if rewriting {
        found.push(
            "this machine rewrites destination addresses (dnat or redirect): a packet to an address on the list may be sent elsewhere, where scopewall cannot see it".to_owned(),
        );
    }
    found
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn chain(family: &str, table: &str, name: &str, policy: &str) -> Value {
        json!({"chain": {"family": family, "table": table, "name": name, "hook": "forward", "policy": policy}})
    }

    fn rule(table: &str, name: &str, expr: &Value) -> Value {
        json!({"rule": {"family": "inet", "table": table, "chain": name, "expr": expr}})
    }

    fn listing(items: &[Value]) -> String {
        json!({ "nftables": items }).to_string()
    }

    #[test]
    fn a_chain_that_ends_in_a_refusal_is_told() {
        let found = warnings(&listing(&[
            chain("inet", "firewalld", "filter_FORWARD", "accept"),
            rule("firewalld", "filter_FORWARD", &json!([{"accept": null}])),
            rule(
                "firewalld",
                "filter_FORWARD",
                &json!([{"counter": {}}, {"reject": {"type": "icmpx"}}]),
            ),
        ]));
        assert_eq!(found.len(), 1);
        assert!(
            found[0].contains("refuses forwarded packets"),
            "{}",
            found[0]
        );
        assert!(found[0].contains("firewalld"));
    }

    #[test]
    fn a_refusal_of_some_packets_only_is_not_told() {
        let matched = json!([{"match": {"op": "==", "left": {}, "right": 1}}, {"drop": null}]);
        let found = warnings(&listing(&[
            chain("inet", "a", "f", "accept"),
            rule("a", "f", &matched),
        ]));
        assert_eq!(found, Vec::<String>::new());
        let found = warnings(&listing(&[
            chain("inet", "a", "f", "accept"),
            rule("a", "f", &json!([{"drop": null}])),
            rule("a", "f", &json!([{"accept": null}])),
        ]));
        assert_eq!(found, Vec::<String>::new());
    }

    #[test]
    fn the_same_chain_for_both_families_is_told_once() {
        let found = warnings(&listing(&[
            chain("ip", "filter", "FORWARD", "drop"),
            chain("ip6", "filter", "FORWARD", "drop"),
        ]));
        assert_eq!(found.len(), 1);
    }
}
