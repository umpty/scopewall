use std::net::IpAddr;
use std::str::FromStr;

use serde_json::Value;

use crate::ranges::{Family, Span, SpanSet, canonical};

/// What the wall was told to put on, to compare with what the kernel says it holds.
#[derive(Clone, Debug)]
pub struct Expect {
    pub table: String,
    pub allowed: SpanSet,
    pub v6: bool,
}

fn items(listing: &Value) -> impl Iterator<Item = &Value> {
    listing
        .get("nftables")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
}

fn accepts(rule: &Value) -> usize {
    rule.get("expr")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter(|expression| expression.get("accept").is_some())
        .count()
}

fn address(text: &str) -> Option<IpAddr> {
    IpAddr::from_str(text).ok().map(canonical)
}

fn span_of(element: &Value) -> Option<Span> {
    if let Some(text) = element.as_str() {
        return address(text).map(Span::single);
    }
    if let Some(range) = element.get("range").and_then(Value::as_array) {
        let low = address(range.first()?.as_str()?)?;
        let high = address(range.get(1)?.as_str()?)?;
        let first = Span::single(low);
        let last = Span::single(high);
        return (first.family == last.family && first.lo <= last.lo).then_some(Span {
            family: first.family,
            lo: first.lo,
            hi: last.hi,
        });
    }
    let prefix = element.get("prefix")?;
    let base = address(prefix.get("addr")?.as_str()?)?;
    Span::from_prefix(base, u8::try_from(prefix.get("len")?.as_u64()?).ok()?).ok()
}

fn set_of(listing: &Value, table: &str, name: &str) -> Option<SpanSet> {
    let set = items(listing)
        .filter_map(|item| item.get("set"))
        .find(|set| {
            set.get("table").and_then(Value::as_str) == Some(table)
                && set.get("name").and_then(Value::as_str) == Some(name)
        })?;
    let mut found = SpanSet::new();
    for element in set.get("elem").and_then(Value::as_array)? {
        found.add(span_of(element)?);
    }
    Some(found)
}

fn spans_equal(left: &SpanSet, right: &SpanSet, family: Family) -> bool {
    left.spans(family) == right.spans(family)
}

/// Reads back what the kernel holds and compares it with what was meant: the chains that drop by default, the one table,
/// the sets of addresses that may be reached, and how many rules let something through.
pub fn check(listing: &str, expect: &Expect) -> Result<(), String> {
    let value: Value = serde_json::from_str(listing)
        .map_err(|_| "the rules of the wall cannot be read back".to_owned())?;
    let tables = items(&value)
        .filter(|item| item.get("table").is_some())
        .count();
    if tables != 1 {
        return Err("the wall has rules that it did not make".to_owned());
    }
    let mut dropping = Vec::new();
    for chain in items(&value).filter_map(|item| item.get("chain")) {
        if chain.get("table").and_then(Value::as_str) == Some(expect.table.as_str())
            && chain.get("policy").and_then(Value::as_str) == Some("drop")
            && let Some(hook) = chain.get("hook").and_then(Value::as_str)
        {
            dropping.push(hook.to_owned());
        }
    }
    dropping.sort();
    if dropping != ["forward", "input", "output"] {
        return Err("the wall does not drop by default on all three paths".to_owned());
    }
    let has4 = expect.allowed.has_family(Family::V4);
    let has6 = expect.v6 && expect.allowed.has_family(Family::V6);
    for (name, family, wanted) in [("allow4", Family::V4, has4), ("allow6", Family::V6, has6)] {
        match (wanted, set_of(&value, &expect.table, name)) {
            (true, Some(found)) if spans_equal(&found, &expect.allowed, family) => {}
            (true, _) => {
                return Err(format!(
                    "the addresses that the wall lets through ({name}) are not what was meant"
                ));
            }
            (false, Some(_)) => {
                return Err(format!("the wall holds a set ({name}) that was not meant"));
            }
            (false, None) => {}
        }
    }
    let wanted_accepts = [
        ("input", 1 + 2 + if expect.v6 { 2 } else { 0 }),
        ("output", 2),
        ("forward", 1 + usize::from(has4) + usize::from(has6)),
    ];
    for (chain, wanted) in wanted_accepts {
        let found: usize = items(&value)
            .filter_map(|item| item.get("rule"))
            .filter(|rule| {
                rule.get("table").and_then(Value::as_str) == Some(expect.table.as_str())
                    && rule.get("chain").and_then(Value::as_str) == Some(chain)
            })
            .map(accepts)
            .sum();
        if found != wanted {
            return Err(format!(
                "the {chain} path of the wall lets through {found} kinds of packets, and {wanted} were meant"
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const LISTING: &str = include_str!("../tests/fixtures/ruleset.json");

    fn expect() -> Expect {
        let mut allowed = SpanSet::new();
        allowed.add(Span::from_prefix("10.77.7.8".parse().unwrap(), 29).unwrap());
        allowed.subtract(Span::single("10.77.7.13".parse().unwrap()));
        allowed.add(Span::from_prefix("fd77:77:77::10".parse().unwrap(), 124).unwrap());
        allowed.subtract(Span::single("fd77:77:77::13".parse().unwrap()));
        Expect {
            table: "scopewall".to_owned(),
            allowed,
            v6: true,
        }
    }

    #[test]
    fn what_was_meant_is_what_the_kernel_holds() {
        assert_eq!(check(LISTING, &expect()), Ok(()));
    }

    #[test]
    fn a_set_with_one_address_too_many_or_too_few_is_noticed() {
        let wider = LISTING.replace("10.77.7.12", "10.77.7.13");
        assert!(check(&wider, &expect()).unwrap_err().contains("allow4"));
        let missing = LISTING.replace("\"fd77:77:77::1f\"", "\"fd77:77:77::1e\"");
        assert!(check(&missing, &expect()).unwrap_err().contains("allow6"));
    }

    #[test]
    fn a_policy_that_accepts_is_noticed() {
        let open = LISTING.replace("\"policy\": \"drop\"", "\"policy\": \"accept\"");
        assert!(
            check(&open, &expect())
                .unwrap_err()
                .contains("drop by default")
        );
    }

    #[test]
    fn an_extra_table_or_an_extra_accepting_rule_is_noticed() {
        let mut value: Value = serde_json::from_str(LISTING).unwrap();
        let list = value["nftables"].as_array_mut().unwrap();
        let rule = serde_json::json!({"rule": {"family": "inet", "table": "scopewall", "chain": "forward", "expr": [{"accept": null}]}});
        list.push(rule);
        assert!(
            check(&value.to_string(), &expect())
                .unwrap_err()
                .contains("forward path")
        );
        let mut value: Value = serde_json::from_str(LISTING).unwrap();
        let table = serde_json::json!({"table": {"family": "ip", "name": "other"}});
        value["nftables"].as_array_mut().unwrap().push(table);
        assert!(
            check(&value.to_string(), &expect())
                .unwrap_err()
                .contains("did not make")
        );
    }

    #[test]
    fn something_that_is_not_a_listing_is_refused() {
        assert!(check("not json", &expect()).is_err());
    }
}
