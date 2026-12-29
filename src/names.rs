use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::Mutex;
use std::thread;

use crate::ranges::canonical;
use crate::scope::{Entry, Policy, Resolved, Scope, is_special};
use crate::text::clean;

const PARALLEL: usize = 8;

type Answer = (bool, String, Result<Vec<IpAddr>, String>);

pub type Lookup<'a> = &'a (dyn Fn(&str) -> Result<Vec<IpAddr>, String> + Sync);

pub struct Resolution {
    pub resolved: Resolved,
    pub warnings: Vec<String>,
    pub refusals: Vec<String>,
}

/// Looks up every name of the scope once. These answers are the only ones the program ever gets.
/// A name that has no answer cannot be understood, so it is a refusal, on either list.
#[must_use]
pub fn resolve(scope: &Scope, lookup: Lookup<'_>) -> Resolution {
    let mut wanted: Vec<(bool, String)> = Vec::new();
    for (is_allow, list) in [(true, &scope.allow), (false, &scope.deny)] {
        for entry in list {
            if let Entry::Name(name) = entry {
                wanted.push((is_allow, name.clone()));
            }
        }
    }
    let answers: Mutex<Vec<Answer>> = Mutex::new(Vec::new());
    for chunk in wanted.chunks(PARALLEL) {
        thread::scope(|scope| {
            for (is_allow, name) in chunk {
                let answers = &answers;
                scope.spawn(move || {
                    let found = lookup(name);
                    if let Ok(mut list) = answers.lock() {
                        list.push((*is_allow, name.clone(), found));
                    }
                });
            }
        });
    }
    let mut resolved = Resolved::default();
    let mut warnings = Vec::new();
    let mut refusals = Vec::new();
    let mut answers = answers.into_inner().unwrap_or_default();
    answers.sort_by(|a, b| a.1.cmp(&b.1));
    for (is_allow, name, found) in answers {
        let shown = clean(&name);
        match found {
            Err(problem) => {
                let list = if is_allow { "allow" } else { "deny" };
                let at = scope
                    .lines
                    .get(&(is_allow, name.clone()))
                    .map_or_else(String::new, |line| format!("line {line}: "));
                refusals.push(format!(
                    "{at}the name {shown} on {list} cannot be understood ({}): nothing is started",
                    clean(&problem)
                ));
            }
            Ok(addresses) => {
                let mut kept = Vec::new();
                for address in addresses {
                    let address = canonical(address);
                    if let Some(class) = is_special(address) {
                        warnings.push(format!(
                            "the name {shown} answered {address}, a {class} address: ignored"
                        ));
                    } else {
                        kept.push(address);
                    }
                }
                kept.sort();
                kept.dedup();
                if is_allow {
                    resolved.allow.insert(name, kept)
                } else {
                    resolved.deny.insert(name, kept)
                };
            }
        }
    }
    Resolution {
        resolved,
        warnings,
        refusals,
    }
}

/// The answers the resolver of the wall gives: for each name on the list only the addresses that are reachable.
#[must_use]
pub fn pinned(
    resolved: &Resolved,
    policy: &Policy,
) -> (BTreeMap<String, Vec<IpAddr>>, Vec<String>) {
    let mut map = BTreeMap::new();
    let mut warnings = Vec::new();
    for (name, addresses) in &resolved.allow {
        let usable: Vec<IpAddr> = addresses
            .iter()
            .copied()
            .filter(|address| policy.permits(*address))
            .collect();
        for address in addresses {
            if !policy.permits(*address) {
                warnings.push(format!(
                    "the name {} answered {address}, which is denied: ignored",
                    clean(name)
                ));
            }
        }
        if usable.is_empty() {
            warnings.push(format!(
                "the name {} has no address that can be reached",
                clean(name)
            ));
        } else {
            map.insert(name.clone(), usable);
        }
    }
    (map, warnings)
}

#[cfg(test)]
mod tests {
    use super::*;

    const FILE: &str = r#"
name = "x"
agreed_by = "y"
until = 2027-01-31T18:00:00+01:00
allow = ["10.20.0.0/16", "shop.acme.example", "www.acme.example", "gone.acme.example", "lo.acme.example"]
deny = ["10.20.0.7", "admin.acme.example"]
"#;

    fn lookup(name: &str) -> Result<Vec<IpAddr>, String> {
        let ip = |text: &str| -> IpAddr { text.parse().unwrap() };
        match name {
            "shop.acme.example" => Ok(vec![
                ip("198.51.100.9"),
                ip("2001:db8::9"),
                ip("198.51.100.9"),
            ]),
            "www.acme.example" => Ok(vec![ip("10.20.0.7"), ip("10.20.0.8")]),
            "lo.acme.example" => Ok(vec![ip("127.0.0.1"), ip("::ffff:10.20.0.9")]),
            "admin.acme.example" => Ok(vec![ip("10.20.9.9")]),
            _ => Err("no such name".to_owned()),
        }
    }

    #[test]
    fn names_are_pinned_once_and_cleaned() {
        let scope = Scope::parse(FILE).unwrap();
        let Resolution {
            resolved, warnings, ..
        } = resolve(&scope, &lookup);
        assert_eq!(resolved.allow["shop.acme.example"].len(), 2);
        assert_eq!(
            resolved.allow["lo.acme.example"],
            vec!["10.20.0.9".parse::<IpAddr>().unwrap()]
        );
        let refusals = resolve(&scope, &lookup).refusals;
        assert!(
            refusals
                .iter()
                .any(|w| w.contains("gone.acme.example") && w.contains("line "))
        );
        assert!(
            warnings
                .iter()
                .any(|w| w.contains("127.0.0.1") && w.contains("loopback"))
        );
        assert_eq!(resolved.deny["admin.acme.example"].len(), 1);
    }

    #[test]
    fn the_wall_only_gives_addresses_that_can_be_reached() {
        let scope = Scope::parse(FILE).unwrap();
        let resolved = resolve(&scope, &lookup).resolved;
        let policy = Policy::new(&scope, &resolved);
        let (map, warnings) = pinned(&resolved, &policy);
        assert_eq!(
            map["www.acme.example"],
            vec!["10.20.0.8".parse::<IpAddr>().unwrap()]
        );
        assert!(!map.contains_key("gone.acme.example"));
        assert!(
            warnings
                .iter()
                .any(|w| w.contains("10.20.0.7") && w.contains("denied"))
        );
        let policy_allows_admin = policy.permits("10.20.9.9".parse().unwrap());
        assert!(!policy_allows_admin);
    }

    #[test]
    fn a_denied_name_without_an_answer_is_a_refusal_with_its_line() {
        let text = FILE.replace("\"admin.acme.example\"", "\"missing.acme.example\"");
        let scope = Scope::parse(&text).unwrap();
        let refusals = resolve(&scope, &lookup).refusals;
        let denied: Vec<&String> = refusals
            .iter()
            .filter(|line| line.contains("missing.acme.example"))
            .collect();
        assert_eq!(denied.len(), 1);
        assert!(denied[0].starts_with("line "), "{}", denied[0]);
        assert!(denied[0].contains("on deny"), "{}", denied[0]);
    }

    #[test]
    fn a_hostile_name_in_a_warning_is_written_out() {
        let scope = Scope::parse(FILE).unwrap();
        let refusals = resolve(&scope, &|_| Err("bad\u{1b}[2J".to_owned())).refusals;
        assert_eq!(refusals.len(), 5);
        assert!(refusals.iter().all(|warning| !warning.contains('\u{1b}')));
    }

    #[test]
    fn many_names_do_not_start_many_threads_at_once() {
        let names: Vec<String> = (0..40).map(|i| format!("\"h{i}.acme.example\"")).collect();
        let text = FILE.replace("allow = [", &format!("allow = [{}, ", names.join(", ")));
        let scope = Scope::parse(&text).unwrap();
        let active = std::sync::atomic::AtomicUsize::new(0);
        let peak = std::sync::atomic::AtomicUsize::new(0);
        let probe = |_: &str| -> Result<Vec<IpAddr>, String> {
            let now = active.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1;
            peak.fetch_max(now, std::sync::atomic::Ordering::SeqCst);
            thread::sleep(std::time::Duration::from_millis(5));
            active.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
            Ok(vec!["10.20.1.1".parse().unwrap()])
        };
        let resolved = resolve(&scope, &probe).resolved;
        assert_eq!(resolved.allow.len(), 44);
        assert!(peak.load(std::sync::atomic::Ordering::SeqCst) <= PARALLEL);
    }
}
