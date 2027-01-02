use std::collections::BTreeMap;

use jiff::Timestamp;
use serde_json::{Value, json};

use crate::flows::{Counts, Target, Verdict, refused_by_target};
use crate::proof::Proof;
use crate::protocol::{GroupWire, WallFinal};
use crate::ranges::Family;
use crate::scope::{Decision, Entry, Policy, Resolved, Scope};
use crate::text::clean;

/// `1 name`, `2 names`.
#[must_use]
pub fn counted(count: usize, singular: &str, plural: &str) -> String {
    format!("{count} {}", if count == 1 { singular } else { plural })
}

/// The first line of a run: what was agreed, in the words of the file.
#[must_use]
pub fn header(scope: &Scope) -> String {
    let ranges = scope.ranges();
    let names = Scope::names_in(&scope.allow).len();
    let mut denied: Vec<String> = scope
        .deny
        .iter()
        .map(|entry| clean(&entry.label()))
        .collect();
    let extra = denied.len().saturating_sub(3);
    denied.truncate(3);
    let not = if denied.is_empty() {
        String::new()
    } else {
        format!(
            ", not {}{}",
            denied.join(", "),
            if extra > 0 {
                format!(" and {extra} more")
            } else {
                String::new()
            }
        )
    };
    format!(
        "scope \"{}\": {}, {}{not}, until {}",
        clean(&scope.name),
        counted(ranges, "range", "ranges"),
        counted(names, "name", "names"),
        scope.until_text
    )
}

#[must_use]
pub fn reason_text(decision: &Decision) -> String {
    match decision {
        Decision::Allowed { by } => format!("allowed by {}", clean(by)),
        Decision::Denied { by, .. } => format!("denied by {}", clean(by)),
        Decision::NotListed => "not on the list".to_owned(),
        Decision::Special(class) => format!("a {class} address"),
    }
}

/// Things that went differently from what the program or its user may expect, and that the screen must say.
#[must_use]
pub fn notes(data: &WallFinal) -> Vec<String> {
    let mut notes = Vec::new();
    if let Some(dropped) = data.invalid_dropped
        && dropped > 0
    {
        notes.push(format!(
            "{} of kinds the wall cannot carry were dropped (packets outside any connection, such as FIN, NULL and Xmas scans): the answers of such a scan are not real",
            counted(usize::try_from(dropped).unwrap_or(usize::MAX), "packet", "packets")
        ));
    }
    if data.counts.left_the_wall > 0 && data.counts.answers_from_host == 0 {
        notes.push(format!(
            "no answer came back at all from an address on the list, for the {} that left: if answers were expected, a firewall on this machine may be dropping forwarded packets",
            counted(usize::try_from(data.counts.left_the_wall).unwrap_or(usize::MAX), "packet", "packets")
        ));
    }
    notes
}

/// What the wall understood of the list, in a few lines, before the program starts.
#[must_use]
pub fn understood(scope: &Scope, resolved: &Resolved, policy: &Policy) -> Vec<String> {
    let describe = |entries: &[Entry], names: &BTreeMap<String, Vec<std::net::IpAddr>>| {
        let mut parts: Vec<String> = entries
            .iter()
            .map(|entry| match entry {
                Entry::Net { text, .. } => clean(text),
                Entry::Name(name) => {
                    let addresses: Vec<String> = names
                        .get(name)
                        .into_iter()
                        .flatten()
                        .map(ToString::to_string)
                        .collect();
                    format!("{} = {}", clean(name), addresses.join(" "))
                }
            })
            .collect();
        let extra = parts.len().saturating_sub(6);
        parts.truncate(6);
        let more = if extra > 0 {
            format!(", and {extra} more")
        } else {
            String::new()
        };
        format!("{}{more}", parts.join(", "))
    };
    let mut lines = vec![format!(
        "allowed: {}",
        describe(&scope.allow, &resolved.allow)
    )];
    if !scope.deny.is_empty() {
        lines.push(format!(
            "excluded: {}",
            describe(&scope.deny, &resolved.deny)
        ));
    }
    let routes =
        policy.allowed().prefix_count(Family::V4) + policy.allowed().prefix_count(Family::V6);
    lines.push(format!(
        "reachable: {} once the excluded addresses are cut out",
        counted(routes, "route", "routes")
    ));
    lines
}

/// `refused 41 connections: 203.0.113.9:443 (38), 1.1.1.1:53 (3)`
#[must_use]
pub fn refused_line(data: Option<&WallFinal>) -> String {
    let Some(data) = data else {
        return "refused: not counted, the wall did not report".to_owned();
    };
    let groups: BTreeMap<(Target, Verdict), u64> = data
        .groups
        .iter()
        .map(|group: &GroupWire| ((group.target, group.verdict), group.count))
        .collect();
    let refused = refused_by_target(&groups);
    let total = data.counts.refused;
    if total == 0 {
        return "refused 0 connections".to_owned();
    }
    let top: Vec<String> = refused
        .iter()
        .take(5)
        .map(|(target, count)| format!("{} ({count})", clean(&target.describe())))
        .collect();
    let more = if refused.len() > 5 {
        format!(", and {} more", refused.len() - 5)
    } else {
        String::new()
    };
    let noun = if total == 1 {
        "connection"
    } else {
        "connections"
    };
    let approximate = if data.counts.approximate || data.other_groups > 0 {
        " (a count of packets, not of connections: there were too many to keep apart)"
    } else {
        ""
    };
    format!(
        "refused {total} {noun}: {}{more}{approximate}",
        top.join(", ")
    )
}

#[must_use]
pub fn proof_text(proof: &Proof, counts: &Counts) -> String {
    match proof {
        Proof::Inside => format!(
            "stayed inside: yes, as far as the own network of the program goes, watched from before the start to after the end ({} packets left, all to addresses on the list)",
            counts.left_the_wall
        ),
        Proof::GotOut(count) => format!(
            "stayed inside: NO, {count} packets to addresses that are not on the list left the wall"
        ),
        Proof::NotProven(reasons) => format!(
            "stayed inside: not proven ({})",
            reasons
                .iter()
                .map(|reason| clean(reason))
                .collect::<Vec<_>>()
                .join("; ")
        ),
    }
}

/// The exit code of a run. The code of the program only counts when nothing else is to be said.
#[must_use]
pub fn exit_code(
    proof: &Proof,
    stopped_by_scope: bool,
    got_out: bool,
    program: Option<i32>,
    record_failed: bool,
) -> i32 {
    if *proof != Proof::Inside || stopped_by_scope || got_out {
        return crate::EXIT_NOT_PROVEN;
    }
    if record_failed {
        return crate::EXIT_RECORD_FAILED;
    }
    program.unwrap_or(crate::EXIT_NOT_PROVEN)
}

#[must_use]
pub fn proof_name(proof: &Proof) -> &'static str {
    match proof {
        Proof::Inside => "inside",
        Proof::GotOut(_) => "got-out",
        Proof::NotProven(_) => "not-proven",
    }
}

#[derive(Clone, Debug)]
pub struct StartFacts<'a> {
    pub program: Option<&'a std::ffi::OsStr>,
    pub arguments: usize,
    pub user: Option<&'a str>,
    pub now: Timestamp,
    pub close_at: Timestamp,
}

#[must_use]
pub fn start_event(
    scope: &Scope,
    policy: &Policy,
    resolved: &Resolved,
    facts: &StartFacts<'_>,
) -> Value {
    let program = facts.program.map_or_else(String::new, |name| {
        clean(
            &std::path::Path::new(name)
                .file_name()
                .unwrap_or(name)
                .to_string_lossy(),
        )
    });
    json!({
        "event": "start",
        "time": facts.now.to_string(),
        "tool": "scopewall",
        "version": env!("CARGO_PKG_VERSION"),
        "scope": {
            "name": clean(&scope.name),
            "agreed_by": clean(&scope.agreed_by),
            "until": scope.until.to_string(),
            "hours": scope.hours.as_ref().map(|hours| hours.text().to_owned()),
            "timezone": scope.timezone,
            "rate": scope.rate,
            "entries": scope.allow.iter().map(|entry| clean(&entry.label())).collect::<Vec<_>>(),
            "denied": scope.deny.iter().map(|entry| clean(&entry.label())).collect::<Vec<_>>(),
        },
        "closes": facts.close_at.to_string(),
        "program": program,
        "arguments": facts.arguments,
        "user": facts.user.map(clean),
        "reachable_ranges": policy.allowed().all_spans().len(),
        "names": resolved.allow.keys().map(|name| clean(name)).collect::<Vec<_>>(),
    })
}

#[derive(Clone, Debug)]
pub struct EndFacts<'a> {
    pub program_exit: Option<i32>,
    pub stopped_by_scope: bool,
    pub stopped_by_signal: bool,
    pub proof: &'a Proof,
    pub counts: &'a Counts,
    pub rate_dropped: Option<u64>,
    pub invalid_dropped: Option<u64>,
    pub truncated: bool,
    pub time: Timestamp,
}

#[must_use]
pub fn end_event(facts: &EndFacts<'_>) -> Value {
    json!({
        "event": "end",
        "time": facts.time.to_string(),
        "program_exit": facts.program_exit,
        "stopped_by_scope": facts.stopped_by_scope,
        "stopped_by_signal": facts.stopped_by_signal,
        "proof": proof_name(facts.proof),
        "reasons": match facts.proof { Proof::NotProven(reasons) => reasons.iter().map(|reason| clean(reason)).collect(), _ => Vec::new() },
        "allowed_connections": facts.counts.allowed,
        "refused_connections": facts.counts.refused,
        "rate_dropped": facts.rate_dropped,
        "invalid_dropped": facts.invalid_dropped,
        "packets_from_program": facts.counts.from_program,
        "packets_left_the_wall": facts.counts.left_the_wall,
        "record_truncated": facts.truncated,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::flows::Proto;
    use std::net::IpAddr;

    fn scope() -> Scope {
        Scope::parse(
            "name = \"Acme \\\"2026\\\"\"\nagreed_by = \"J\"\nuntil = 2027-01-31T18:00:00+01:00\nallow = [\"10.20.0.0/16\", \"192.0.2.0/24\", \"a.example\", \"b.example\"]\ndeny = [\"10.20.0.7\", \"10.20.0.8\", \"10.20.0.9\", \"10.20.0.10\", \"c.example\"]\n",
        )
        .unwrap()
    }

    fn target(address: &str, port: u16) -> Target {
        Target {
            proto: Proto::Tcp,
            destination: Some(address.parse::<IpAddr>().unwrap()),
            port: Some(port),
        }
    }

    fn data(groups: Vec<(Target, u64)>, refused: u64) -> WallFinal {
        WallFinal {
            counts: Counts {
                refused,
                ..Counts::default()
            },
            program_frames_counted_by_kernel: Some(0),
            program_frames_lost_by_kernel: Some(0),
            uplink_frames_counted_by_kernel: Some(0),
            groups: groups
                .into_iter()
                .map(|(target, count)| GroupWire {
                    target,
                    verdict: Verdict::Refused,
                    count,
                })
                .collect(),
            other_groups: 0,
            violations: Vec::new(),
            rate_dropped: None,
            invalid_dropped: None,
            watch_dropped: None,
            names: Vec::new(),
            closed_by_the_wall: false,
        }
    }

    #[test]
    fn the_header_counts_what_the_file_says() {
        assert_eq!(
            header(&scope()),
            "scope \"Acme \"2026\"\": 2 ranges, 2 names, not 10.20.0.7, 10.20.0.8, 10.20.0.9 and 2 more, until 2027-01-31 18:00+01:00"
        );
    }

    #[test]
    fn counts_agree_with_their_noun() {
        assert_eq!(counted(0, "name", "names"), "0 names");
        assert_eq!(counted(1, "name", "names"), "1 name");
        assert_eq!(counted(2, "name", "names"), "2 names");
    }

    #[test]
    fn one_range_and_one_name_are_written_in_the_singular() {
        let scope = Scope::parse("name = \"x\"\nagreed_by = \"y\"\nuntil = 2027-01-31T18:00:00+01:00\nallow = [\"10.20.0.0/16\", \"a.example\"]\n").unwrap();
        assert_eq!(
            header(&scope),
            "scope \"x\": 1 range, 1 name, until 2027-01-31 18:00+01:00"
        );
    }

    #[test]
    fn the_refused_line_names_the_largest_first() {
        let line = refused_line(Some(&data(
            vec![(target("1.1.1.1", 53), 3), (target("203.0.113.9", 443), 38)],
            41,
        )));
        assert_eq!(
            line,
            "refused 41 connections: 203.0.113.9:443 (38), 1.1.1.1:53 (3)"
        );
        assert_eq!(
            refused_line(Some(&data(vec![], 0))),
            "refused 0 connections"
        );
        assert!(
            refused_line(Some(&data(vec![(target("1.1.1.1", 53), 1)], 1)))
                .starts_with("refused 1 connection:")
        );
        assert!(refused_line(None).contains("did not report"));
    }

    #[test]
    fn a_long_list_says_how_many_are_not_shown() {
        let groups: Vec<(Target, u64)> = (1..=9u8)
            .map(|i| (target(&format!("203.0.113.{i}"), 80), 10 - u64::from(i)))
            .collect();
        let line = refused_line(Some(&data(groups, 45)));
        assert!(line.contains(", and 4 more"), "{line}");
    }

    #[test]
    fn too_many_to_keep_apart_is_said() {
        let mut many = data(vec![(target("1.1.1.1", 53), 1)], 1);
        many.counts.approximate = true;
        assert!(refused_line(Some(&many)).contains("not of connections"));
    }

    #[test]
    fn the_proof_line_never_says_more_than_was_seen() {
        let counts = Counts {
            left_the_wall: 12,
            ..Counts::default()
        };
        assert!(proof_text(&Proof::Inside, &counts).starts_with(
            "stayed inside: yes, as far as the own network of the program goes, watched from before the start to after the end (12 packets"
        ));
        assert!(proof_text(&Proof::GotOut(2), &counts).starts_with("stayed inside: NO, 2 packets"));
        let text = proof_text(
            &Proof::NotProven(vec!["a\u{1b}".to_owned(), "b".to_owned()]),
            &counts,
        );
        assert_eq!(text, "stayed inside: not proven (a\\u{001b}; b)");
    }

    #[test]
    fn the_exit_code_of_the_program_only_counts_when_all_is_well() {
        assert_eq!(exit_code(&Proof::Inside, false, false, Some(7), false), 7);
        assert_eq!(exit_code(&Proof::Inside, false, false, Some(0), false), 0);
        assert_eq!(exit_code(&Proof::Inside, false, false, None, false), 71);
        assert_eq!(exit_code(&Proof::Inside, true, false, Some(0), false), 71);
        assert_eq!(exit_code(&Proof::Inside, false, true, Some(0), false), 71);
        assert_eq!(
            exit_code(&Proof::NotProven(vec![]), false, false, Some(0), false),
            71
        );
        assert_eq!(
            exit_code(&Proof::GotOut(1), false, false, Some(0), false),
            71
        );
        assert_eq!(exit_code(&Proof::Inside, false, false, Some(0), true), 72);
        assert_eq!(exit_code(&Proof::Inside, false, false, Some(9), true), 72);
        assert_eq!(
            exit_code(&Proof::GotOut(1), false, false, Some(0), true),
            71
        );
    }

    #[test]
    fn the_start_and_end_events_hold_no_arguments_and_no_secrets() {
        let scope = scope();
        let policy = Policy::new(&scope, &Resolved::default());
        let now: Timestamp = "2027-01-10T23:00:00Z".parse().unwrap();
        let facts = StartFacts {
            program: Some(std::ffi::OsStr::new("/usr/bin/nmap")),
            arguments: 6,
            user: Some("tester"),
            now,
            close_at: now,
        };
        let event = start_event(&scope, &policy, &Resolved::default(), &facts);
        assert_eq!(event["program"], "nmap");
        assert_eq!(event["arguments"], 6);
        assert!(!event.to_string().contains("/usr/bin"));
        let counts = Counts {
            allowed: 3,
            refused: 4,
            ..Counts::default()
        };
        let end = end_event(&EndFacts {
            program_exit: Some(0),
            stopped_by_scope: false,
            stopped_by_signal: false,
            proof: &Proof::NotProven(vec!["x".to_owned()]),
            counts: &counts,
            rate_dropped: Some(2),
            invalid_dropped: None,
            truncated: false,
            time: now,
        });
        assert_eq!(end["proof"], "not-proven");
        assert_eq!(end["reasons"][0], "x");
        assert_eq!(end["refused_connections"], 4);
        assert_eq!(end["rate_dropped"], 2);
    }

    #[test]
    fn the_reason_of_a_decision_is_plain() {
        assert_eq!(reason_text(&Decision::NotListed), "not on the list");
        assert_eq!(
            reason_text(&Decision::Special("loopback")),
            "a loopback address"
        );
        assert_eq!(
            reason_text(&Decision::Denied {
                by: "x".to_owned(),
                also_allowed_by: None
            }),
            "denied by x"
        );
    }
}
