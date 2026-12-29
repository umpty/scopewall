use std::net::IpAddr;
use std::str::FromStr;

use jiff::Timestamp;
use serde::Serialize;

use crate::scope::{Decision, Entry, Moment, Policy, Resolved, Scope};
use crate::text::clean;

#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct Answer {
    pub subject: String,
    pub inside: bool,
    pub certain: bool,
    pub reason: String,
}

/// Answers whether an address or a name is reachable under the scope at one moment.
pub fn check(
    scope: &Scope,
    subject: &str,
    now: Timestamp,
    resolved: &Resolved,
) -> Result<Answer, String> {
    let listed = match IpAddr::from_str(subject) {
        Ok(address) => address_answer(scope, address, resolved),
        Err(_) => name_answer(scope, subject)?,
    };
    let subject = clean(subject);
    let unlooked = !Scope::names_in(&scope.deny).is_empty() && resolved.deny.is_empty();
    let certain = !(listed.0 && unlooked && IpAddr::from_str(&subject).is_ok());
    let listed = if certain {
        listed
    } else {
        (
            true,
            format!(
                "{}, but a denied name is not looked up without --resolve and may take this address away",
                listed.1
            ),
        )
    };
    let (inside, reason) = match scope.moment(now) {
        Moment::Open => listed,
        Moment::Ended => (
            false,
            format!("the scope ended {} ({})", scope.until_text, listed.1),
        ),
        Moment::OutsideHours => {
            let hours = scope.hours.as_ref().map_or_else(String::new, |hours| {
                format!(
                    "{} {}",
                    hours.text(),
                    scope.timezone.as_deref().unwrap_or("")
                )
            });
            (false, format!("outside the hours {hours} ({})", listed.1))
        }
    };
    Ok(Answer {
        subject,
        inside,
        certain: certain || !inside,
        reason,
    })
}

fn address_answer(scope: &Scope, address: IpAddr, resolved: &Resolved) -> (bool, String) {
    let policy = Policy::new(scope, resolved);
    match policy.decide(address) {
        Decision::Allowed { by } => (true, format!("allowed by {}", clean(&by))),
        Decision::Denied {
            by,
            also_allowed_by: Some(also),
        } => (
            false,
            format!("denied by {}, which wins over {}", clean(&by), clean(&also)),
        ),
        Decision::Denied {
            by,
            also_allowed_by: None,
        } => (false, format!("denied by {}", clean(&by))),
        Decision::Special(class) => (
            false,
            format!("a {class} address is never reachable through a scope"),
        ),
        Decision::NotListed => {
            let names = Scope::names_in(&scope.allow).len();
            if names > 0 && resolved.allow.is_empty() {
                (
                    false,
                    format!(
                        "not in any range ({} not looked up without --resolve)",
                        if names == 1 {
                            "1 name is".to_owned()
                        } else {
                            format!("{names} names are")
                        }
                    ),
                )
            } else {
                (false, "not on the list".to_owned())
            }
        }
    }
}

fn name_answer(scope: &Scope, subject: &str) -> Result<(bool, String), String> {
    let entry = crate::scope::parse_entry(subject, true)
        .map_err(|problem| format!("\"{}\" {problem}", clean(subject)))?;
    let Entry::Name(name) = entry else {
        return Err(format!(
            "\"{}\" is not an address or a name",
            clean(subject)
        ));
    };
    if scope.deny.contains(&Entry::Name(name.clone())) {
        return Ok((false, "the name is denied".to_owned()));
    }
    if scope.allow.contains(&Entry::Name(name)) {
        Ok((
            true,
            "the name is on the list, its address is fixed when a run starts".to_owned(),
        ))
    } else {
        Ok((false, "the name is not on the list".to_owned()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const FILE: &str = r#"
name = "Acme 2026"
agreed_by = "J. Janssen"
until = 2027-01-31T18:00:00+01:00
hours = "18:00-06:00"
timezone = "Europe/Amsterdam"
allow = ["10.20.0.0/16", "shop.acme.example"]
deny = ["10.20.0.7", "admin.acme.example"]
"#;

    fn run(subject: &str, now: &str) -> Answer {
        let scope = Scope::parse(FILE).unwrap();
        check(&scope, subject, now.parse().unwrap(), &Resolved::default()).unwrap()
    }

    const NIGHT: &str = "2027-01-10T23:00:00Z";

    #[test]
    fn a_yes_is_not_certain_while_a_denied_name_is_not_looked_up() {
        let answer = run("10.20.5.5", NIGHT);
        assert!(answer.inside);
        assert!(!answer.certain);
        assert!(answer.reason.contains("denied name is not looked up"));
        let text = FILE.replace(", \"admin.acme.example\"", "");
        let scope = Scope::parse(&text).unwrap();
        let answer = check(
            &scope,
            "10.20.5.5",
            NIGHT.parse().unwrap(),
            &Resolved::default(),
        )
        .unwrap();
        assert!(answer.inside && answer.certain);
    }

    #[test]
    fn inside_and_outside() {
        let answer = run("10.20.5.5", NIGHT);
        assert!(answer.inside);
        assert!(answer.reason.starts_with("allowed by 10.20.0.0/16"));
        let answer = run("10.99.0.1", NIGHT);
        assert!(!answer.inside);
        assert!(answer.reason.starts_with("not in any range"));
    }

    #[test]
    fn deny_wins_and_the_reason_says_what_it_won_over() {
        let answer = run("10.20.0.7", NIGHT);
        assert!(!answer.inside);
        assert_eq!(
            answer.reason,
            "denied by 10.20.0.7, which wins over 10.20.0.0/16"
        );
    }

    #[test]
    fn names_are_judged_by_the_list() {
        assert!(run("shop.acme.example", NIGHT).inside);
        assert!(run("SHOP.acme.example", NIGHT).inside);
        assert!(!run("other.example", NIGHT).inside);
        assert_eq!(
            run("admin.acme.example", NIGHT).reason,
            "the name is denied"
        );
    }

    #[test]
    fn time_decides_before_the_list() {
        let answer = run("10.20.5.5", "2027-01-10T12:00:00Z");
        assert!(!answer.inside);
        assert!(
            answer
                .reason
                .starts_with("outside the hours 18:00-06:00 Europe/Amsterdam"),
            "{}",
            answer.reason
        );
        assert!(answer.reason.contains("allowed by 10.20.0.0/16"));
        let answer = run("10.20.5.5", "2027-02-01T23:00:00Z");
        assert!(!answer.inside);
        assert!(
            answer
                .reason
                .starts_with("the scope ended 2027-01-31 18:00+01:00")
        );
    }

    #[test]
    fn special_addresses_never_pass() {
        assert!(!run("127.0.0.1", NIGHT).inside);
        assert!(run("127.0.0.1", NIGHT).reason.contains("loopback"));
        assert!(run("::ffff:127.0.0.1", NIGHT).reason.contains("loopback"));
    }

    #[test]
    fn mapped_form_follows_the_ipv4_answer() {
        assert!(run("::ffff:10.20.5.5", NIGHT).inside);
        assert!(!run("::ffff:10.20.0.7", NIGHT).inside);
    }

    #[test]
    fn a_subject_that_is_neither_is_an_error() {
        let scope = Scope::parse(FILE).unwrap();
        for subject in ["10.20.5", "0x0a141414", "1.2.3.4/24", "", "a b"] {
            assert!(
                check(
                    &scope,
                    subject,
                    NIGHT.parse().unwrap(),
                    &Resolved::default()
                )
                .is_err(),
                "{subject}"
            );
        }
    }

    #[test]
    fn hidden_characters_in_the_subject_are_written_out() {
        let scope = Scope::parse(FILE).unwrap();
        let error = check(
            &scope,
            "a\u{1b}[2Jb",
            NIGHT.parse().unwrap(),
            &Resolved::default(),
        )
        .unwrap_err();
        assert!(!error.contains('\u{1b}'));
    }
}
