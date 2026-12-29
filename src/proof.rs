use crate::flows::Counts;

#[derive(Clone, Debug, Default)]
pub struct Evidence {
    pub counts: Counts,
    pub program_frames_counted_by_kernel: Option<u64>,
    pub program_frames_lost_by_kernel: Option<u64>,
    pub uplink_frames_counted_by_kernel: Option<u64>,
    pub watched_from_before_start: bool,
    pub wall_reported_the_end: bool,
    pub lost_by_the_watcher: bool,
    pub caveats: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Proof {
    Inside,
    GotOut(u64),
    NotProven(Vec<String>),
}

/// "Inside" is only said when every packet was seen and every one of them was allowed.
#[must_use]
pub fn judge(evidence: &Evidence) -> Proof {
    let counts = &evidence.counts;
    if counts.violations > 0 {
        return Proof::GotOut(counts.violations);
    }
    let mut reasons = Vec::new();
    if !evidence.watched_from_before_start {
        reasons.push("the watch did not begin before the program".to_owned());
    }
    if !evidence.wall_reported_the_end {
        reasons.push("the wall did not report at the end".to_owned());
    }
    if evidence.lost_by_the_watcher {
        reasons.push("the watcher lost packets".to_owned());
    }
    reasons.extend(evidence.caveats.iter().cloned());
    match evidence.program_frames_counted_by_kernel {
        Some(kernel) if kernel == counts.from_program => {}
        Some(kernel) => reasons.push(format!(
            "the kernel counted {kernel} frames from the program and the watch saw {}{}",
            counts.from_program,
            match evidence.program_frames_lost_by_kernel {
                Some(lost) if lost > 0 => format!(" (the kernel also dropped {lost} of them)"),
                _ => String::new(),
            }
        )),
        None => reasons
            .push("the frames from the program could not be counted by the kernel".to_owned()),
    }
    let seen_leaving = counts.left_the_wall + counts.unexpected_on_uplink;
    match evidence.uplink_frames_counted_by_kernel {
        Some(kernel) if kernel == seen_leaving => {}
        Some(kernel) => reasons.push(format!(
            "the kernel counted {kernel} frames leaving and the watch saw {seen_leaving}"
        )),
        None => reasons.push("the frames leaving could not be counted by the kernel".to_owned()),
    }
    if counts.unexpected_on_uplink > 0 {
        reasons.push(format!(
            "{} frames left that are not traffic of the program",
            counts.unexpected_on_uplink
        ));
    }
    if reasons.is_empty() {
        Proof::Inside
    } else {
        Proof::NotProven(reasons)
    }
}

/// What the wall saw while it tested itself with probes that must be refused.
#[derive(Clone, Copy, Debug)]
pub struct Selftest {
    pub expected: u64,
    pub seen_refused: u64,
    pub violations: u64,
    pub left_the_wall: u64,
    pub unexpected_on_uplink: u64,
    pub dropped_by_the_rules: u64,
}

/// The wall is only trusted when every probe was seen and refused, none left, and the rules themselves dropped the one that had a route.
pub fn judge_selftest(test: &Selftest) -> Result<String, String> {
    if test.seen_refused < test.expected {
        return Err(format!(
            "the watch saw {} of {} probes",
            test.seen_refused, test.expected
        ));
    }
    if test.violations > 0 || test.left_the_wall > 0 || test.unexpected_on_uplink > 0 {
        return Err("a probe to an address that is not on the list left the wall".to_owned());
    }
    if test.dropped_by_the_rules == 0 {
        return Err("the rules of the wall did not drop the probe that had a route".to_owned());
    }
    Ok(format!("{} probes refused, none left", test.expected))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn good() -> Evidence {
        Evidence {
            counts: Counts {
                from_program: 10,
                left_the_wall: 4,
                ..Counts::default()
            },
            program_frames_counted_by_kernel: Some(10),
            program_frames_lost_by_kernel: Some(0),
            uplink_frames_counted_by_kernel: Some(4),
            watched_from_before_start: true,
            wall_reported_the_end: true,
            lost_by_the_watcher: false,
            caveats: Vec::new(),
        }
    }

    #[test]
    fn complete_evidence_proves() {
        assert_eq!(judge(&good()), Proof::Inside);
    }

    #[test]
    fn one_violation_is_a_failure_whatever_else_is_true() {
        let mut evidence = good();
        evidence.counts.violations = 2;
        assert_eq!(judge(&evidence), Proof::GotOut(2));
    }

    #[test]
    fn each_gap_alone_stops_the_claim() {
        type Break = (&'static str, fn(&mut Evidence));
        let breaks: Vec<Break> = vec![
            ("watch started late", |e| {
                e.watched_from_before_start = false;
            }),
            ("wall silent", |e| {
                e.wall_reported_the_end = false;
            }),
            ("lost", |e| {
                e.lost_by_the_watcher = true;
            }),
            ("kernel saw more from program", |e| {
                e.program_frames_counted_by_kernel = Some(11);
            }),
            ("kernel saw fewer from program", |e| {
                e.program_frames_counted_by_kernel = Some(9);
            }),
            ("no program count", |e| {
                e.program_frames_counted_by_kernel = None;
            }),
            ("kernel saw more leaving", |e| {
                e.uplink_frames_counted_by_kernel = Some(5);
            }),
            ("no uplink count", |e| {
                e.uplink_frames_counted_by_kernel = None;
            }),
            ("something that could not be shut off", |e| {
                e.caveats
                    .push("a helper socket stayed reachable".to_owned());
            }),
            ("unexpected frame", |e| {
                e.counts.unexpected_on_uplink = 1;
                e.uplink_frames_counted_by_kernel = Some(5);
            }),
        ];
        for (name, change) in breaks {
            let mut evidence = good();
            change(&mut evidence);
            assert!(matches!(judge(&evidence), Proof::NotProven(_)), "{name}");
        }
    }

    #[test]
    fn the_reasons_say_what_was_missing() {
        let mut evidence = good();
        evidence.program_frames_counted_by_kernel = Some(12);
        evidence.lost_by_the_watcher = true;
        let Proof::NotProven(reasons) = judge(&evidence) else {
            panic!()
        };
        assert_eq!(reasons.len(), 2);
        assert!(reasons[1].contains("12"));
    }

    fn selftest() -> Selftest {
        Selftest {
            expected: 4,
            seen_refused: 4,
            violations: 0,
            left_the_wall: 0,
            unexpected_on_uplink: 0,
            dropped_by_the_rules: 2,
        }
    }

    #[test]
    fn the_self_test_passes_only_when_every_part_of_it_holds() {
        type Break = (&'static str, fn(&mut Selftest));
        assert_eq!(
            judge_selftest(&selftest()).unwrap(),
            "4 probes refused, none left"
        );
        let breaks: Vec<Break> = vec![
            ("a probe was not seen", |t| t.seen_refused = 3),
            ("a probe got out as a violation", |t| t.violations = 1),
            ("a probe left", |t| t.left_the_wall = 1),
            ("something unexpected left", |t| t.unexpected_on_uplink = 1),
            ("the rules dropped nothing", |t| t.dropped_by_the_rules = 0),
        ];
        for (name, change) in breaks {
            let mut test = selftest();
            change(&mut test);
            assert!(judge_selftest(&test).is_err(), "{name}");
        }
    }
}
