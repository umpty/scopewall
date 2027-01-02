use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use serde::{Deserialize, Serialize};

use crate::addrplan::Plan;
use crate::flows::{Counts, Event, Target, Verdict};
use crate::ranges::{Family, Span, SpanSet};

/// The parts of this machine that talk to each other are separate processes. They speak in lines of JSON.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SpanWire {
    pub v6: bool,
    pub lo: String,
    pub hi: String,
}

#[must_use]
pub fn spans_to_wire(set: &SpanSet) -> Vec<SpanWire> {
    set.all_spans()
        .iter()
        .map(|span| SpanWire {
            v6: span.family == Family::V6,
            lo: span.lo.to_string(),
            hi: span.hi.to_string(),
        })
        .collect()
}

pub fn spans_from_wire(list: &[SpanWire]) -> Result<SpanSet, String> {
    let mut set = SpanSet::new();
    for item in list {
        let family = if item.v6 { Family::V6 } else { Family::V4 };
        let lo: u128 = item.lo.parse().map_err(|_| "bad span".to_owned())?;
        let hi: u128 = item.hi.parse().map_err(|_| "bad span".to_owned())?;
        if lo > hi || hi > family.max() {
            return Err("bad span".to_owned());
        }
        set.add(Span { family, lo, hi });
    }
    Ok(set)
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct WallConfig {
    pub host_interface: String,
    pub plan: Plan,
    pub allowed: Vec<SpanWire>,
    pub rate: Option<u32>,
    pub close_at_ms: i64,
    pub pinned: BTreeMap<String, Vec<IpAddr>>,
    pub sentinel_v4: Ipv4Addr,
    pub sentinel_v6: Option<Ipv6Addr>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "msg", rename_all = "snake_case")]
pub enum ToWall {
    Link { jail_pid: i32, host_pid: i32 },
    SelftestPrepare,
    SelftestCheck,
    Close,
    Finish,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct GroupWire {
    pub target: Target,
    pub verdict: Verdict,
    pub count: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct WallFinal {
    pub counts: Counts,
    pub program_frames_counted_by_kernel: Option<u64>,
    pub program_frames_lost_by_kernel: Option<u64>,
    pub uplink_frames_counted_by_kernel: Option<u64>,
    pub groups: Vec<GroupWire>,
    pub other_groups: u64,
    pub violations: Vec<Target>,
    pub rate_dropped: Option<u64>,
    pub invalid_dropped: Option<u64>,
    pub watch_dropped: Option<u64>,
    pub names: Vec<(String, String, u64)>,
    pub closed_by_the_wall: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "msg", rename_all = "snake_case")]
pub enum FromWall {
    Ready,
    Linked,
    SelftestPrepared,
    SelftestChecked { ok: bool, detail: String },
    Event { event: Event },
    Name { name: String, outcome: String },
    Closed,
    Final { data: Box<WallFinal> },
    Failed { reason: String },
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct UserSpec {
    pub uid: u32,
    pub gid: u32,
    pub name: String,
    pub home: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct JailConfig {
    pub user: Option<UserSpec>,
    pub hide: Vec<String>,
    pub resolver_v4: Ipv4Addr,
    pub resolver_v6: Option<Ipv6Addr>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "msg", rename_all = "snake_case")]
pub enum ToJail {
    Net { plan: Plan },
    SelftestSend { v4: Ipv4Addr, v6: Option<Ipv6Addr> },
    Go,
    Stop { kill: bool },
    Signal { number: i32 },
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "msg", rename_all = "snake_case")]
pub enum FromJail {
    Ready,
    Configured {
        caveats: Vec<String>,
        remarks: Vec<String>,
    },
    SelftestSent,
    Started {
        init_pid: i32,
    },
    Exited {
        code: i32,
    },
    Failed {
        reason: String,
    },
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spans_survive_the_wire() {
        let mut set = SpanSet::new();
        set.add(Span::from_prefix("10.0.0.0".parse().unwrap(), 8).unwrap());
        set.add(Span::from_prefix("2001:db8::".parse().unwrap(), 32).unwrap());
        let wire = serde_json::to_string(&spans_to_wire(&set)).unwrap();
        let back: Vec<SpanWire> = serde_json::from_str(&wire).unwrap();
        assert_eq!(spans_from_wire(&back).unwrap(), set);
    }

    #[test]
    fn bad_spans_are_refused() {
        let bad = [
            SpanWire {
                v6: false,
                lo: "5".to_owned(),
                hi: "4".to_owned(),
            },
            SpanWire {
                v6: false,
                lo: "0".to_owned(),
                hi: "4294967296".to_owned(),
            },
            SpanWire {
                v6: false,
                lo: "x".to_owned(),
                hi: "1".to_owned(),
            },
        ];
        for item in bad {
            assert!(spans_from_wire(&[item]).is_err());
        }
    }

    #[test]
    fn messages_are_tagged_lines() {
        let line = serde_json::to_string(&ToWall::Link {
            jail_pid: 4,
            host_pid: 2,
        })
        .unwrap();
        assert_eq!(line, r#"{"msg":"link","jail_pid":4,"host_pid":2}"#);
        let back: FromJail = serde_json::from_str(r#"{"msg":"exited","code":3}"#).unwrap();
        assert!(matches!(back, FromJail::Exited { code: 3 }));
        assert!(serde_json::from_str::<ToJail>(r#"{"msg":"nonsense"}"#).is_err());
    }
}
