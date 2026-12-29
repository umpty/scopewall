use std::collections::BTreeMap;
use std::net::IpAddr;
use std::str::FromStr;

use jiff::Timestamp;
use jiff::tz::{Offset, TimeZone};

use crate::clock::Hours;
use crate::ranges::{Family, PrefixError, Span, SpanSet, canonical};
use crate::text::{clean, has_hidden};

pub const MAX_FILE_BYTES: usize = 256 * 1024;
const MAX_ENTRIES: usize = 2000;
const MAX_TEXT: usize = 100;
const MIN_PREFIX_V4: u8 = 8;
const MIN_PREFIX_V6: u8 = 32;
const KNOWN_KEYS: [&str; 8] = [
    "name",
    "agreed_by",
    "until",
    "hours",
    "timezone",
    "allow",
    "deny",
    "rate",
];

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Entry {
    Net { text: String, span: Span },
    Name(String),
}

impl Entry {
    #[must_use]
    pub fn label(&self) -> String {
        match self {
            Entry::Net { text, .. } => text.clone(),
            Entry::Name(name) => name.clone(),
        }
    }
}

#[derive(Clone, Debug)]
pub struct Scope {
    pub name: String,
    pub agreed_by: String,
    pub until: Timestamp,
    pub until_text: String,
    pub hours: Option<Hours>,
    pub timezone: Option<String>,
    pub allow: Vec<Entry>,
    pub deny: Vec<Entry>,
    pub rate: Option<u32>,
    pub lines: BTreeMap<(bool, String), usize>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Moment {
    Open,
    Ended,
    OutsideHours,
}

impl Scope {
    /// Reads a scope file. Every problem found is returned, not only the first.
    pub fn parse(text: &str) -> Result<Scope, Vec<String>> {
        if text.len() > MAX_FILE_BYTES {
            return Err(vec![format!(
                "the scope file is larger than {} KiB",
                MAX_FILE_BYTES / 1024
            )]);
        }
        let table: toml::Table = match toml::from_str(text) {
            Ok(table) => table,
            Err(error) => {
                let line = error.span().map_or(1, |span| {
                    text.get(..span.start).unwrap_or("").matches('\n').count() + 1
                });
                return Err(vec![format!("line {line}: {}", clean(error.message()))]);
            }
        };
        let mut problems = Vec::new();
        for key in table.keys() {
            if !KNOWN_KEYS.contains(&key.as_str()) {
                problems.push(format!("unknown key \"{}\"{}", clean(key), suggestion(key)));
            }
        }
        let name = plain_text(&table, "name", &mut problems);
        let agreed_by = plain_text(&table, "agreed_by", &mut problems);
        let (until, until_text) = until_of(&table, &mut problems).unzip();
        let timezone = optional_text(&table, "timezone", &mut problems);
        let hours = match optional_text(&table, "hours", &mut problems) {
            None => {
                if timezone.is_some() {
                    problems.push("timezone is set but hours is not".to_owned());
                }
                None
            }
            Some(hours) => match timezone.as_deref() {
                None => {
                    problems.push(
                        "hours needs a timezone, such as timezone = \"Europe/Amsterdam\""
                            .to_owned(),
                    );
                    None
                }
                Some(zone) => match Hours::parse(&hours, zone) {
                    Ok(parsed) => Some(parsed),
                    Err(problem) => {
                        problems.push(problem);
                        None
                    }
                },
            },
        };
        let mut lines = BTreeMap::new();
        let allow = entries_of(&table, "allow", true, text, &mut lines, &mut problems);
        let deny = entries_of(&table, "deny", false, text, &mut lines, &mut problems);
        if allow.is_empty() && !problems.iter().any(|p| p.starts_with("allow")) {
            problems.push("allow is empty: nothing would be reachable".to_owned());
        }
        let rate = rate_of(&table, &mut problems);
        if !problems.is_empty() {
            return Err(problems);
        }
        match (name, agreed_by, until, until_text) {
            (Some(name), Some(agreed_by), Some(until), Some(until_text)) => Ok(Scope {
                name,
                agreed_by,
                until,
                until_text,
                hours,
                timezone,
                allow,
                deny,
                rate,
                lines,
            }),
            _ => Err(vec!["the scope file is incomplete".to_owned()]),
        }
    }

    /// Reads a scope file that only its owner can change, so that nobody can widen it behind the back of the one who agreed to it.
    pub fn load(path: &std::path::Path) -> Result<Scope, crate::error::Error> {
        use std::io::Read;
        use std::os::unix::fs::MetadataExt;
        let shown = clean(&path.display().to_string());
        let file = std::fs::File::open(path).map_err(|error| {
            crate::error::Error::Scope(format!(
                "cannot open the scope file {shown}: {}",
                clean(&error.to_string())
            ))
        })?;
        let metadata = file.metadata().map_err(|error| {
            crate::error::Error::Scope(format!(
                "cannot inspect the scope file {shown}: {}",
                clean(&error.to_string())
            ))
        })?;
        if !metadata.is_file() {
            return Err(crate::error::Error::Scope(format!("{shown} is not a file")));
        }
        if metadata.mode() & 0o022 != 0 {
            return Err(crate::error::Error::Scope(format!(
                "{shown} can be changed by others: take that right away with chmod go-w"
            )));
        }
        let mut bytes = Vec::new();
        file.take(MAX_FILE_BYTES as u64 + 1)
            .read_to_end(&mut bytes)
            .map_err(|error| {
                crate::error::Error::Scope(format!(
                    "cannot read the scope file {shown}: {}",
                    clean(&error.to_string())
                ))
            })?;
        let text = String::from_utf8(bytes)
            .map_err(|_| crate::error::Error::Scope(format!("{shown} is not UTF-8 text")))?;
        Scope::parse(&text).map_err(|problems| {
            let list: Vec<String> = problems
                .iter()
                .map(|problem| format!("  {problem}"))
                .collect();
            crate::error::Error::Scope(format!(
                "the scope file {shown} has {} problem{}:\n{}",
                problems.len(),
                if problems.len() == 1 { "" } else { "s" },
                list.join("\n")
            ))
        })
    }

    #[must_use]
    pub fn moment(&self, now: Timestamp) -> Moment {
        if now >= self.until {
            Moment::Ended
        } else if self
            .hours
            .as_ref()
            .is_some_and(|hours| !hours.contains(now))
        {
            Moment::OutsideHours
        } else {
            Moment::Open
        }
    }

    /// When the scope stops being open for a run that starts at `now`.
    #[must_use]
    pub fn closes_at(&self, now: Timestamp) -> Timestamp {
        match self.hours.as_ref().and_then(|hours| hours.window_end(now)) {
            Some(end) => end.min(self.until),
            None => self.until,
        }
    }

    #[must_use]
    pub fn names_in(list: &[Entry]) -> Vec<String> {
        list.iter()
            .filter_map(|entry| match entry {
                Entry::Name(name) => Some(name.clone()),
                Entry::Net { .. } => None,
            })
            .collect()
    }

    #[must_use]
    pub fn ranges(&self) -> usize {
        self.allow
            .iter()
            .filter(|entry| matches!(entry, Entry::Net { .. }))
            .count()
    }
}

fn suggestion(key: &str) -> &'static str {
    match key {
        "allowed" | "scope" | "targets" | "include" => ", did you mean allow?",
        "denied" | "exclude" | "except" => ", did you mean deny?",
        "end" | "expires" | "valid_until" | "until_date" => ", did you mean until?",
        "limit" | "rps" | "rate_limit" => ", did you mean rate?",
        "tz" | "zone" | "time_zone" => ", did you mean timezone?",
        _ => "",
    }
}

fn plain_text(table: &toml::Table, key: &str, problems: &mut Vec<String>) -> Option<String> {
    match table.get(key) {
        None => {
            problems.push(format!("{key} is missing"));
            None
        }
        Some(toml::Value::String(text)) => {
            let text = text.trim();
            if text.is_empty() {
                problems.push(format!("{key} is empty"));
                None
            } else if text.chars().count() > MAX_TEXT {
                problems.push(format!("{key} is longer than {MAX_TEXT} characters"));
                None
            } else if has_hidden(text) {
                problems.push(format!("{key} holds a control or invisible character"));
                None
            } else {
                Some(text.to_owned())
            }
        }
        Some(_) => {
            problems.push(format!("{key} must be text"));
            None
        }
    }
}

fn optional_text(table: &toml::Table, key: &str, problems: &mut Vec<String>) -> Option<String> {
    match table.get(key) {
        None => None,
        Some(toml::Value::String(text)) => Some(text.clone()),
        Some(_) => {
            problems.push(format!("{key} must be text"));
            None
        }
    }
}

fn until_of(table: &toml::Table, problems: &mut Vec<String>) -> Option<(Timestamp, String)> {
    match table.get("until") {
        None => {
            problems.push("until is missing: every scope ends".to_owned());
            None
        }
        Some(toml::Value::Datetime(datetime)) => {
            if datetime.date.is_none() || datetime.time.is_none() || datetime.offset.is_none() {
                problems.push(
                    "until needs a date, a time and an offset, such as 2027-01-31T18:00:00+01:00"
                        .to_owned(),
                );
                return None;
            }
            let timestamp = datetime.to_string().parse::<Timestamp>().ok();
            let offset = match datetime.offset {
                Some(toml::value::Offset::Custom { minutes }) => {
                    Offset::from_seconds(i32::from(minutes) * 60).ok()
                }
                _ => Some(Offset::UTC),
            };
            if let (Some(timestamp), Some(offset)) = (timestamp, offset) {
                let zoned = timestamp.to_zoned_datetime(TimeZone::fixed(offset));
                let text = format!(
                    "{}{}",
                    zoned.strftime("%Y-%m-%d %H:%M"),
                    offset_text(offset)
                );
                Some((timestamp, text))
            } else {
                problems.push("until is not a real moment".to_owned());
                None
            }
        }
        Some(_) => {
            problems.push(
                "until must be a date and time without quotes, such as 2027-01-31T18:00:00+01:00"
                    .to_owned(),
            );
            None
        }
    }
}

fn offset_text(offset: Offset) -> String {
    let seconds = offset.seconds();
    if seconds == 0 {
        return "Z".to_owned();
    }
    let sign = if seconds < 0 { '-' } else { '+' };
    let minutes = seconds.abs() / 60;
    format!("{sign}{:02}:{:02}", minutes / 60, minutes % 60)
}

fn rate_of(table: &toml::Table, problems: &mut Vec<String>) -> Option<u32> {
    match table.get("rate") {
        None => None,
        Some(toml::Value::Integer(value)) => match u32::try_from(*value) {
            Ok(rate) if (1..=1_000_000).contains(&rate) => Some(rate),
            _ => {
                problems.push(
                    "rate must be between 1 and 1000000 new connections per second".to_owned(),
                );
                None
            }
        },
        Some(_) => {
            problems.push("rate must be a whole number of new connections per second".to_owned());
            None
        }
    }
}

fn line_of(source: &str, key: &str, entry: &str) -> Option<usize> {
    let quoted = format!("\"{entry}\"");
    let mut inside = false;
    for (index, line) in source.lines().enumerate() {
        let trimmed = line.trim_start();
        if !inside && trimmed.starts_with(key) && trimmed[key.len()..].trim_start().starts_with('=')
        {
            inside = true;
        }
        if inside && line.contains(&quoted) {
            return Some(index + 1);
        }
        if inside && line.contains(']') && !line.contains(&quoted) {
            inside = false;
        }
    }
    None
}

fn entries_of(
    table: &toml::Table,
    key: &str,
    is_allow: bool,
    source: &str,
    lines: &mut BTreeMap<(bool, String), usize>,
    problems: &mut Vec<String>,
) -> Vec<Entry> {
    let mut out = Vec::new();
    let list = match table.get(key) {
        None => {
            if is_allow {
                problems.push(format!("{key} is missing"));
            }
            return out;
        }
        Some(toml::Value::Array(list)) => list,
        Some(_) => {
            problems.push(format!("{key} must be a list of text"));
            return out;
        }
    };
    if list.len() > MAX_ENTRIES {
        problems.push(format!("{key} has more than {MAX_ENTRIES} entries"));
        return out;
    }
    for (index, item) in list.iter().enumerate() {
        let Some(text) = item.as_str() else {
            problems.push(format!("{key} entry {} must be text", index + 1));
            continue;
        };
        let line = line_of(source, key, text);
        let at = line.map_or_else(String::new, |line| format!("line {line}: "));
        match parse_entry(text, is_allow) {
            Ok(entry) => {
                if out.contains(&entry) {
                    problems.push(format!("{at}{key} lists {} twice", clean(&entry.label())));
                } else {
                    if let Some(line) = line {
                        lines.insert((is_allow, entry.label()), line);
                    }
                    out.push(entry);
                }
            }
            Err(problem) => problems.push(format!(
                "{at}{key} entry {} \"{}\": {problem}",
                index + 1,
                clean(text)
            )),
        }
    }
    out
}

/// One line of `allow` or `deny`: a network, an address or a name.
pub fn parse_entry(text: &str, is_allow: bool) -> Result<Entry, String> {
    if text.trim() != text {
        return Err("has spaces around it".to_owned());
    }
    if text.is_empty() {
        return Err("is empty".to_owned());
    }
    if text.len() > 300 || has_hidden(text) || !text.is_ascii() {
        return Err("is not plain ASCII text (write names in punycode)".to_owned());
    }
    if let Some((address, prefix)) = text.split_once('/') {
        let address = IpAddr::from_str(address)
            .map_err(|_| "is not a network, such as 10.20.0.0/16".to_owned())?;
        if prefix.is_empty()
            || prefix.len() > 3
            || !prefix.bytes().all(|byte| byte.is_ascii_digit())
        {
            return Err("has a prefix that is not a number".to_owned());
        }
        let prefix: u8 = prefix
            .parse()
            .map_err(|_| "has a prefix that is too large".to_owned())?;
        if let IpAddr::V6(v6) = address
            && v6.to_ipv4_mapped().is_some()
        {
            return Err(
                "is an IPv4 address written in IPv6 form, write the IPv4 network".to_owned(),
            );
        }
        let span = Span::from_prefix(address, prefix).map_err(|error| match error {
            PrefixError::TooLong => "has a prefix that is longer than the address".to_owned(),
            PrefixError::HostBits { network } => {
                format!("has bits set after the prefix, did you mean {network}/{prefix}?")
            }
        })?;
        return net_entry(text, span, is_allow);
    }
    if let Ok(address) = IpAddr::from_str(text) {
        if let IpAddr::V6(v6) = address
            && v6.to_ipv4_mapped().is_some()
        {
            return Err(
                "is an IPv4 address written in IPv6 form, write the IPv4 address".to_owned(),
            );
        }
        return net_entry(text, Span::single(address), is_allow);
    }
    let name = valid_name(text)?;
    Ok(Entry::Name(name))
}

fn net_entry(text: &str, span: Span, is_allow: bool) -> Result<Entry, String> {
    if is_allow {
        if let Some(class) = special_class(&span) {
            return Err(format!(
                "holds {class} addresses, which are never reachable through a scope"
            ));
        }
        let (limit, family) = match span.family {
            Family::V4 => (MIN_PREFIX_V4, Family::V4),
            Family::V6 => (MIN_PREFIX_V6, Family::V6),
        };
        let size = span.hi - span.lo;
        let widest = if limit >= family.bits() {
            0
        } else {
            (1u128 << (family.bits() - limit)) - 1
        };
        if size > widest {
            return Err(format!("is wider than /{limit}: that is not a scope"));
        }
    }
    Ok(Entry::Net {
        text: text.to_owned(),
        span,
    })
}

/// Address classes that a scope may not hold: they are not somebody's network, or not reachable from a namespace.
#[must_use]
pub fn special_class(span: &Span) -> Option<&'static str> {
    let classes: [(&str, u8, &str); 8] = [
        ("0.0.0.0", 8, "unspecified"),
        ("127.0.0.0", 8, "loopback"),
        ("169.254.0.0", 16, "link-local"),
        ("224.0.0.0", 3, "multicast or reserved"),
        ("::", 128, "unspecified"),
        ("::1", 128, "loopback"),
        ("fe80::", 10, "link-local"),
        ("ff00::", 8, "multicast"),
    ];
    for (address, prefix, class) in classes {
        let Ok(address) = IpAddr::from_str(address) else {
            continue;
        };
        if let Ok(other) = Span::from_prefix(address, prefix)
            && span.overlaps(&other)
        {
            return Some(class);
        }
    }
    None
}

#[must_use]
pub fn is_special(address: IpAddr) -> Option<&'static str> {
    special_class(&Span::single(address))
}

fn valid_name(text: &str) -> Result<String, String> {
    let name = text.strip_suffix('.').unwrap_or(text).to_ascii_lowercase();
    if name.is_empty() || name.len() > 253 {
        return Err("is not a name or an address".to_owned());
    }
    let labels: Vec<&str> = name.split('.').collect();
    for label in &labels {
        let bytes = label.as_bytes();
        let plain = bytes
            .iter()
            .all(|&byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-');
        if bytes.is_empty()
            || bytes.len() > 63
            || !plain
            || bytes.first() == Some(&b'-')
            || bytes.last() == Some(&b'-')
        {
            return Err(
                "is not a network, an address or a name made of letters, digits and hyphens"
                    .to_owned(),
            );
        }
    }
    let last = labels.last().copied().unwrap_or("");
    if last
        .bytes()
        .next()
        .is_some_and(|byte| byte.is_ascii_digit())
    {
        return Err("looks like an address or a range of addresses but is not one (a program may read it as another address): write a network such as 10.0.0.0/30, or single addresses".to_owned());
    }
    if name == "localhost" || name.ends_with(".localhost") {
        return Err("is localhost, which inside is not the machine of the host".to_owned());
    }
    Ok(name)
}

/// The addresses that scope names turned into, fixed once at the start of a run.
#[derive(Clone, Debug, Default)]
pub struct Resolved {
    pub allow: BTreeMap<String, Vec<IpAddr>>,
    pub deny: BTreeMap<String, Vec<IpAddr>>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Decision {
    Allowed {
        by: String,
    },
    Denied {
        by: String,
        also_allowed_by: Option<String>,
    },
    NotListed,
    Special(&'static str),
}

impl Decision {
    #[must_use]
    pub fn is_allowed(&self) -> bool {
        matches!(self, Decision::Allowed { .. })
    }
}

/// What is reachable: allow, plus the addresses of allowed names, minus deny.
#[derive(Clone, Debug)]
pub struct Policy {
    allowed: SpanSet,
    allow_labels: Vec<(String, Span)>,
    deny_labels: Vec<(String, Span)>,
}

impl Policy {
    #[must_use]
    pub fn new(scope: &Scope, resolved: &Resolved) -> Policy {
        let mut allow_labels = Vec::new();
        let mut deny_labels = Vec::new();
        let sources = [
            (&scope.allow, &resolved.allow, &mut allow_labels),
            (&scope.deny, &resolved.deny, &mut deny_labels),
        ];
        for (entries, names, labels) in sources {
            for entry in entries {
                match entry {
                    Entry::Net { text, span } => labels.push((text.clone(), *span)),
                    Entry::Name(name) => {
                        for address in names.get(name).into_iter().flatten() {
                            if is_special(*address).is_none() {
                                labels.push((
                                    format!("{name} ({})", canonical(*address)),
                                    Span::single(*address),
                                ));
                            }
                        }
                    }
                }
            }
        }
        let mut allowed = SpanSet::new();
        for (_, span) in &allow_labels {
            allowed.add(*span);
        }
        for (_, span) in &deny_labels {
            allowed.subtract(*span);
        }
        Policy {
            allowed,
            allow_labels,
            deny_labels,
        }
    }

    #[must_use]
    pub fn allowed(&self) -> &SpanSet {
        &self.allowed
    }

    /// Every range that the scope mentions, allowed or denied: addresses of the wall itself stay clear of them.
    #[must_use]
    pub fn mentioned(&self) -> SpanSet {
        let mut set = SpanSet::new();
        for (_, span) in self.allow_labels.iter().chain(&self.deny_labels) {
            set.add(*span);
        }
        set
    }

    #[must_use]
    pub fn permits(&self, address: IpAddr) -> bool {
        self.allowed.contains(address)
    }

    #[must_use]
    pub fn decide(&self, address: IpAddr) -> Decision {
        let address = canonical(address);
        if let Some(class) = is_special(address) {
            return Decision::Special(class);
        }
        let allow = self
            .allow_labels
            .iter()
            .find(|(_, span)| span.contains(address))
            .map(|(label, _)| label.clone());
        let deny = self
            .deny_labels
            .iter()
            .find(|(_, span)| span.contains(address))
            .map(|(label, _)| label.clone());
        match (allow, deny) {
            (_, Some(by)) => Decision::Denied {
                by,
                also_allowed_by: allow_of(&self.allow_labels, address),
            },
            (Some(by), None) => Decision::Allowed { by },
            (None, None) => Decision::NotListed,
        }
    }
}

fn allow_of(labels: &[(String, Span)], address: IpAddr) -> Option<String> {
    labels
        .iter()
        .find(|(_, span)| span.contains(address))
        .map(|(label, _)| label.clone())
}

#[cfg(test)]
mod tests {
    use super::*;

    const GOOD: &str = r#"
name = "Acme 2026"
agreed_by = "J. Janssen, 2026-12-20"
until = 2027-01-31T18:00:00+01:00
hours = "18:00-06:00"
timezone = "Europe/Amsterdam"
allow = ["10.20.0.0/16", "shop.acme.example", "192.0.2.0/24", "2001:db8::/32", "www.acme.example"]
deny = ["10.20.0.7"]
rate = 100
"#;

    fn parse(text: &str) -> Scope {
        Scope::parse(text).unwrap()
    }

    fn problems(text: &str) -> Vec<String> {
        Scope::parse(text).unwrap_err()
    }

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    #[test]
    fn reads_the_example() {
        let scope = parse(GOOD);
        assert_eq!(scope.name, "Acme 2026");
        assert_eq!(scope.ranges(), 3);
        assert_eq!(
            Scope::names_in(&scope.allow),
            vec!["shop.acme.example", "www.acme.example"]
        );
        assert_eq!(scope.until_text, "2027-01-31 18:00+01:00");
        assert_eq!(scope.rate, Some(100));
        assert_eq!(scope.deny.len(), 1);
    }

    #[test]
    fn deny_wins_over_allow_and_says_so() {
        let scope = parse(GOOD);
        let policy = Policy::new(&scope, &Resolved::default());
        assert_eq!(
            policy.decide(ip("10.20.5.5")),
            Decision::Allowed {
                by: "10.20.0.0/16".to_owned()
            }
        );
        assert_eq!(
            policy.decide(ip("10.20.0.7")),
            Decision::Denied {
                by: "10.20.0.7".to_owned(),
                also_allowed_by: Some("10.20.0.0/16".to_owned())
            }
        );
        assert_eq!(policy.decide(ip("10.21.0.1")), Decision::NotListed);
        assert!(!policy.permits(ip("10.20.0.7")));
        assert!(policy.permits(ip("10.20.0.8")));
    }

    #[test]
    fn names_count_through_their_pinned_address_only() {
        let scope = parse(GOOD);
        let mut resolved = Resolved::default();
        resolved.allow.insert(
            "shop.acme.example".to_owned(),
            vec![ip("198.51.100.9"), ip("127.0.0.1")],
        );
        let policy = Policy::new(&scope, &resolved);
        assert_eq!(
            policy.decide(ip("198.51.100.9")),
            Decision::Allowed {
                by: "shop.acme.example (198.51.100.9)".to_owned()
            }
        );
        assert_eq!(policy.decide(ip("198.51.100.10")), Decision::NotListed);
        assert_eq!(
            policy.decide(ip("127.0.0.1")),
            Decision::Special("loopback")
        );
    }

    #[test]
    fn a_denied_name_takes_its_address_away_from_a_range() {
        let text = GOOD.replace("deny = [\"10.20.0.7\"]", "deny = [\"admin.acme.example\"]");
        let scope = parse(&text);
        let mut resolved = Resolved::default();
        resolved
            .deny
            .insert("admin.acme.example".to_owned(), vec![ip("10.20.1.1")]);
        let policy = Policy::new(&scope, &resolved);
        assert!(!policy.permits(ip("10.20.1.1")));
        assert!(policy.permits(ip("10.20.1.2")));
    }

    #[test]
    fn every_problem_is_listed() {
        let list = problems(
            "name = \"\"\nuntil = 2027-01-31T18:00:00\nallow = [\"10.0.0.0/33\", \"nope_nope\", \"10.1.2.3/8\"]\nrate = 0\nbogus = 1\n",
        );
        assert!(list.iter().any(|p| p.contains("name is empty")));
        assert!(list.iter().any(|p| p.contains("agreed_by is missing")));
        assert!(
            list.iter()
                .any(|p| p.contains("until needs a date, a time and an offset"))
        );
        assert!(list.iter().any(|p| p.contains("longer than the address")));
        assert!(list.iter().any(|p| p.contains("nope_nope")));
        assert!(list.iter().any(|p| p.contains("did you mean 10.0.0.0/8")));
        assert!(list.iter().any(|p| p.contains("rate must be")));
        assert!(list.iter().any(|p| p.contains("unknown key \"bogus\"")));
        assert!(list.len() >= 8);
    }

    #[test]
    fn the_end_date_and_the_agreement_are_required() {
        let list = problems("name = \"x\"\nallow = [\"10.0.0.0/8\"]\n");
        assert!(list.iter().any(|p| p.contains("until is missing")));
        assert!(list.iter().any(|p| p.contains("agreed_by is missing")));
    }

    #[test]
    fn hours_need_a_timezone_and_the_other_way_round() {
        let list = problems(&GOOD.replace("timezone = \"Europe/Amsterdam\"\n", ""));
        assert!(list.iter().any(|p| p.contains("hours needs a timezone")));
        let list = problems(&GOOD.replace("hours = \"18:00-06:00\"\n", ""));
        assert!(
            list.iter()
                .any(|p| p.contains("timezone is set but hours is not"))
        );
    }

    #[test]
    fn syntax_errors_name_the_line_and_hide_the_content() {
        let list = problems("name = \"x\"\n\u{1b}[31m broken\n");
        assert_eq!(list.len(), 1);
        assert!(list[0].starts_with("line 2:"), "{list:?}");
        assert!(!list[0].contains('\u{1b}'));
    }

    #[test]
    fn wide_and_special_ranges_are_refused_in_allow() {
        for text in [
            "0.0.0.0/0",
            "::/0",
            "10.0.0.0/7",
            "2001::/16",
            "127.0.0.1",
            "127.0.0.0/8",
            "169.254.169.254",
            "224.0.0.0/4",
            "255.255.255.255",
            "::1",
            "fe80::/10",
            "ff02::1",
            "::",
            "0.0.0.0/4",
        ] {
            assert!(parse_entry(text, true).is_err(), "{text}");
        }
        assert!(parse_entry("10.0.0.0/8", true).is_ok());
        assert!(parse_entry("2001:db8::/32", true).is_ok());
        assert!(parse_entry("127.0.0.1", false).is_ok());
        assert!(parse_entry("0.0.0.0/0", false).is_ok());
    }

    #[test]
    fn names_that_a_program_could_read_as_addresses_are_refused() {
        for text in [
            "0x7f.1",
            "1.2.3",
            "010.0.0.1",
            "2130706433",
            "127.1",
            "localhost",
            "a.localhost",
            "a..b",
            "-a.com",
            "a-.com",
            "a_b.com",
            "exa mple.com",
            "a.com/x",
            "caf\u{e9}.example",
        ] {
            assert!(parse_entry(text, true).is_err(), "{text}");
        }
        assert_eq!(
            parse_entry("Shop.ACME.example.", true).unwrap(),
            Entry::Name("shop.acme.example".to_owned())
        );
        assert_eq!(
            parse_entry("intranet", true).unwrap(),
            Entry::Name("intranet".to_owned())
        );
    }

    #[test]
    fn ipv4_in_ipv6_form_is_refused() {
        assert!(parse_entry("::ffff:10.0.0.1", true).is_err());
        assert!(parse_entry("::ffff:10.0.0.0/104", true).is_err());
    }

    #[test]
    fn spaces_and_hidden_characters_are_refused() {
        assert!(parse_entry(" 10.0.0.0/8", true).is_err());
        assert!(parse_entry("10.0.0.0/8\n", true).is_err());
        assert!(parse_entry("10.0.0.0/8\u{200b}", true).is_err());
        assert!(parse_entry("", true).is_err());
        assert!(parse_entry("10.0.0.0/+8", true).is_err());
        assert!(parse_entry("10.0.0.0/08", true).is_ok());
    }

    #[test]
    fn duplicates_and_huge_lists_are_refused() {
        let list =
            problems(&GOOD.replace("\"10.20.0.0/16\", ", "\"10.20.0.0/16\", \"10.20.0.0/16\", "));
        assert!(list.iter().any(|p| p.contains("twice")));
        let many: Vec<String> = (0..2001)
            .map(|i| format!("\"10.{}.{}.0/24\"", i / 256, i % 256))
            .collect();
        let text = GOOD.replace("allow = [", &format!("allow = [{}, ", many.join(", ")));
        assert!(problems(&text).iter().any(|p| p.contains("more than")));
        assert!(Scope::parse(&" ".repeat(MAX_FILE_BYTES + 1)).is_err());
    }

    #[test]
    fn names_with_hidden_characters_are_refused() {
        let list = problems(&GOOD.replace("Acme 2026", "Acme\\u202e 2026"));
        assert!(
            list.iter()
                .any(|p| p.contains("name holds a control or invisible"))
        );
    }

    #[test]
    fn the_moment_follows_the_end_and_the_hours() {
        let scope = parse(GOOD);
        let at = |text: &str| text.parse::<Timestamp>().unwrap();
        assert_eq!(scope.moment(at("2027-01-10T23:00:00Z")), Moment::Open);
        assert_eq!(
            scope.moment(at("2027-01-10T12:00:00Z")),
            Moment::OutsideHours
        );
        assert_eq!(scope.moment(at("2027-01-31T17:00:00Z")), Moment::Ended);
        assert_eq!(
            scope.moment(at("2027-01-31T16:59:59Z")),
            Moment::OutsideHours
        );
        assert_eq!(
            scope.closes_at(at("2027-01-10T23:00:00Z")),
            at("2027-01-11T05:00:00Z")
        );
        assert_eq!(
            scope.closes_at(at("2027-01-30T23:00:00Z")),
            at("2027-01-31T05:00:00Z")
        );
    }

    #[test]
    fn the_end_date_cuts_a_window_short() {
        let text = GOOD.replace("2027-01-31T18:00:00+01:00", "2027-01-11T02:00:00+01:00");
        let scope = parse(&text);
        let at = |text: &str| text.parse::<Timestamp>().unwrap();
        assert_eq!(
            scope.closes_at(at("2027-01-10T23:00:00Z")),
            at("2027-01-11T01:00:00Z")
        );
    }

    #[test]
    fn a_scope_without_hours_runs_until_the_end() {
        let text = GOOD
            .replace("hours = \"18:00-06:00\"\n", "")
            .replace("timezone = \"Europe/Amsterdam\"\n", "");
        let scope = parse(&text);
        let now: Timestamp = "2027-01-10T12:00:00Z".parse().unwrap();
        assert_eq!(scope.moment(now), Moment::Open);
        assert_eq!(scope.closes_at(now), scope.until);
    }

    mod property {
        use super::*;
        use proptest::prelude::*;

        proptest! {
            #[test]
            fn no_text_makes_the_reader_of_the_file_fail_badly(text in "\\PC{0,400}") {
                let _ = Scope::parse(&text);
            }

            #[test]
            fn no_entry_makes_the_reader_of_entries_fail_badly(text in "\\PC{0,80}", allow in any::<bool>()) {
                let _ = parse_entry(&text, allow);
            }

            #[test]
            fn an_accepted_network_is_exactly_what_it_says(a in any::<u8>(), b in any::<u8>(), prefix in 8u8..=32) {
                let address = IpAddr::from([a, b, 0, 0]);
                if let Ok(Entry::Net { span, .. }) = parse_entry(&format!("{address}/{prefix}"), true) {
                    prop_assert_eq!(span.first(), address);
                    prop_assert!(span.contains(address));
                }
            }
        }
    }
}
