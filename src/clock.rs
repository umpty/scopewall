use jiff::Timestamp;
use jiff::civil::{DateTime, Time};
use jiff::tz::TimeZone;

/// A daily window of wall clock time in one named zone. It may cross midnight.
#[derive(Clone, Debug)]
pub struct Hours {
    start: Time,
    end: Time,
    zone: TimeZone,
    text: String,
}

impl Hours {
    pub fn parse(text: &str, zone_name: &str) -> Result<Hours, String> {
        let (start, end) = text.split_once('-').ok_or_else(|| {
            format!(
                "hours \"{}\" is not written as HH:MM-HH:MM",
                crate::text::clean(text)
            )
        })?;
        let start = clock(start).ok_or_else(|| {
            format!(
                "hours \"{}\": the start is not HH:MM",
                crate::text::clean(text)
            )
        })?;
        let end = clock(end).ok_or_else(|| {
            format!(
                "hours \"{}\": the end is not HH:MM",
                crate::text::clean(text)
            )
        })?;
        if start == end {
            return Err(format!(
                "hours \"{}\" starts and ends at the same time",
                crate::text::clean(text)
            ));
        }
        if zone_name.is_empty()
            || zone_name.len() > 64
            || !zone_name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || "/_+-".contains(c))
        {
            return Err(
                "timezone is not a name of the time zone database, such as Europe/Amsterdam"
                    .to_owned(),
            );
        }
        let zone = TimeZone::get(zone_name)
            .map_err(|_| format!("timezone \"{zone_name}\" is not in the time zone database"))?;
        Ok(Hours {
            start,
            end,
            zone,
            text: text.to_owned(),
        })
    }

    #[must_use]
    pub fn text(&self) -> &str {
        &self.text
    }

    /// A moment written as a person in the zone of the scope would write it.
    #[must_use]
    pub fn local(&self, moment: Timestamp) -> String {
        moment
            .to_zoned_datetime(self.zone.clone())
            .strftime("%Y-%m-%d %H:%M %Z")
            .to_string()
    }

    #[must_use]
    pub fn contains(&self, now: Timestamp) -> bool {
        let time = now.to_zoned_datetime(self.zone.clone()).time();
        if self.start < self.end {
            time >= self.start && time < self.end
        } else {
            time >= self.start || time < self.end
        }
    }

    /// The moment the window that `now` is in closes, or None when `now` is outside.
    #[must_use]
    pub fn window_end(&self, now: Timestamp) -> Option<Timestamp> {
        if !self.contains(now) {
            return None;
        }
        let zoned = now.to_zoned_datetime(self.zone.clone());
        let date = zoned.date();
        let end_date = if self.start < self.end || zoned.time() < self.end {
            date
        } else {
            date.tomorrow().ok()?
        };
        DateTime::from_parts(end_date, self.end)
            .to_zoned_datetime(self.zone.clone())
            .ok()
            .map(|end| end.timestamp())
    }

    /// The next moment a window opens, strictly after `now`.
    #[must_use]
    pub fn next_start(&self, now: Timestamp) -> Option<Timestamp> {
        let zoned = now.to_zoned_datetime(self.zone.clone());
        let today = DateTime::from_parts(zoned.date(), self.start)
            .to_zoned_datetime(self.zone.clone())
            .ok()?;
        if today.timestamp() > now {
            return Some(today.timestamp());
        }
        DateTime::from_parts(zoned.date().tomorrow().ok()?, self.start)
            .to_zoned_datetime(self.zone.clone())
            .ok()
            .map(|start| start.timestamp())
    }
}

fn clock(text: &str) -> Option<Time> {
    let bytes = text.as_bytes();
    if bytes.len() != 5 || bytes.get(2) != Some(&b':') {
        return None;
    }
    let digits = |pair: &[u8]| -> Option<i8> {
        if pair.iter().all(u8::is_ascii_digit) {
            std::str::from_utf8(pair).ok()?.parse().ok()
        } else {
            None
        }
    };
    let hour = digits(bytes.get(..2)?)?;
    let minute = digits(bytes.get(3..)?)?;
    Time::new(hour, minute, 0, 0).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(text: &str) -> Timestamp {
        text.parse().unwrap()
    }

    fn amsterdam(text: &str) -> Hours {
        Hours::parse(text, "Europe/Amsterdam").unwrap()
    }

    #[test]
    fn a_window_across_midnight_holds_both_sides() {
        let hours = amsterdam("18:00-06:00");
        assert!(hours.contains(at("2027-01-10T17:00:00Z")));
        assert!(hours.contains(at("2027-01-10T23:30:00Z")));
        assert!(hours.contains(at("2027-01-11T04:59:00Z")));
        assert!(!hours.contains(at("2027-01-11T05:00:00Z")));
        assert!(!hours.contains(at("2027-01-10T16:59:00Z")));
    }

    #[test]
    fn a_window_inside_one_day() {
        let hours = amsterdam("09:00-17:00");
        assert!(hours.contains(at("2027-01-10T08:00:00Z")));
        assert!(!hours.contains(at("2027-01-10T16:00:00Z")));
    }

    #[test]
    fn summer_time_moves_the_window_in_utc() {
        let hours = amsterdam("18:00-06:00");
        assert!(!hours.contains(at("2027-07-10T15:59:00Z")));
        assert!(hours.contains(at("2027-07-10T16:00:00Z")));
        assert!(hours.contains(at("2027-07-11T03:59:00Z")));
        assert!(!hours.contains(at("2027-07-11T04:00:00Z")));
    }

    #[test]
    fn the_night_the_clocks_go_forward_is_one_hour_shorter() {
        let hours = amsterdam("18:00-06:00");
        let start = at("2027-03-27T17:30:00Z");
        let end = hours.window_end(start).unwrap();
        assert_eq!(end, at("2027-03-28T04:00:00Z"));
        let normal = hours.window_end(at("2027-03-20T17:30:00Z")).unwrap();
        assert_eq!(normal, at("2027-03-21T05:00:00Z"));
    }

    #[test]
    fn the_night_the_clocks_go_back_is_one_hour_longer() {
        let hours = amsterdam("18:00-06:00");
        let end = hours.window_end(at("2027-10-30T17:00:00Z")).unwrap();
        assert_eq!(end, at("2027-10-31T05:00:00Z"));
    }

    #[test]
    fn window_end_is_none_outside() {
        let hours = amsterdam("18:00-06:00");
        assert!(hours.window_end(at("2027-01-10T12:00:00Z")).is_none());
    }

    #[test]
    fn next_start_is_after_now() {
        let hours = amsterdam("18:00-06:00");
        assert_eq!(
            hours.next_start(at("2027-01-10T12:00:00Z")).unwrap(),
            at("2027-01-10T17:00:00Z")
        );
        assert_eq!(
            hours.next_start(at("2027-01-10T17:00:00Z")).unwrap(),
            at("2027-01-11T17:00:00Z")
        );
    }

    #[test]
    fn bad_hours_are_refused() {
        for text in [
            "",
            "18:00",
            "18:00-",
            "18-06",
            "25:00-06:00",
            "18:60-06:00",
            "18:00-18:00",
            "1800-0600",
            "18:00-06:00 ",
            "+8:00-06:00",
            "١٨:٠٠-06:00",
        ] {
            assert!(Hours::parse(text, "Europe/Amsterdam").is_err(), "{text:?}");
        }
        assert!(Hours::parse("18:00-06:00", "Not/AZone").is_err());
        assert!(Hours::parse("18:00-06:00", "").is_err());
        assert!(Hours::parse("18:00-06:00", "../etc/localtime").is_err());
    }
}
