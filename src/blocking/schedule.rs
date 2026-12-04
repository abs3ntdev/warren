//! Recurring time windows for group schedules.
//!
//! Activity is evaluated on local wall-clock time in the window's zone, so DST shifts move the
//! window with the clock: a 22:00-07:00 window stays 22:00-07:00 local on both sides of a
//! transition. A skipped wall time (spring forward) simply never occurs; a repeated one (fall
//! back) is inside the window both times.

use anyhow::{Context, Result, bail};
use jiff::Timestamp;
use jiff::civil::Weekday as JWeekday;
use jiff::tz::TimeZone;

use crate::config::{ScheduleConfig, Weekday};

#[derive(Debug, Clone)]
pub struct Window {
    /// Bit `n` = window starts on weekday `n` (Monday = 0).
    days: u8,
    /// Minutes since local midnight.
    start: u16,
    end: u16,
    tz: TimeZone,
}

fn day_bit(d: Weekday) -> u8 {
    1 << match d {
        Weekday::Mon => 0,
        Weekday::Tue => 1,
        Weekday::Wed => 2,
        Weekday::Thu => 3,
        Weekday::Fri => 4,
        Weekday::Sat => 5,
        Weekday::Sun => 6,
    }
}

fn jday_bit(d: JWeekday) -> u8 {
    1 << d.to_monday_zero_offset()
}

fn hhmm(s: &str) -> Result<u16> {
    let (h, m) = s
        .split_once(':')
        .with_context(|| format!("time {s:?}: expected HH:MM"))?;
    let (h, m): (u16, u16) = (
        h.parse().with_context(|| format!("time {s:?}"))?,
        m.parse().with_context(|| format!("time {s:?}"))?,
    );
    if h > 24 || m > 59 || (h == 24 && m != 0) || s.len() != 5 {
        bail!("time {s:?}: expected HH:MM (00:00-24:00)");
    }
    Ok(h * 60 + m)
}

impl Window {
    pub fn new(c: &ScheduleConfig) -> Result<Self> {
        let tz = match &c.tz {
            Some(z) => TimeZone::get(z).with_context(|| format!("unknown time zone {z:?}"))?,
            None => TimeZone::system(),
        };
        let days = if c.days.is_empty() {
            0x7F
        } else {
            c.days.iter().fold(0, |a, &d| a | day_bit(d))
        };
        Ok(Self {
            days,
            start: hhmm(&c.start)?,
            end: hhmm(&c.end)?,
            tz,
        })
    }

    /// Whether the window is active at `t`.
    pub fn active_at(&self, t: Timestamp) -> bool {
        let z = self.tz.to_datetime(t);
        let now = z.hour() as u16 * 60 + z.minute() as u16;
        let today = self.days & jday_bit(z.weekday()) != 0;
        let yesterday = self.days & jday_bit(z.weekday().previous()) != 0;
        let (s, e) = (self.start % 1440, self.end);
        if s == e % 1440 {
            // Equal start/end: the whole day.
            today
        } else if s < e {
            today && now >= s && now < e
        } else {
            // Overnight: the evening part belongs to today, the morning part to yesterday's window.
            (today && now >= s) || (yesterday && now < e)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn w(days: &[Weekday], start: &str, end: &str, tz: &str) -> Window {
        Window::new(&ScheduleConfig {
            name: "t".into(),
            days: days.to_vec(),
            start: start.into(),
            end: end.into(),
            tz: Some(tz.into()),
            block: vec![],
            services: vec![],
            lists: vec![],
            block_all: false,
        })
        .unwrap()
    }

    /// `2026-03-06T23:30` local in `tz` as a timestamp (earlier offset on ambiguity).
    fn at(s: &str, tz: &str) -> Timestamp {
        TimeZone::get(tz)
            .unwrap()
            .to_timestamp(s.parse::<jiff::civil::DateTime>().unwrap())
            .unwrap()
    }

    const LA: &str = "America/Los_Angeles";

    #[test]
    fn same_day_window() {
        let x = w(&[], "09:00", "17:00", "UTC");
        assert!(!x.active_at(at("2026-12-02T08:59", "UTC")));
        assert!(x.active_at(at("2026-12-02T09:00", "UTC")));
        assert!(x.active_at(at("2026-12-02T16:59", "UTC")));
        assert!(!x.active_at(at("2026-12-02T17:00", "UTC")));
        // 24:00 end and full-day windows.
        assert!(w(&[], "18:00", "24:00", "UTC").active_at(at("2026-12-02T23:59", "UTC")));
        assert!(
            w(&[Weekday::Wed], "00:00", "00:00", "UTC").active_at(at("2026-12-02T12:00", "UTC"))
        );
        assert!(
            !w(&[Weekday::Wed], "00:00", "00:00", "UTC").active_at(at("2026-12-03T12:00", "UTC"))
        );
    }

    #[test]
    fn overnight_and_days() {
        // School nights: Sun-Thu 22:00 -> 07:00 next morning. 2026-12-04 is a Friday.
        let x = w(
            &[
                Weekday::Sun,
                Weekday::Mon,
                Weekday::Tue,
                Weekday::Wed,
                Weekday::Thu,
            ],
            "22:00",
            "07:00",
            LA,
        );
        assert!(x.active_at(at("2026-12-03T22:00", LA))); // Thu night
        assert!(x.active_at(at("2026-12-04T06:59", LA))); // Fri morning, from Thu
        assert!(!x.active_at(at("2026-12-04T07:00", LA)));
        assert!(!x.active_at(at("2026-12-04T23:00", LA))); // Fri night not listed
        assert!(!x.active_at(at("2026-12-05T03:00", LA))); // Sat morning (from Fri) not listed
        assert!(!x.active_at(at("2026-12-05T23:00", LA))); // Sat night
        assert!(x.active_at(at("2026-12-06T23:00", LA))); // Sun night
        assert!(x.active_at(at("2026-12-07T01:00", LA))); // Mon morning, from Sun
        assert!(!x.active_at(at("2026-12-03T21:59", LA)));
        // Same instant, different zone: 06:00 UTC Fri = 22:00 PST Thu.
        assert!(x.active_at(at("2026-12-04T06:00", "UTC")));
    }

    #[test]
    fn dst_transitions() {
        let x = w(&[], "22:00", "07:00", LA);
        // Spring forward 2026-03-08 02:00 PST -> 03:00 PDT: still bounded by local 07:00.
        assert!(x.active_at(at("2026-03-08T06:59", LA)));
        assert!(!x.active_at(at("2026-03-08T07:00", LA)));
        // Window starting in the skipped hour: active from 03:00 PDT (wall clock past start).
        let s = w(&[], "02:30", "04:00", LA);
        assert!(s.active_at(at("2026-03-08T03:00", LA)));
        assert!(!s.active_at(at("2026-03-08T01:59", LA)));
        // Fall back 2026-11-01: 01:30 happens twice and is inside a 01:00-02:00 window both times.
        let f = w(&[], "01:00", "02:00", LA);
        let first = at("2026-11-01T01:30", LA);
        let second = first
            .checked_add(jiff::SignedDuration::from_hours(1))
            .unwrap();
        assert!(f.active_at(first));
        assert!(f.active_at(second));
        assert!(
            !f.active_at(
                second
                    .checked_add(jiff::SignedDuration::from_mins(30))
                    .unwrap()
            )
        );
        // End is 07:00 local on both sides of the change (UTC offset differs by an hour).
        assert!(!x.active_at(at("2026-11-01T07:00", LA)));
        assert!(x.active_at(at("2026-11-01T06:59", LA)));
    }

    #[test]
    fn bad_input() {
        let mut c = ScheduleConfig {
            name: "t".into(),
            days: vec![],
            start: "25:00".into(),
            end: "07:00".into(),
            tz: None,
            block: vec![],
            services: vec![],
            lists: vec![],
            block_all: false,
        };
        assert!(Window::new(&c).is_err());
        c.start = "7:00".into();
        assert!(Window::new(&c).is_err());
        c.start = "07:00".into();
        c.tz = Some("Mars/Olympus".into());
        assert!(Window::new(&c).is_err());
        c.tz = None;
        assert!(Window::new(&c).is_ok());
    }
}
