//! Times as the dashboard shows them: in the operator's local time, with the zone named where a
//! time is one to act by (a lock's cutoff, a restart deadline), so it cannot be misread as UTC.

use chrono::{DateTime, TimeZone, Utc};

/// `ts` as the local wall clock, `14:05:09`.
pub fn local_hms(ts: DateTime<Utc>) -> String {
    hms_in(ts, &chrono::Local)
}

/// `ts` as the local wall clock with milliseconds, `14:05:09.123` (the Logs tab).
pub fn local_hms_millis(ts: DateTime<Utc>) -> String {
    ts.with_timezone(&chrono::Local)
        .format("%H:%M:%S%.3f")
        .to_string()
}

/// A time to act by, at `unix` seconds: local, with its offset from UTC, `14:05 (UTC-08:00)`.
pub fn local_cutoff(unix: u64) -> String {
    cutoff_in(unix, &chrono::Local)
}

fn hms_in<Tz: TimeZone>(ts: DateTime<Utc>, tz: &Tz) -> String
where
    Tz::Offset: std::fmt::Display,
{
    ts.with_timezone(tz).format("%H:%M:%S").to_string()
}

fn cutoff_in<Tz: TimeZone>(unix: u64, tz: &Tz) -> String
where
    Tz::Offset: std::fmt::Display,
{
    match DateTime::<Utc>::from_timestamp(i64::try_from(unix).unwrap_or(i64::MAX), 0) {
        Some(t) => t.with_timezone(tz).format("%H:%M (UTC%:z)").to_string(),
        None => "?".into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::FixedOffset;

    /// Times are shown in the zone given, the cutoff with its offset.
    #[test]
    fn times_are_local_and_cutoffs_name_the_zone() {
        // 2026-12-25 22:05:09 UTC.
        let unix = 1_798_236_309u64;
        let ts = DateTime::<Utc>::from_timestamp(unix as i64, 0).unwrap();
        let pst = FixedOffset::west_opt(8 * 3600).unwrap();
        let cet = FixedOffset::east_opt(3600).unwrap();
        assert_eq!(hms_in(ts, &pst), "14:05:09");
        assert_eq!(hms_in(ts, &cet), "23:05:09");
        assert_eq!(cutoff_in(unix, &pst), "14:05 (UTC-08:00)");
        assert_eq!(cutoff_in(unix, &cet), "23:05 (UTC+01:00)");
        assert_eq!(cutoff_in(unix, &Utc), "22:05 (UTC+00:00)");
        assert_eq!(cutoff_in(u64::MAX, &Utc), "?");
    }
}
