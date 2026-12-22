//! Helpers for parsing human-readable time durations and converting them
//! to unix timestamps for use in SQL WHERE clauses.

use anyhow::{anyhow, Result};
use chrono::{Local, TimeZone, Timelike};

/// Parse a duration string like "30s", "30m", "2h", "1d", "1w" into a number of seconds.
pub(crate) fn parse_duration_secs(s: &str) -> Result<i64> {
    let s = s.trim();
    if s.is_empty() {
        return Err(anyhow!("empty duration string"));
    }
    let mut chars = s.chars();
    let unit = chars
        .next_back()
        .ok_or_else(|| anyhow!("empty duration string"))?;
    let num_str = chars.as_str().trim();
    let n: i64 = num_str
        .parse()
        .map_err(|_| anyhow!("invalid duration '{}' — expected e.g. 30m, 2h, 1d, 1w", s))?;
    if n < 0 {
        return Err(anyhow!("duration '{}' must not be negative", s));
    }
    let mult: i64 = match unit {
        's' => 1,
        'm' => 60,
        'h' => 3_600,
        'd' => 86_400,
        'w' => 7 * 86_400,
        other => return Err(anyhow!("unknown time unit '{}' — use s/m/h/d/w", other)),
    };
    n.checked_mul(mult)
        .ok_or_else(|| anyhow!("duration '{}' is too large", s))
}

/// Convert "since N units ago" to a unix timestamp lower bound.
pub(crate) fn since_unix(duration_str: &str) -> Result<i64> {
    let secs = parse_duration_secs(duration_str)?;
    Ok(chrono::Utc::now().timestamp().saturating_sub(secs))
}

/// Unix timestamp for the start of today in local time.
/// Handles DST transitions at midnight without panicking.
pub(crate) fn today_start_unix() -> i64 {
    let now = Local::now();
    let naive_midnight = now
        .date_naive()
        .and_hms_opt(0, 0, 0)
        .expect("valid midnight");
    match Local.from_local_datetime(&naive_midnight) {
        chrono::LocalResult::Single(dt) => dt.timestamp(),
        chrono::LocalResult::Ambiguous(earliest, _) => earliest.timestamp(),
        chrono::LocalResult::None => {
            // Spring-forward gap at 00:00 — fall back to subtracting elapsed seconds since midnight
            now.timestamp() - i64::from(now.num_seconds_from_midnight())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_seconds() {
        assert_eq!(parse_duration_secs("45s").unwrap(), 45);
    }

    #[test]
    fn parse_minutes() {
        assert_eq!(parse_duration_secs("30m").unwrap(), 1800);
    }

    #[test]
    fn parse_hours() {
        assert_eq!(parse_duration_secs("2h").unwrap(), 7200);
    }

    #[test]
    fn parse_days() {
        assert_eq!(parse_duration_secs("1d").unwrap(), 86_400);
    }

    #[test]
    fn parse_weeks() {
        assert_eq!(parse_duration_secs("1w").unwrap(), 604_800);
    }

    #[test]
    fn invalid_unit() {
        assert!(parse_duration_secs("5x").is_err());
    }

    #[test]
    fn multibyte_utf8_unit_does_not_panic() {
        assert!(parse_duration_secs("5日").is_err());
        assert!(parse_duration_secs("µ").is_err());
    }

    #[test]
    fn negative_duration_rejected() {
        assert!(parse_duration_secs("-5d").is_err());
    }

    #[test]
    fn overflow_duration_rejected() {
        assert!(parse_duration_secs("9999999999999999w").is_err());
    }

    #[test]
    fn empty_string() {
        assert!(parse_duration_secs("").is_err());
    }

    #[test]
    fn since_unix_is_in_past() {
        let now = chrono::Utc::now().timestamp();
        let ts = since_unix("1h").unwrap();
        assert!((now - ts - 3600).abs() <= 2);
    }

    #[test]
    fn today_start_is_not_in_future() {
        let now = chrono::Utc::now().timestamp();
        let start = today_start_unix();
        assert!(start <= now);
        assert!(now - start <= 90_000); // within ~25h even on 25h DST fall-back day
    }
}
