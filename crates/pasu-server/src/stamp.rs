//! Times as a part of a text, in UTC.

use crate::event::Millis;

const DAY: u64 = 86_400;

/// The year, month and day of a number of days since 1970.
fn civil(days: u64) -> (u64, u64, u64) {
    // Days in years that start in March:
    // https://howardhinnant.github.io/date_algorithms.html#civil_from_days
    let days = days + 719_468;
    let (era, day) = (days / 146_097, days % 146_097);
    let year = (day - day / 1_460 + day / 36_524 - day / 146_096) / 365;
    let day = day - (365 * year + year / 4 - year / 100);
    let month = (5 * day + 2) / 153;
    let day = day - (153 * month + 2) / 5 + 1;
    let month = if month < 10 { month + 3 } else { month - 9 };
    (year + era * 400 + u64::from(month <= 2), month, day)
}

/// The days since 1970, if there are that many.
fn days(year: u64, month: u64, day: u64) -> Option<u64> {
    let year = year.checked_sub(u64::from(month <= 2))?;
    let (era, of_era) = (year / 400, year % 400);
    let of_year = (153 * ((month + 9) % 12) + 2) / 5 + day.checked_sub(1)?;
    let days = era * 146_097 + of_era * 365 + of_era / 4 - of_era / 100 + of_year;
    days.checked_sub(719_468)
}

/// Every `u64` is a time before the year 2555.
#[must_use]
pub fn rfc3339(nanos: u64) -> String {
    let (seconds, nanos) = (nanos / 1_000_000_000, nanos % 1_000_000_000);
    let (year, month, day) = civil(seconds / DAY);
    let second = seconds % DAY;
    let (hour, minute, second) = (second / 3_600, second / 60 % 60, second % 60);
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{nanos:09}Z")
}

/// A time for the name of a file, like `20270101T031500Z`. Names sort by it.
#[must_use]
pub fn short(at: Millis) -> String {
    let seconds = u64::try_from(at).unwrap_or(0) / 1000;
    let (year, month, day) = civil(seconds / DAY);
    let second = seconds % DAY;
    let (hour, minute, second) = (second / 3_600, second / 60 % 60, second % 60);
    format!("{year:04}{month:02}{day:02}T{hour:02}{minute:02}{second:02}Z")
}

/// The time of which [`short`] makes exactly this text.
#[must_use]
pub fn parse(text: &str) -> Option<Millis> {
    let (date, time) = text.strip_suffix('Z')?.split_once('T')?;
    let part = |text: &str, from: usize, to: usize| text.get(from..to)?.parse::<u64>().ok();
    let days = days(part(date, 0, 4)?, part(date, 4, 6)?, part(date, 6, 8)?)?;
    let second = part(time, 0, 2)? * 3_600 + part(time, 2, 4)? * 60 + part(time, 4, 6)?;
    let at = Millis::try_from((days * DAY + second) * 1000).ok()?;
    (short(at) == text).then_some(at)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn times_are_civil() {
        for (seconds, text) in [
            (0, "1970-01-01T00:00:00"),
            (951_782_399, "2000-02-28T23:59:59"),
            (951_782_400, "2000-02-29T00:00:00"),
            (951_868_800, "2000-03-01T00:00:00"),
            (1_767_225_599, "2025-12-31T23:59:59"),
            (4_107_542_400, "2100-03-01T00:00:00"),
        ] {
            assert_eq!(
                rfc3339(seconds * 1_000_000_000 + 5),
                format!("{text}.000000005Z")
            );
            let at = Millis::try_from(seconds * 1000).unwrap();
            assert_eq!(short(at), text.replace(['-', ':'], "") + "Z");
            assert_eq!(parse(&short(at + 999)), Some(at));
        }
        assert_eq!(rfc3339(u64::MAX), "2554-07-21T23:34:33.709551615Z");
    }

    #[test]
    fn other_texts_are_no_times() {
        for text in [
            "",
            "Z",
            "TZ",
            "20270101T031500",
            "20270230T000000Z",
            "20271301T000000Z",
            "20270100T000000Z",
            "20270101T240000Z",
            "+2027010T000000Z",
            "00000101T000000Z",
            "가나다라T000000Z",
        ] {
            assert_eq!(parse(text), None, "{text}");
        }
    }
}
