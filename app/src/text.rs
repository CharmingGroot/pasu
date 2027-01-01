//! Numbers, times and events as short texts.

use wasm_bindgen::JsValue;

use crate::api::Event;

pub fn number(value: i64) -> String {
    let digits = value.to_string();
    let mut out = String::new();
    for (i, digit) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(digit);
    }
    out
}

/// A size as disks are sold: by thousands.
pub fn size(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    let mut value = bytes as f64;
    let mut unit = 0;
    while value >= 999.5 && unit + 1 < UNITS.len() {
        value /= 1000.0;
        unit += 1;
    }
    let digits = usize::from(unit > 0 && value < 9.95);
    format!("{value:.digits$} {}", UNITS[unit])
}

fn wide(letter: char) -> f64 {
    match letter {
        ' ' => 4.0,
        _ if letter.is_ascii() => 8.0,
        _ => 13.0,
    }
}

/// About how wide a name is, in pixels.
pub fn width(name: &str) -> f64 {
    name.chars().map(wide).sum()
}

/// Cuts a name to about `width` pixels.
pub fn short(name: &str, width: f64) -> String {
    let mut used = 0.0;
    for (at, letter) in name.char_indices() {
        used += wide(letter);
        if used > width {
            return format!("{}…", name[..at].trim_end());
        }
    }
    name.to_owned()
}

/// Cuts a name to about `width` pixels in its middle: names that begin alike
/// often differ at the end.
pub fn middle(name: &str, room: f64) -> String {
    if width(name) <= room {
        return name.to_owned();
    }
    let room = room - wide('…');
    let ends = name.char_indices().skip(1).map(|(at, _)| at);
    let fits = |at: &usize, part: f64| width(&name[*at..]) <= room * part;
    // The last words, if that leaves the first ones something.
    let word = |at: &usize| name[..*at].ends_with([' ', '-', '.', '_', '/']);
    let of_words = ends.clone().filter(word).find(|at| fits(at, 0.6));
    let Some(end) = of_words.or_else(|| ends.clone().find(|at| fits(at, 0.45))) else {
        return short(name, room);
    };
    let left = room - width(&name[end..]);
    let start = ends.take_while(|at| width(&name[..*at]) <= left).last();
    let start = name[..start.unwrap_or(0)].trim_end();
    format!("{start}…{}", &name[end..])
}

fn date(at: i64) -> js_sys::Date {
    js_sys::Date::new(&JsValue::from_f64(at as f64))
}

/// Of the time zone of this computer, such as `+09:00`.
pub fn offset() -> String {
    // It counts from the local time to UTC.
    offset_of(-js_sys::Date::new_0().get_timezone_offset() as i32)
}

pub fn offset_of(minutes: i32) -> String {
    let sign = if minutes < 0 { '-' } else { '+' };
    let minutes = minutes.abs();
    format!("{sign}{:02}:{:02}", minutes / 60, minutes % 60)
}

/// The time of the day, in the time zone of this computer.
pub fn clock(at: i64) -> String {
    let date = date(at);
    format!("{:02}:{:02}", date.get_hours(), date.get_minutes())
}

pub fn day(at: i64) -> String {
    let date = date(at);
    format!("{}월 {}일", date.get_month() + 1, date.get_date())
}

/// The time alone for today, else with the date.
pub fn time(at: i64) -> String {
    let clock = format!("{}:{:02}", clock(at), date(at).get_seconds());
    if day(at) == day(js_sys::Date::now() as i64) {
        clock
    } else {
        format!("{} {clock}", day(at))
    }
}

/// The end of a time that began at `from`, without the date when it is the same.
pub fn until(from: i64, to: i64) -> String {
    if day(from) == day(to) {
        format!("{}:{:02}", clock(to), date(to).get_seconds())
    } else {
        time(to)
    }
}

/// How long something took.
pub fn length(milliseconds: i64) -> String {
    let seconds = milliseconds / 1000;
    let (large, small, units) = match seconds {
        ..60 => return format!("{seconds}초"),
        60..3600 => (seconds / 60, seconds % 60, ("분", "초")),
        3600.. => (seconds / 3600, seconds % 3600 / 60, ("시간", "분")),
    };
    match small {
        0 => format!("{large}{}", units.0),
        _ => format!("{large}{} {small}{}", units.0, units.1),
    }
}

/// How long until something ends.
pub fn left(milliseconds: i64) -> String {
    match milliseconds / 60_000 {
        ..1 => "1분 미만 남음".to_owned(),
        minutes @ 1..60 => format!("{minutes}분 남음"),
        minutes @ 60..2880 => format!("{}시간 남음", minutes / 60),
        minutes => format!("{}일 남음", minutes / 1440),
    }
}

/// The name of a device without its domain. An address stays as it is.
pub fn host(name: &str) -> &str {
    match name.split_once('.') {
        Some((first, _)) if !first.is_empty() && !first.bytes().all(|one| one.is_ascii_digit()) => {
            first
        }
        _ => name,
    }
}

/// The name in an entity such as `host:build-01`.
pub fn entity(id: &str) -> &str {
    match id.split_once(':') {
        Some((field, name)) if event_field(field) => name,
        _ => id,
    }
}

fn event_field(name: &str) -> bool {
    crate::names::SUBJECTS.iter().any(|(id, ..)| *id == name)
}

/// Who or what did it.
pub fn actor(event: &Event) -> &str {
    ["user", "run", "process", "src_ip", "host"]
        .iter()
        .find_map(|field| event.subject(field))
        .unwrap_or("-")
}

/// What it was done to.
pub fn target(event: &Event) -> String {
    let value = |field: &str| event.values.get(field).map(plain);
    if let Some(address) = event.subject("dst_ip") {
        return value("dst_port").map_or(address.to_owned(), |port| format!("{address}:{port}"));
    }
    ["path", "tool", "model", "subject"]
        .iter()
        .find_map(|field| value(field))
        .or_else(|| event.subject("host").map(str::to_owned))
        .or_else(|| value("message"))
        .unwrap_or_else(|| "-".to_owned())
}

pub fn plain(value: &serde_json::Value) -> String {
    match value {
        serde_json::Value::String(text) => text.clone(),
        other => other.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_name_keeps_its_end() {
        assert_eq!(middle("web-01", 60.0), "web-01");
        let name = "에이전트 실행 기록 02";
        assert_eq!(middle(name, 110.0), "에이전…기록 02");
        assert_eq!(middle("203.0.113.144", 90.0), "203.0.…144");
        // A last word that is too long is cut too.
        assert_eq!(middle("aaaaaaaaaaaaaaaa", 80.0), "aaaaa…aaa");
        for room in 30..200 {
            assert!(width(&middle(name, f64::from(room))) <= f64::from(room));
        }
    }

    #[test]
    fn what_is_left_has_one_unit() {
        const MINUTE: i64 = 60_000;
        assert_eq!(left(-1), "1분 미만 남음");
        assert_eq!(left(59 * MINUTE), "59분 남음");
        assert_eq!(left(119 * MINUTE), "1시간 남음");
        assert_eq!(left(48 * 60 * MINUTE), "2일 남음");
    }

    #[test]
    fn numbers_and_names_are_short() {
        assert_eq!(number(0), "0");
        assert_eq!(number(999), "999");
        assert_eq!(number(1_234_567), "1,234,567");
        assert_eq!(size(0), "0 B");
        assert_eq!(size(999_600), "1.0 MB");
        assert_eq!(size(28_400_000_000), "28 GB");
        assert_eq!(short("connector", 100.0), "connector");
        assert_eq!(short("a long name", 50.0), "a long…");
        assert_eq!(host("build-01.example.com"), "build-01");
        assert_eq!(host("192.0.2.7"), "192.0.2.7");
        assert_eq!(host("deploy"), "deploy");
        assert_eq!(entity("host:build-01"), "build-01");
        assert_eq!(entity("2001:db8::1"), "2001:db8::1");
        assert_eq!(length(59_999), "59초");
        assert_eq!(length(61_000), "1분 1초");
        assert_eq!(length(7_260_000), "2시간 1분");
        assert_eq!(length(1_800_000), "30분");
    }

    #[test]
    fn an_event_says_who_did_what() {
        let event: Event = serde_json::from_str(
            r#"{"id":"1","connector":"c","occurred_at":0,"severity":"info","class":null,
            "subject":{"host":"h","user":null,"run":"r1","dst_ip":"10.0.0.1"},"values":{"dst_port":443,"path":"/x"}}"#,
        )
        .unwrap();
        assert_eq!(actor(&event), "r1");
        assert_eq!(target(&event), "10.0.0.1:443");
    }
}
