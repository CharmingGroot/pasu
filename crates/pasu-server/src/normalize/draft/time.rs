//! How the times of a sample are written.

use moldette::config::{Config, Registry};
use moldette::{Pipeline, Response, Value as Field};
use serde_json::Value;

use super::sample::written;

/// Formats of moldette, and whether they leave out the offset.
#[derive(Clone, Copy, Debug)]
pub(super) struct Time {
    /// Empty for RFC 3339, which needs none.
    pub(super) formats: &'static [&'static str],
    local: bool,
}

const fn time(formats: &'static [&'static str], local: bool) -> Time {
    Time { formats, local }
}

/// The first that reads every time of the sample counts.
const TIMES: [Time; 12] = [
    time(&[], false),
    time(&["[unix_timestamp]"], false),
    time(&["[unix_timestamp precision:millisecond]"], false),
    time(&["[unix_timestamp precision:microsecond]"], false),
    time(&["[unix_timestamp precision:nanosecond]"], false),
    time(
        &[
            "[year]-[month]-[day]T[hour]:[minute]:[second][optional [.[subsecond]]][offset_hour sign:mandatory][optional [:]][offset_minute]",
            "[year]-[month]-[day] [hour]:[minute]:[second][optional [.[subsecond]]] [offset_hour sign:mandatory][optional [:]][offset_minute]",
        ],
        false,
    ),
    time(
        &["[day]/[month repr:short]/[year]:[hour]:[minute]:[second] [offset_hour sign:mandatory][offset_minute]"],
        false,
    ),
    time(
        &["[year]-[month]-[day]T[hour]:[minute]:[second][optional [.[subsecond]]]"],
        true,
    ),
    time(
        &["[year]-[month]-[day] [hour]:[minute]:[second][optional [.[subsecond]]]"],
        true,
    ),
    time(
        &["[year]/[month]/[day] [hour]:[minute]:[second][optional [.[subsecond]]]"],
        true,
    ),
    time(&["[year][month][day][hour][minute][second]"], true),
    time(
        &["[month repr:short] [day padding:space] [hour]:[minute]:[second]"],
        true,
    ),
];

impl Time {
    /// The times do not say their offset.
    pub(super) fn is_local(self) -> bool {
        self.local
    }

    /// What the op `timestamp` is given.
    pub(super) fn op(self, offset: &str) -> String {
        let formats: Vec<_> = self.formats.iter().map(|one| format!("{one:?}")).collect();
        let formats = formats.join(", ");
        match self.local {
            true => format!("{{formats: [{formats}], offset: \"{offset}\"}}"),
            false => format!("{{formats: [{formats}]}}"),
        }
    }

    fn reads(self, values: &[&Value]) -> bool {
        let via = match self.formats {
            [] => String::new(),
            _ => format!(", via: [{{timestamp: {}}}]", self.op("+00:00")),
        };
        let text = format!(
            "
schemas: [{{name: time, version: 1, fields: [{{name: at, type: timestamp}}]}}]
parser: {{format: text, fields: {{text: text}}}}
mapper: {{schema: {{name: time, version: 1}}, rules: [{{target: at, from: text{via}}}]}}
resp: {{schema: {{name: time, version: 1}}}}
"
        );
        let specs = Config::from_yaml(&text).and_then(|config| config.build(&Registry::new()));
        let Some(pipeline) = specs.ok().and_then(|one| Pipeline::from_specs(&one).ok()) else {
            return false;
        };
        let context = moldette::Timestamp::new(0, 0, 0).map(moldette::Context::with_reference);
        let Some(context) = context else { return false };
        values.iter().all(|value| {
            let text = written(value);
            let response = pipeline.process_with(&text, &context);
            matches!(&response, Response::Ok(mapped) if matches!(mapped.get("at"), Some(Field::Timestamp(_))))
        })
    }
}

/// `None` if the values are no times, or written in a way that is not known.
pub(super) fn find(values: &[&Value]) -> Option<Time> {
    // Any number is a count of seconds, nanoseconds and so on.
    let digits = |value: &&Value| {
        let text = written(value);
        let is_number = text.bytes().all(|byte| byte.is_ascii_digit());
        is_number.then_some(text.len())
    };
    let length = values.first().map(digits)?;
    let same = values.iter().map(digits).all(|one| one == length);
    let times = match length {
        Some(10) if same => &TIMES[1..2],
        Some(13) if same => &TIMES[2..3],
        Some(16) if same => &TIMES[3..4],
        Some(19) if same => &TIMES[4..5],
        Some(14) if same => &TIMES[10..11],
        Some(_) => return None,
        None => &TIMES[..],
    };
    times.iter().copied().find(|time| time.reads(values))
}

pub(super) fn check_offset(offset: &str) -> Result<(), String> {
    let number = |text: &str, most: u32| {
        let digits = text.len() == 2 && text.bytes().all(|byte| byte.is_ascii_digit());
        digits && text.parse().is_ok_and(|number: u32| number <= most)
    };
    let parts = offset.strip_prefix(['+', '-']);
    match parts.and_then(|parts| parts.split_once(':')) {
        Some((hours, minutes)) if number(hours, 14) && number(minutes, 59) => Ok(()),
        _ => Err("the offset must be one such as +09:00".to_owned()),
    }
}
