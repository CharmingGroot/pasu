//! Runs the example records of a bundle.

use std::collections::BTreeSet;

use moldette::config::{Config, ExampleEntry, Examples, ExpectedStatus, ExpectedValue, Registry};
use moldette::{Pipeline, Response, Timestamp, Value};

use super::check::Checked;
use super::{context, Connector, CLASSIFIER};
use crate::event::{Millis, Outcome, Raw};

/// 2026-01-01T00:00:00Z. The same for every run, so that an example whose
/// time has no year always gives the same result.
const RECEIVED_AT: Millis = 1_767_225_600_000;

/// moldette reads the expected times as well as those of the records.
const TIME_READER: &str = "
schemas: [{name: time, version: 1, fields: [{name: at, type: timestamp}]}]
parser: {format: text, fields: {at: text}}
mapper: {schema: {name: time, version: 1}}
resp: {schema: {name: time, version: 1}}
";

/// Fails at the first example that is not as expected, and otherwise returns
/// a warning for each classification rule without one.
pub(super) fn run(
    connector: &Connector,
    text: &str,
    checked: &Checked,
) -> Result<Vec<String>, String> {
    let examples = Examples::from_yaml(text)
        .map_err(|error| error.to_string())?
        .examples;
    let times = time_reader()?;
    let mut untested: BTreeSet<&str> = checked.rules.iter().map(String::as_str).collect();
    let mut events = 0;
    for (number, example) in (1..).zip(&examples) {
        let label = example
            .name
            .as_ref()
            .map_or_else(|| format!("example {number}"), |name| format!("`{name}`"));
        let event = check(connector, example, checked, &times)
            .map_err(|reason| format!("{label}: {reason}"))?;
        match event {
            Some(Outcome::Event(event)) => {
                events += 1;
                if let Some(class) = &event.class {
                    untested.remove(class.rule.as_str());
                }
            }
            Some(Outcome::Asset(_)) => events += 1,
            Some(Outcome::Quarantined { .. }) | None => {}
        }
    }
    if events == 0 {
        return Err("no example gives an event or an asset".to_owned());
    }
    if connector.manifest.event_id.is_some()
        && !examples
            .iter()
            .any(|example| connector.source_id(&example.record).is_some())
    {
        return Err("no example has a value at the event_id of connector.yaml".to_owned());
    }
    Ok(untested
        .into_iter()
        .map(|rule| format!("{CLASSIFIER}: no example for the classification rule `{rule}`"))
        .collect())
}

/// What an example with the status `ok` gives.
fn check(
    connector: &Connector,
    example: &ExampleEntry,
    checked: &Checked,
    times: &Pipeline,
) -> Result<Option<Outcome>, String> {
    if let Some((name, _)) = example
        .fields
        .iter()
        .find(|(name, _)| checked.schema.field(name).is_none())
    {
        return Err(format!("the schema has no field `{name}`"));
    }
    let raw = Raw {
        id: "example".to_owned(),
        connector: connector.name().to_owned(),
        received_at: RECEIVED_AT,
        body: example.record.clone(),
    };
    let context = context(raw.received_at).ok_or("the reference time is out of range")?;
    let response = connector.pipeline.process_with(&raw.body, &context);
    let outcome = connector.outcome(&response, &raw);

    let status = status(&response);
    if status != example.status {
        let reason = match outcome {
            Outcome::Event(_) | Outcome::Asset(_) => String::new(),
            Outcome::Quarantined { reason } => format!(" ({reason})"),
        };
        return Err(format!("expected {}, got {status}{reason}", example.status));
    }
    let Response::Ok(mapped) = &response else {
        return Ok(None);
    };
    let unread: &[String] = match &outcome {
        Outcome::Event(event) => &event.unread_fields,
        Outcome::Asset(_) => &[],
        Outcome::Quarantined { reason } => return Err(reason.clone()),
    };
    for (name, expected) in &example.fields {
        let is_unread = *expected != ExpectedValue::Absent && unread.contains(name);
        if is_unread || !is_expected(expected, mapped.get(name), times) {
            let got = mapped.get(name).filter(|_| !is_unread);
            let got = got.map_or_else(|| "nothing".to_owned(), written);
            let expected = match expected {
                ExpectedValue::Text(text) => format!("`{text}`"),
                ExpectedValue::List(texts) => format!("`{}`", texts.join(", ")),
                _ => "nothing".to_owned(),
            };
            return Err(format!("{name}: expected {expected}, got {got}"));
        }
    }
    Ok(Some(outcome))
}

fn status(response: &Response<'_>) -> ExpectedStatus {
    match response {
        Response::Ok(_) => ExpectedStatus::Ok,
        Response::Malformed(_) => ExpectedStatus::Malformed,
        Response::MissingRequired(_) => ExpectedStatus::MissingRequired,
        Response::Emptied(_) => ExpectedStatus::Emptied,
    }
}

fn is_expected(expected: &ExpectedValue, value: Option<&Value<'_>>, times: &Pipeline) -> bool {
    match (expected, value) {
        (ExpectedValue::Absent, None) => true,
        (ExpectedValue::Text(text), Some(value)) => is_value(text, value, times),
        (ExpectedValue::List(texts), Some(Value::List(values))) => {
            texts.len() == values.len()
                && texts
                    .iter()
                    .zip(values)
                    .all(|(text, value)| is_value(text, value, times))
        }
        _ => false,
    }
}

/// A value as a message shows it.
fn written(value: &Value<'_>) -> String {
    fn plain(value: &Value<'_>) -> String {
        match value {
            Value::Str(value) => value.to_string(),
            Value::Int(value) => value.to_string(),
            Value::Float(value) => value.to_string(),
            Value::Bool(value) => value.to_string(),
            Value::Ip(value) => value.to_string(),
            Value::List(values) => values.iter().map(plain).collect::<Vec<_>>().join(", "),
            _ => format!("{value:?}"),
        }
    }
    format!("`{}`", plain(value))
}

fn is_value(text: &str, value: &Value<'_>, times: &Pipeline) -> bool {
    match value {
        Value::Str(value) => value == text,
        Value::Int(value) => text.parse() == Ok(*value),
        Value::Float(value) => text.parse() == Ok(*value),
        Value::Bool(value) => text.parse() == Ok(*value),
        Value::Ip(value) => text.parse() == Ok(*value),
        Value::Timestamp(value) => read_time(times, text)
            .is_some_and(|time| (time.seconds(), time.nanos()) == (value.seconds(), value.nanos())),
        _ => false,
    }
}

fn time_reader() -> Result<Pipeline, String> {
    let specs = Config::from_yaml(TIME_READER)
        .and_then(|config| config.build(&Registry::new()))
        .map_err(|error| error.to_string())?;
    Pipeline::from_specs(&specs).map_err(|error| error.to_string())
}

fn read_time(times: &Pipeline, text: &str) -> Option<Timestamp> {
    let Response::Ok(mapped) = times.process(text) else {
        return None;
    };
    match mapped.get("at") {
        Some(Value::Timestamp(time)) => Some(*time),
        _ => None,
    }
}
