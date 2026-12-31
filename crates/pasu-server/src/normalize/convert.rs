//! Turns a moldette response into an event.

use std::collections::BTreeMap;

use moldette::{EmptiedField, Mapped, Response, Timestamp, Value as Field};

use super::check::{field, is_fixed};
use crate::event::{Class, Event, Millis, Outcome, Raw, Severity, Subject, Value};

/// Every whole number up to here is a different `f64`.
const MAX_EXACT: i64 = 1 << 53;

pub(super) fn quarantined(reason: impl Into<String>) -> Outcome {
    Outcome::Quarantined {
        reason: reason.into(),
    }
}

/// A reason names fields and never contains a text of the record.
pub(super) fn outcome(response: &Response<'_>, raw: &Raw, version: &str) -> Outcome {
    match response {
        Response::Ok(mapped) => event(mapped, raw, version),
        other => refused(other),
    }
}

/// The same for every connector.
pub(super) fn refused(response: &Response<'_>) -> Outcome {
    match response {
        Response::Ok(_) => quarantined("the record gives nothing"),
        // moldette does not promise that its reason quotes nothing.
        Response::Malformed(_) => quarantined("malformed: the parser cannot read the record"),
        Response::MissingRequired(missing) => {
            let absent = missing.fields().iter().map(|name| {
                let emptied = missing.emptied().iter().find(|field| field.name() == name);
                emptied.map_or_else(|| name.to_string(), describe)
            });
            quarantined(format!("missing required: {}", join(absent)))
        }
        Response::Emptied(fields) => quarantined(format!(
            "fields without a value: {}",
            join(fields.iter().map(describe))
        )),
    }
}

fn describe(field: &EmptiedField<'_>) -> String {
    format!("{} (no value from {})", field.name(), field.by())
}

fn join(names: impl Iterator<Item = String>) -> String {
    names.collect::<Vec<_>>().join(", ")
}

fn event(mapped: &Mapped<'_>, raw: &Raw, version: &str) -> Outcome {
    let get = |name| mapped.get(name).and_then(text);
    let Some(severity) = get(field::SEVERITY).as_deref().and_then(severity) else {
        return quarantined("severity: not one of info, low, medium, high and critical");
    };
    let mut unread_fields: Vec<String> = mapped
        .emptied()
        .map(|field| field.name().to_owned())
        .collect();

    let (techniques, all_read) = techniques(mapped);
    let has_techniques = !techniques.is_empty();
    let class = match (get(field::KIND), get(field::RULE)) {
        (Some(kind), Some(rule)) => Some(Class {
            kind,
            rule,
            techniques,
        }),
        (None, None) => None,
        _ => return quarantined("kind and rule: one has no value"),
    };
    // Without a class an event has no place for its techniques.
    if !all_read || (class.is_none() && has_techniques) {
        unread_fields.push(field::TECHNIQUES.to_owned());
    }

    let own_time = match mapped.get(field::OCCURRED_AT) {
        Some(Field::Timestamp(time)) => millis(time),
        _ => None,
    };

    let mut values = BTreeMap::new();
    for (name, value) in mapped.iter().filter(|(name, _)| !is_fixed(name)) {
        match value {
            Field::Int(number) if !(-MAX_EXACT..=MAX_EXACT).contains(number) => {
                unread_fields.push(name.to_owned());
            }
            value => {
                if let Some(value) = extra(value) {
                    values.insert(name.to_owned(), value);
                }
            }
        }
    }

    Outcome::Event(Box::new(Event {
        id: raw.id.clone(),
        connector: raw.connector.clone(),
        connector_version: version.to_owned(),
        received_at: raw.received_at,
        occurred_at: own_time.unwrap_or(raw.received_at),
        has_own_time: own_time.is_some(),
        severity,
        source_severity: get(field::SOURCE_SEVERITY),
        class,
        subject: Subject {
            host: get(field::HOST),
            user: get(field::USER),
            process: get(field::PROCESS),
            src_ip: get(field::SRC_IP),
            dst_ip: get(field::DST_IP),
            run: get(field::RUN),
        },
        values,
        unread_fields,
    }))
}

/// The exact names of [`Severity`]. A configuration maps the words of its
/// source to them with `lookup`.
pub(super) fn severity(text: &str) -> Option<Severity> {
    match text {
        "info" => Some(Severity::Info),
        "low" => Some(Severity::Low),
        "medium" => Some(Severity::Medium),
        "high" => Some(Severity::High),
        "critical" => Some(Severity::Critical),
        _ => None,
    }
}

/// The technique ids, and whether every item was one.
fn techniques(mapped: &Mapped<'_>) -> (Vec<String>, bool) {
    let Some(Field::List(items)) = mapped.get(field::TECHNIQUES) else {
        return (Vec::new(), true);
    };
    let ids: Vec<String> = items
        .iter()
        .filter_map(text)
        .filter(|id| is_technique(id))
        .collect();
    let all_read = ids.len() == items.len();
    (ids, all_read)
}

/// `T1110` or, with a sub-technique, `T1110.001`.
fn is_technique(id: &str) -> bool {
    let digits = |text: &str, len| text.len() == len && text.bytes().all(|b| b.is_ascii_digit());
    let Some(number) = id.strip_prefix('T') else {
        return false;
    };
    match number.split_once('.') {
        Some((technique, sub)) => digits(technique, 4) && digits(sub, 3),
        None => digits(number, 4),
    }
}

fn millis(time: &Timestamp) -> Option<Millis> {
    time.seconds()
        .checked_mul(1000)?
        .checked_add(Millis::from(time.nanos() / 1_000_000))
}

fn extra(value: &Field<'_>) -> Option<Value> {
    match value {
        #[allow(clippy::cast_precision_loss)] // Within MAX_EXACT.
        Field::Int(number) => Some(Value::Number(*number as f64)),
        Field::Float(number) => Some(Value::Number(*number)),
        value => text(value).map(Value::Text),
    }
}

/// A blank text is no value: it would relate all events that have one.
pub(super) fn text(value: &Field<'_>) -> Option<String> {
    match value {
        Field::Str(text) if text.trim().is_empty() => None,
        Field::Str(text) => Some(text.to_string()),
        Field::Bool(flag) => Some(flag.to_string()),
        Field::Ip(address) => Some(address.to_canonical().to_string()),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn class(fields: &[&'static str]) -> Result<Option<Class>, String> {
        let mut mapped = Mapped::new();
        for name in fields {
            mapped.insert(*name, Field::Str((*name).into()));
        }
        mapped.insert(field::SEVERITY, Field::Str("low".into()));
        let raw = Raw {
            id: String::new(),
            connector: String::new(),
            received_at: 0,
            body: String::new(),
        };
        match event(&mapped, &raw, "1") {
            Outcome::Event(event) => Ok(event.class),
            Outcome::Quarantined { reason } => Err(reason),
            Outcome::Asset(_) => unreachable!(),
        }
    }

    #[test]
    fn kind_and_rule_come_together() {
        assert!(class(&["kind", "rule"]).unwrap().is_some());
        assert!(class(&[]).unwrap().is_none());
        assert!(class(&["kind"]).is_err());
        assert!(class(&["rule"]).is_err());
    }
}
