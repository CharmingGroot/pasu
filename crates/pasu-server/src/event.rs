//! What the modules hand to each other.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::asset::Record;

/// Milliseconds since the Unix epoch.
pub type Millis = i64;

/// A record as a connector received it. `id` is the same for a redelivery.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Raw {
    pub id: String,
    pub connector: String,
    pub received_at: Millis,
    pub body: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum Value {
    #[serde(serialize_with = "plain_number")]
    Number(f64),
    Text(String),
}

/// Whom or what an event is about. A connector fills in what it knows.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Subject {
    pub host: Option<String>,
    pub user: Option<String>,
    pub process: Option<String>,
    pub src_ip: Option<String>,
    pub dst_ip: Option<String>,
    pub run: Option<String>,
}

impl Subject {
    /// The fields that can name an asset.
    pub fn assets(&self) -> impl Iterator<Item = (&'static str, &str)> {
        let fields = [
            ("host", &self.host),
            ("user", &self.user),
            ("src_ip", &self.src_ip),
            ("dst_ip", &self.dst_ip),
        ];
        let fields = fields.into_iter();
        fields.filter_map(|(field, value)| Some((field, value.as_deref()?)))
    }
}

/// How a rule of the connector classified a record.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Class {
    pub kind: String,
    /// The name of the rule, unique within the connector.
    pub rule: String,
    /// ATT&CK technique ids.
    pub techniques: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Event {
    /// The id of the raw record.
    pub id: String,
    pub connector: String,
    /// Version of the connector bundle that read the record.
    pub connector_version: String,
    pub received_at: Millis,
    pub occurred_at: Millis,
    /// False when the record has no time and `received_at` stands in for it.
    pub has_own_time: bool,
    pub severity: Severity,
    /// The severity as the source wrote it.
    pub source_severity: Option<String>,
    /// `None` when no rule applied. That is not the same as a normal event.
    pub class: Option<Class>,
    pub subject: Subject,
    pub values: BTreeMap<String, Value>,
    /// Fields that had a text no value could be read from.
    pub unread_fields: Vec<String>,
}

/// What became of one raw record.
#[derive(Clone, Debug, PartialEq)]
pub enum Outcome {
    Event(Box<Event>),
    /// The connector describes assets.
    Asset(Box<Record>),
    /// The record stays stored and can be read again with another connector.
    Quarantined {
        reason: String,
    },
}

impl Event {
    /// The entity that correlation rules compare, prefixed with its type.
    #[must_use]
    pub fn entity(&self) -> Option<String> {
        let subject = &self.subject;
        [
            ("host", &subject.host),
            ("user", &subject.user),
            ("run", &subject.run),
            ("ip", &subject.src_ip),
        ]
        .into_iter()
        .find_map(|(kind, name)| name.as_ref().map(|name| format!("{kind}:{name}")))
    }
}
/// A port is 443 and not 443.0.
#[allow(clippy::trivially_copy_pass_by_ref)] // The form that serde calls.
fn plain_number<S: serde::Serializer>(number: &f64, serializer: S) -> Result<S::Ok, S::Error> {
    const EXACT: f64 = 9_007_199_254_740_992.0;
    if number.fract() == 0.0 && number.abs() <= EXACT {
        #[allow(clippy::cast_possible_truncation)]
        return serializer.serialize_i64(*number as i64);
    }
    serializer.serialize_f64(*number)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_whole_number_has_no_fraction() {
        let text = |number| serde_json::to_string(&Value::Number(number)).unwrap();
        assert_eq!(text(443.0), "443");
        assert_eq!(text(-2.0), "-2");
        assert_eq!(text(0.5), "0.5");
        assert_eq!(text(1e300), "1e+300");
        assert_eq!(
            serde_json::from_str::<Value>("443").unwrap(),
            Value::Number(443.0)
        );
    }
}
