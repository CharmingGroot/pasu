//! Writes the files of a draft in the form of the bundles that come with the
//! server, so that a person can go on with them.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::net::IpAddr;

use serde_json::Value;

use super::guess::WORDS;
use super::sample::{written, Sample};
use super::time::Time;
use super::{Choices, KIND_SOURCE, TIME_SOURCE};
use crate::event::{Outcome, Severity};
use crate::normalize::check::{field, is_fixed};
use crate::normalize::{CLASSIFIER, CONFIGURATION, EXAMPLES, MANIFEST, NAMES};

pub(super) struct Writer<'a> {
    pub(super) name: &'a str,
    pub(super) title: &'a str,
    pub(super) offset: &'a str,
    pub(super) sample: &'a Sample,
    pub(super) choices: &'a Choices,
    /// From the names of kinds to the kinds.
    pub(super) kinds: &'a BTreeMap<String, String>,
    /// The kinds that have a name already.
    pub(super) named: &'a BTreeMap<String, String>,
    pub(super) time: Option<Time>,
}

impl Writer<'_> {
    /// All files. The examples expect nothing yet.
    pub(super) fn files(&self) -> BTreeMap<String, String> {
        let files = [
            (MANIFEST, self.manifest()),
            (CONFIGURATION, self.configuration()),
            (CLASSIFIER, self.classifier()),
            (NAMES, self.names()),
            (EXAMPLES, self.unexpected()),
        ];
        let files = files.into_iter();
        files.map(|(path, text)| (path.to_owned(), text)).collect()
    }

    fn manifest(&self) -> String {
        let mut out = format!(
            "name: {}\nversion: \"1\"\ngroup: custom\nrecords: {}\n",
            quoted(self.name),
            self.sample.framing.name()
        );
        if let Some(path) = &self.choices.event_id {
            let _ = writeln!(out, "event_id: {}", quoted(path));
        }
        out
    }

    fn configuration(&self) -> String {
        let mut out = "schemas:
  - name: event
    version: 1
    fields:
      - {name: occurred_at, type: timestamp}
      - {name: severity, type: string, required: true}
      - {name: source_severity, type: string}
      - {name: kind, type: string}
      - {name: rule, type: string}
      - {name: techniques, type: string, list: true}
      - {name: host, type: string}
      - {name: user, type: string}
      - {name: process, type: string}
      - {name: src_ip, type: ip}
      - {name: dst_ip, type: ip}
      - {name: run, type: string}
"
        .to_owned();
        let fields = &self.choices.fields;
        for (name, path) in fields.iter().filter(|(name, _)| !is_fixed(name)) {
            let ty = type_of(&self.sample.values(path));
            let _ = writeln!(out, "      - {{name: {name}, type: {ty}}}");
        }
        out.push_str("\nparser:\n  format: json\n  fields:\n");
        let formats = self.time.filter(|time| !time.formats.is_empty());
        for (name, path) in fields {
            let name = match formats {
                Some(_) if name == field::OCCURRED_AT => TIME_SOURCE,
                _ => name,
            };
            let _ = writeln!(out, "    {name}: {}", quoted(path));
        }
        let kind = self.choices.kind.as_ref();
        let kind = kind.or(self.sample.all_paths().first());
        if let Some(path) = kind {
            let _ = writeln!(out, "    {KIND_SOURCE}: {}", quoted(path));
        }
        if let Some(path) = &self.choices.event_id {
            let _ = writeln!(out, "  ignored: [{}]", quoted(path));
        }
        out.push_str("\nmapper:\n  schema: {name: event, version: 1}\n");
        if let Some(time) = formats {
            let op = time.op(self.offset);
            let _ = writeln!(
                out,
                "  rules:\n    - target: occurred_at\n      from: {TIME_SOURCE}\n      via:\n        - timestamp: {op}"
            );
        }
        out.push_str("\nresp:\n  schema: {name: event, version: 1}\n");
        out
    }

    fn classifier(&self) -> String {
        let mut out = format!(
            "mapper:\n  schema: {{name: event, version: 1}}\n  classifiers:\n    - from: {KIND_SOURCE}\n      fields: [kind, rule]\n      rules:\n"
        );
        let mut values: BTreeMap<&str, Vec<String>> = BTreeMap::new();
        for (value, name) in &self.choices.kinds {
            let values = values.entry(&self.kinds[name]).or_default();
            values.push(quoted(value));
        }
        for (kind, values) in values {
            let when = match self.choices.kind {
                Some(_) => format!("{{field: {KIND_SOURCE}, in: [{}]}}", values.join(", ")),
                // Every record has a value there or has none.
                None => format!(
                    "{{any: [{{field: {KIND_SOURCE}, exists: true}}, {{field: {KIND_SOURCE}, exists: false}}]}}"
                ),
            };
            let rule = kind.replace('_', "-");
            let _ = writeln!(
                out,
                "        - when: {when}\n          values: {{kind: {}, rule: {}}}",
                quoted(kind),
                quoted(&rule)
            );
        }
        out.push_str("  rules:\n");
        for (when, severity) in self.severities() {
            let severity = severity_name(severity);
            let _ = writeln!(
                out,
                "    - {{target: severity, constant: {severity}, when: {{field: source_severity, {when}}}}}"
            );
        }
        out.push_str("    # Everything else.\n    - {target: severity, constant: medium}\n");
        out
    }

    /// Conditions in the order in which they are tried.
    fn severities(&self) -> Vec<(String, Severity)> {
        let Some(path) = self.choices.fields.get(field::SOURCE_SEVERITY) else {
            return Vec::new();
        };
        if let Some(ranges) = ranges(&self.choices.severities) {
            return ranges;
        }
        let mut values: BTreeMap<Severity, Vec<String>> = BTreeMap::new();
        for (value, severity) in &self.choices.severities {
            values.entry(*severity).or_default().push(quoted(value));
        }
        let own = values.into_iter().rev();
        let own = own.map(|(severity, values)| (format!("in: [{}]", values.join(", ")), severity));
        let values = self.sample.values(path);
        let are_words = values.iter().any(|value| value.is_string());
        // The sample does not have every word that the source uses.
        let words = WORDS.iter().filter(|_| are_words);
        let words = words.map(|(severity, words)| {
            let pattern = quoted(&format!("(?i)^({})$", words.join("|")));
            (format!("matches: {pattern}"), *severity)
        });
        own.chain(words).collect()
    }

    fn names(&self) -> String {
        let mut out = format!("connector: {{name: {}}}\n", quoted(self.title));
        let kinds = self.kinds.iter();
        let mut new = kinds
            .filter(|(_, kind)| !self.named.contains_key(*kind))
            .peekable();
        if new.peek().is_some() {
            out.push_str("kinds:\n");
        }
        for (name, kind) in new {
            let _ = writeln!(out, "  {}: {{name: {}}}", quoted(kind), quoted(name));
        }
        out
    }

    fn unexpected(&self) -> String {
        let records = self.sample.records.iter().take(1);
        let id = self.choices.event_id.as_ref();
        let with_id = id.and_then(|id| {
            let mut records = self.sample.records.iter();
            records.find(|(_, record)| record.pointer(id).is_some())
        });
        let records = records.chain(with_id);
        let records = records.map(|(text, _)| format!("- record: {}\n", quoted(text)));
        records.collect()
    }

    /// The first record of each kind, with what it gives.
    pub(super) fn examples(&self, outcomes: &[Outcome]) -> String {
        let mut out = String::new();
        let mut kinds = BTreeSet::new();
        let mut number = 0;
        let mut has_id = self.choices.event_id.is_none();
        for ((text, record), outcome) in self.sample.records.iter().zip(outcomes) {
            let Outcome::Event(event) = outcome else {
                continue;
            };
            let id = self.choices.event_id.as_ref();
            let id = id.is_some_and(|id| record.pointer(id).is_some());
            let kind = event.class.as_ref().map(|class| class.kind.as_str());
            let is_new = kinds.insert(kind);
            if !is_new && (has_id || !id) {
                continue;
            }
            has_id |= id;
            number += 1;
            let _ = writeln!(out, "- name: example {number}\n  record: {}", quoted(text));
            out.push_str("  fields:\n");
            let severity = severity_name(event.severity);
            let _ = writeln!(out, "    severity: {severity}");
            let _ = match kind {
                Some(kind) => writeln!(out, "    kind: {}", quoted(kind)),
                None => writeln!(out, "    kind: null"),
            };
            let subject = &event.subject;
            for (name, value) in [
                (field::HOST, &subject.host),
                (field::USER, &subject.user),
                (field::PROCESS, &subject.process),
                (field::SRC_IP, &subject.src_ip),
                (field::DST_IP, &subject.dst_ip),
            ] {
                if let Some(value) = value {
                    let _ = writeln!(out, "    {name}: {}", quoted(value));
                }
            }
        }
        if out.is_empty() {
            return self.unexpected();
        }
        out
    }
}

/// A JSON string is one in YAML, too. What needs no quotes has none.
fn quoted(text: &str) -> String {
    let is_plain = |c: char| c.is_ascii_alphanumeric() || "_-/.@".contains(c);
    let starts = |c: char| c == '/' || c.is_ascii_lowercase();
    const WORDS: [&str; 8] = ["true", "false", "null", "yes", "no", "on", "off", "y"];
    if text.starts_with(starts)
        && text.chars().all(is_plain)
        && !WORDS.contains(&text)
        && text != "n"
    {
        return text.to_owned();
    }
    let mut out = String::new();
    for c in Value::from(text).to_string().chars() {
        // JSON takes these as they are and YAML does not.
        if c.is_control() || c == '\u{feff}' {
            let _ = write!(out, "\\u{:04x}", u32::from(c));
        } else {
            out.push(c);
        }
    }
    out
}

fn severity_name(severity: Severity) -> &'static str {
    match severity {
        Severity::Info => "info",
        Severity::Low => "low",
        Severity::Medium => "medium",
        Severity::High => "high",
        Severity::Critical => "critical",
    }
}

/// Numbers whose severity only rises or only falls also say what the numbers
/// between and beyond them mean.
fn ranges(severities: &BTreeMap<String, Severity>) -> Option<Vec<(String, Severity)>> {
    let numbers = severities.iter().map(|(value, severity)| {
        let is_plain = |c: char| c.is_ascii_digit() || ".-".contains(c);
        let ends = |c: char| c.is_ascii_digit();
        let is_plain = value.chars().all(is_plain) && value.ends_with(ends);
        Some((
            value.parse::<f64>().ok().filter(|_| is_plain)?,
            value,
            *severity,
        ))
    });
    let mut numbers: Vec<_> = numbers.collect::<Option<_>>()?;
    numbers.sort_by(|a, b| a.0.total_cmp(&b.0));
    let rises = numbers.windows(2).all(|two| two[0].2 <= two[1].2);
    let falls = numbers.windows(2).all(|two| two[0].2 >= two[1].2);
    let op = match (rises, falls) {
        (true, false) => {
            numbers.reverse();
            "gte"
        }
        (false, true) => "lte",
        // One severity for all says nothing about other numbers.
        _ => return None,
    };
    let (_, edge, last) = *numbers.last()?;
    let mut out: Vec<(String, Severity)> = Vec::new();
    for (_, value, severity) in &numbers {
        out.push((format!("{op}: {value}"), *severity));
    }
    // Beyond the last one it is no more severe than there.
    let beyond = if op == "gte" { "lt" } else { "gt" };
    out.push((format!("{beyond}: {edge}"), last));
    Some(out)
}

fn type_of(values: &[&Value]) -> &'static str {
    let all = |fits: fn(&str) -> bool| values.iter().all(|value| fits(&written(value)));
    if values.iter().all(|value| value.is_boolean()) {
        "bool"
    } else if values.iter().all(|value| value.is_number()) {
        if values.iter().all(|value| value.is_i64()) {
            "int"
        } else {
            "float"
        }
    } else if all(|text| text.parse::<IpAddr>().is_ok()) {
        "ip"
    } else {
        "string"
    }
}
