//! The records that a draft is written from.

use std::collections::BTreeMap;

use serde_json::{Map, Value};

use super::{Counted, Path};
use crate::normalize::check::is_fixed;
use crate::normalize::records::Framing;

/// Its examples, with every quote escaped, still fit into a file.
const MAX_BYTES: usize = 512 * 1024;
const MAX_RECORDS: usize = 500;
const MAX_PATHS: usize = 300;
const MAX_DEPTH: usize = 10;
const MAX_EXAMPLES: usize = 3;
const MAX_SHOWN: usize = 120;

pub(super) struct Sample {
    pub(super) framing: Framing,
    pub(super) records: Vec<(String, Value)>,
    /// In the order in which the records have them.
    paths: Vec<String>,
}

impl Sample {
    pub(super) fn read(text: &str) -> Result<Self, String> {
        if text.len() > MAX_BYTES {
            return Err(format!("the sample is longer than {MAX_BYTES} bytes"));
        }
        let text = text.trim();
        let framing = match serde_json::from_str(text) {
            Ok(Value::Array(_)) => Framing::JsonArray,
            // A sender of one line can send more of them, too.
            Ok(Value::Object(_)) if text.contains('\n') => Framing::One,
            _ => Framing::Lines,
        };
        let mut records = Vec::new();
        for (number, record) in (1..).zip(framing.divide(text.as_bytes())?) {
            match serde_json::from_str(&record) {
                Ok(value @ Value::Object(_)) => records.push((record, value)),
                _ => return Err(format!("record {number} is not a JSON object")),
            }
            if records.len() == MAX_RECORDS {
                break;
            }
        }
        let mut paths = Vec::new();
        for (_, record) in &records {
            if let Value::Object(object) = record {
                walk(object, "", 1, &mut paths);
            }
        }
        if paths.is_empty() {
            return Err("the sample has no value".to_owned());
        }
        Ok(Self {
            framing,
            records,
            paths,
        })
    }

    pub(super) fn all_paths(&self) -> &[String] {
        &self.paths
    }

    pub(super) fn has(&self, path: &str) -> bool {
        self.paths.iter().any(|one| one == path)
    }

    /// The values at a path, one for each record that has one.
    pub(super) fn values(&self, path: &str) -> Vec<&Value> {
        let records = self.records.iter();
        let values = records.filter_map(|(_, record)| record.pointer(path));
        values.filter(|value| is_value(value)).collect()
    }

    /// The different values at a path as text, most frequent first.
    pub(super) fn counted(&self, path: &str) -> Vec<Counted> {
        let mut counts: BTreeMap<String, usize> = BTreeMap::new();
        for value in self.values(path) {
            *counts.entry(written(value)).or_default() += 1;
        }
        let counts = counts.into_iter();
        let mut counts: Vec<_> = counts
            .map(|(value, records)| Counted { value, records })
            .collect();
        counts.sort_by_key(|one| std::cmp::Reverse(one.records));
        counts
    }

    pub(super) fn paths(&self) -> Vec<Path> {
        let one = |path: &String| {
            let counted = self.counted(path);
            let examples = counted.iter().take(MAX_EXAMPLES);
            Path {
                path: path.clone(),
                name: field_name(path),
                values: examples.map(|one| short(&one.value)).collect(),
                records: counted.iter().map(|one| one.records).sum(),
            }
        };
        self.paths.iter().map(one).collect()
    }
}

/// Lists are left out: a field of an event is one value.
fn walk(object: &Map<String, Value>, above: &str, depth: usize, paths: &mut Vec<String>) {
    for (key, value) in object {
        let path = format!("{above}/{}", key.replace('~', "~0").replace('/', "~1"));
        match value {
            Value::Object(object) if depth < MAX_DEPTH => walk(object, &path, depth + 1, paths),
            value if is_value(value) && paths.len() < MAX_PATHS && !paths.contains(&path) => {
                paths.push(path);
            }
            _ => {}
        }
    }
}

fn is_value(value: &Value) -> bool {
    match value {
        Value::String(text) => !text.trim().is_empty(),
        Value::Number(_) | Value::Bool(_) => true,
        _ => false,
    }
}

pub(super) fn written(value: &Value) -> String {
    match value {
        Value::String(text) => text.clone(),
        other => other.to_string(),
    }
}

fn short(text: &str) -> String {
    match text.char_indices().nth(MAX_SHOWN) {
        Some((end, _)) => format!("{}…", &text[..end]),
        None => text.to_owned(),
    }
}

/// `a-z`, `0-9` and `_`, or nothing if the text has none of them.
pub(super) fn plain(text: &str) -> String {
    let mut out = String::new();
    let mut before = ' ';
    for c in text.chars() {
        if c.is_ascii_alphanumeric() {
            if c.is_ascii_uppercase() && before.is_ascii_lowercase() {
                out.push('_');
            }
            out.push(c.to_ascii_lowercase());
        } else if !out.is_empty() && !out.ends_with('_') {
            out.push('_');
        }
        before = c;
    }
    out.truncate(40);
    out.trim_end_matches('_').to_owned()
}

fn field_name(path: &str) -> String {
    let name = plain(path);
    if name.is_empty() || is_fixed(&name) || ["entity", "tag"].contains(&&*name) {
        return format!("source_{name}").trim_end_matches('_').to_owned();
    }
    name
}
