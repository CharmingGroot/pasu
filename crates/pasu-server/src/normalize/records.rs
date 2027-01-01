//! Divides a request body into records.

use moldette::framing::FramerBuilder;
use serde::Deserialize;

const MAX_RECORDS: usize = 10_000;
const MAX_RECORD_LEN: usize = 1 << 20;
const BYTE_ORDER_MARK: &str = "\u{feff}";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Framing {
    /// The body is one record.
    One,
    /// Each line is a record. Blank lines are not.
    Lines,
    /// Each element of a JSON array is a record.
    JsonArray,
    /// Each log record or span of an OTLP request, at its own addresses.
    Otlp,
}

impl Framing {
    /// As `connector.yaml` has it.
    pub(super) fn name(self) -> &'static str {
        match self {
            Self::One => "one",
            Self::Lines => "lines",
            Self::JsonArray => "json_array",
            Self::Otlp => "otlp",
        }
    }

    pub(super) fn divide(self, body: &[u8]) -> Result<Vec<String>, String> {
        let text = std::str::from_utf8(body).map_err(|_| "the body is not UTF-8".to_owned())?;
        let text = text.strip_prefix(BYTE_ORDER_MARK).unwrap_or(text);
        if text.trim().is_empty() {
            return Err("the body is empty".to_owned());
        }
        match self {
            Self::Otlp => Err("the connector takes OTLP only".to_owned()),
            Self::One => one(text),
            Self::Lines => frame(&FramerBuilder::lines(), text),
            // The framer also accepts values that are not in an array.
            Self::JsonArray if !text.trim_start().starts_with('[') => {
                Err("the body is not a JSON array".to_owned())
            }
            Self::JsonArray => frame(&FramerBuilder::json(), text),
        }
    }
}

fn one(text: &str) -> Result<Vec<String>, String> {
    let record = text.strip_suffix('\n').unwrap_or(text);
    let record = record.strip_suffix('\r').unwrap_or(record);
    if record.len() > MAX_RECORD_LEN {
        return Err(format!("the record is longer than {MAX_RECORD_LEN} bytes"));
    }
    Ok(vec![record.to_owned()])
}

fn frame(builder: &FramerBuilder, text: &str) -> Result<Vec<String>, String> {
    let mut framer = builder.clone().max_record_len(MAX_RECORD_LEN).build();
    let mut records = Vec::new();
    let mut excess = false;
    let mut keep = |record: &str| {
        if record.trim().is_empty() {
            return;
        }
        if records.len() == MAX_RECORDS {
            excess = true;
            return;
        }
        records.push(record.to_owned());
    };
    framer
        .push(text.as_bytes(), &mut keep)
        .and_then(|()| framer.finish(&mut keep))
        .map_err(|error| error.to_string())?;
    if excess {
        return Err(format!("the body has more than {MAX_RECORDS} records"));
    }
    Ok(records)
}
