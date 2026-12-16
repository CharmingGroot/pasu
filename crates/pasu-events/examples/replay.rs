//! An application boundary. Never assign synthetic occurrence times to old records.
use pasu_events::{Event, Verdict, MAX_BYTES};
use serde::Deserialize;
use std::io::{self, BufRead, Read};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Legacy {
    layer: String,
    subject: String,
    verdict: Verdict,
    reason: serde_json::Value,
}

fn classify(line: &str) -> Option<&'static str> {
    if line.len() > MAX_BYTES {
        return None;
    }
    if Event::decode(line).is_ok() {
        return Some("observation");
    }
    let old: Legacy = serde_json::from_str(line).ok()?;
    if old.layer.is_empty()
        || old.subject.is_empty()
        || !(old.reason.is_string() || old.reason.is_null())
    {
        return None;
    }
    Some(match old.verdict {
        Verdict::Deny => "legacy deny unattributed",
        Verdict::Ask => "legacy ask unattributed",
        Verdict::Allow => "legacy allow unattributed",
    })
}

fn main() -> io::Result<()> {
    let mut input = io::stdin().lock();
    loop {
        let mut line = String::new();
        if input
            .by_ref()
            .take((MAX_BYTES + 2) as u64)
            .read_line(&mut line)?
            == 0
        {
            return Ok(());
        }
        let record = line.strip_suffix('\n').unwrap_or(&line);
        println!("{}", classify(record).ok_or(io::ErrorKind::InvalidData)?);
    }
}

#[test]
fn only_exact_legacy_records_can_fall_back() {
    let legacy = r#"{"layer":"proxy-tool","subject":"read","verdict":"deny","reason":"policy"}"#;
    assert_eq!(classify(legacy), Some("legacy deny unattributed"));
    assert_eq!(
        classify(&legacy.replace("\"policy\"", "null")),
        Some("legacy deny unattributed")
    );
    assert_eq!(classify(&legacy.replace("{", "{\"version\":3,")), None);
    assert_eq!(
        classify(&legacy.replace(",\"reason\":\"policy\"", "")),
        None
    );
}
