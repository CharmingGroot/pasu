//! What the paths and the values of a sample most likely are.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

use serde_json::Value;

use super::sample::{plain, written, Sample};
use super::{time, Choices, MAX_VALUES};
use crate::event::Severity;
use crate::normalize::check::field;

/// From a field to the names that its path can end with, the best first,
/// without what separates their words.
const FIELDS: [(&str, &[&str]); 14] = [
    (
        field::OCCURRED_AT,
        &[
            "occurredat",
            "eventtime",
            "timestamp",
            "time",
            "datetime",
            "detectedat",
            "alerttime",
            "starttime",
            "createdat",
            "created",
            "date",
            "ts",
        ],
    ),
    (
        field::SOURCE_SEVERITY,
        &[
            "severity",
            "severityname",
            "sev",
            "risklevel",
            "risk",
            "threatlevel",
            "criticality",
            "priority",
            "level",
        ],
    ),
    (
        "message",
        &[
            "message",
            "msg",
            "description",
            "summary",
            "title",
            "signature",
            "rulename",
            "alertname",
            "reason",
        ],
    ),
    (
        field::HOST,
        &[
            "hostname",
            "host",
            "computername",
            "computer",
            "devicename",
            "device",
            "machinename",
            "machine",
            "agentname",
            "endpoint",
            "assetname",
            "asset",
            "servername",
            "server",
        ],
    ),
    (
        field::USER,
        &[
            "username",
            "user",
            "accountname",
            "account",
            "srcuser",
            "sourceuser",
            "suser",
            "actor",
            "principal",
            "useremail",
            "email",
            "userid",
            "login",
        ],
    ),
    (
        field::PROCESS,
        &[
            "processname",
            "process",
            "image",
            "programname",
            "program",
            "exe",
            "application",
            "app",
        ],
    ),
    (
        field::SRC_IP,
        &[
            "srcip",
            "sourceip",
            "sourceaddress",
            "sourceipaddress",
            "srcaddr",
            "src",
            "source",
            "clientip",
            "remoteip",
            "remoteaddress",
            "remoteaddr",
            "ipaddress",
            "ip",
        ],
    ),
    (
        field::DST_IP,
        &[
            "dstip",
            "destip",
            "destinationip",
            "destinationaddress",
            "destinationipaddress",
            "dstaddr",
            "dst",
            "dest",
            "destination",
            "targetip",
            "serverip",
        ],
    ),
    (
        "dst_port",
        &[
            "dstport",
            "destport",
            "destinationport",
            "dport",
            "targetport",
        ],
    ),
    ("url", &["url", "requesturl", "uri"]),
    ("domain", &["domain", "domainname", "dnsquery"]),
    ("path", &["filepath", "filename", "file", "path"]),
    ("action", &["action", "outcome", "disposition", "result"]),
    ("rule_id", &["ruleid", "signatureid", "sid"]),
];
const IDS: [&str; 7] = ["eventid", "alertid", "logid", "uuid", "guid", "uid", "id"];
const KINDS: [&str; 13] = [
    "eventtype",
    "alerttype",
    "eventname",
    "eventaction",
    "type",
    "event",
    "category",
    "eventcategory",
    "classification",
    "signature",
    "rulename",
    "alertname",
    "action",
];

/// The words of a severity that need no question.
pub(super) const WORDS: [(Severity, &[&str]); 5] = [
    (
        Severity::Critical,
        &[
            "critical",
            "crit",
            "fatal",
            "emergency",
            "emerg",
            "alert",
            "치명",
            "심각",
        ],
    ),
    (
        Severity::High,
        &["high", "error", "err", "severe", "major", "높음", "위험"],
    ),
    (
        Severity::Medium,
        &[
            "medium", "med", "moderate", "warning", "warn", "보통", "중간", "경고",
        ],
    ),
    (Severity::Low, &["low", "minor", "notice", "낮음", "주의"]),
    (
        Severity::Info,
        &["info", "informational", "information", "debug", "정보"],
    ),
];

/// The paths of a first draft.
pub(super) fn paths(sample: &Sample) -> Choices {
    let mut fields = BTreeMap::new();
    let mut taken = BTreeSet::new();
    for (name, ends) in FIELDS {
        let fits = |path: &String| !taken.contains(path) && fits(name, path, sample);
        if let Some(path) = find(sample, ends, fits) {
            taken.insert(path.clone());
            fields.insert(name.to_owned(), path);
        }
    }
    // An event without a value there would be of no kind.
    // One that is always the same says nothing.
    let says_kind = |path: &String| {
        let values = sample.counted(path).len();
        let differs = values > 1 || sample.records.len() == 1;
        is_common(path, sample) && differs && values <= MAX_VALUES
    };
    Choices {
        event_id: find(sample, &IDS, |path| is_id(path, sample)),
        fields,
        kind: find(sample, &KINDS, says_kind),
        ..Choices::default()
    }
}

/// At least half of the records have a value there.
fn is_common(path: &str, sample: &Sample) -> bool {
    sample.values(path).len() * 2 >= sample.records.len()
}

/// The best of the paths that most records have, or of all if none fits.
fn find(sample: &Sample, ends: &[&str], fits: impl Fn(&String) -> bool) -> Option<String> {
    let end = |path: &str| {
        let words = |part| plain(part).replace('_', "");
        let mut parts = path.rsplit('/').map(words);
        let last = parts.next().unwrap_or_default();
        let above = parts.next().unwrap_or_default();
        // Below something else it is the address of that.
        let is_of_other = !above.is_empty() && ["ip", "ipaddress"].contains(&&*last);
        let both = above + &last;
        let last = if is_of_other { String::new() } else { last };
        ends.iter().position(|end| *end == last || *end == both)
    };
    let paths = sample.all_paths().iter();
    let paths = paths.filter_map(|path| {
        let end = end(path)?;
        let is_rare = !is_common(path, sample);
        Some((is_rare, end, path.matches('/').count(), path))
    });
    let mut paths: Vec<_> = paths.collect();
    paths.sort();
    let mut paths = paths.into_iter().map(|(_, _, _, path)| path);
    paths.find(|path| fits(path)).cloned()
}

fn fits(name: &str, path: &str, sample: &Sample) -> bool {
    let values = sample.values(path);
    let all = |fits: fn(&str) -> bool| values.iter().all(|value| fits(&written(value)));
    match name {
        field::OCCURRED_AT => time::find(&values).is_some(),
        // Some sources write a name there when they have no address.
        field::SRC_IP | field::DST_IP => {
            let is_ip = |value: &&&Value| written(value).parse::<IpAddr>().is_ok();
            values.iter().filter(is_ip).count() * 2 >= values.len()
        }
        "dst_port" => all(|text| text.parse::<u16>().is_ok()),
        field::SOURCE_SEVERITY => sample.counted(path).len() <= MAX_VALUES,
        _ => true,
    }
}

/// Every record has one, and no two have the same. Another path would make
/// one event out of several.
fn is_id(path: &str, sample: &Sample) -> bool {
    let counted = sample.counted(path);
    counted.len() == sample.records.len()
        && sample
            .values(path)
            .iter()
            .all(|value| !value.is_boolean() && !value.is_f64())
}

/// Fills in what the values mean that nobody decided yet.
pub(super) fn values(
    choices: &mut Choices,
    sample: &Sample,
    title: &str,
    named: &BTreeMap<String, String>,
) {
    let counted = |path: Option<&String>| path.map_or_else(Vec::new, |path| sample.counted(path));
    let severities = counted(choices.fields.get(field::SOURCE_SEVERITY));
    let is_there = |value: &String| severities.iter().any(|one| one.value == *value);
    choices.severities.retain(|value, _| is_there(value));
    for one in severities.into_iter().take(MAX_VALUES) {
        let severity = severity(&one.value).unwrap_or(Severity::Medium);
        choices.severities.entry(one.value).or_insert(severity);
    }

    let counted = counted(choices.kind.as_ref());
    let is_there = |value: &String| match choices.kind {
        Some(_) => counted.iter().any(|one| one.value == *value),
        None => value.is_empty(),
    };
    choices.kinds.retain(|value, _| is_there(value));
    for name in choices.kinds.values_mut() {
        *name = one_line(name);
    }
    choices.kinds.retain(|_, name| !name.is_empty());
    if choices.kind.is_none() {
        let name = || first([one_line(title), "event".to_owned()]);
        choices.kinds.entry(String::new()).or_insert_with(name);
    }
    for (number, one) in (1..).zip(counted.iter().take(MAX_VALUES)) {
        let known = known(&one.value).and_then(|kind| named.get(kind));
        let name = || match known {
            Some(name) => name.clone(),
            None => first([one_line(&one.value), format!("kind {number}")]),
        };
        choices.kinds.entry(one.value.clone()).or_insert_with(name);
    }
}

fn first(names: [String; 2]) -> String {
    let [name, other] = names;
    if name.is_empty() {
        other
    } else {
        name
    }
}

fn severity(text: &str) -> Option<Severity> {
    let text = text.trim().to_lowercase();
    let mut words = WORDS.iter();
    let found = words.find(|(_, words)| words.contains(&&*text))?;
    Some(found.0)
}

/// A kind that rules of other bundles read, too.
fn known(value: &str) -> Option<&'static str> {
    let text = value.to_lowercase();
    let has = |words: &[&str]| words.iter().any(|word| text.contains(word));
    if !has(&[
        "login",
        "logon",
        "authentication",
        "signin",
        "sign-in",
        "로그인",
    ]) {
        None
    } else if has(&["fail", "invalid", "denied", "reject", "실패"]) {
        Some("login_failed")
    } else if has(&["success", "succeed", "accept", "성공"]) {
        Some("login_succeeded")
    } else {
        None
    }
}

fn one_line(text: &str) -> String {
    let text = text.replace(|c: char| c.is_control() || c == '\u{feff}', " ");
    let words: Vec<_> = text.split_whitespace().collect();
    let text: String = words.join(" ").chars().take(60).collect();
    text.trim().to_owned()
}
