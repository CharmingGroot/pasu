//! Writes a first bundle from a few records that somebody has at hand. What
//! their paths are called says what they most likely are, and every guess can
//! be replaced.

mod guess;
mod sample;
mod time;
mod write;

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use super::{is_label, Connector, ConnectorError, Files};
use crate::event::{Event, Millis, Outcome, Raw, Severity};
use crate::worker;
use sample::{plain, Sample};

/// Records that the preview shows.
const MAX_SHOWN: usize = 20;
/// Different values of one path that can each get a severity or a kind.
const MAX_VALUES: usize = 50;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Wanted {
    /// The id of the connector.
    pub name: String,
    /// What a screen calls it.
    pub title: String,
    /// JSON as the source sends it: one object, one per line or an array.
    pub sample: String,
    /// For times that do not say theirs, such as `+09:00`.
    #[serde(default = "utc")]
    pub offset: String,
    /// Those of an earlier draft, with what somebody changed.
    pub choices: Option<Choices>,
}

fn utc() -> String {
    "+00:00".to_owned()
}

/// What the draft is written from.
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields, default)]
pub struct Choices {
    /// The path of the id, which finds a record that is sent twice.
    pub event_id: Option<String>,
    /// From a field of the event to a path.
    pub fields: BTreeMap<String, String>,
    /// From a value at `source_severity` to what it means.
    pub severities: BTreeMap<String, Severity>,
    /// The path that says what kind of event it is. Without one, all are of
    /// the same kind.
    pub kind: Option<String>,
    /// From a value at `kind` to what a screen calls that kind of event.
    /// Without a path, from "". Values with the same name are the same kind,
    /// also as that of another connector.
    pub kinds: BTreeMap<String, String>,
}

#[derive(Debug, Serialize)]
pub struct Draft {
    /// How many records the sample has.
    pub records: usize,
    pub paths: Vec<Path>,
    pub choices: Choices,
    /// Whether the times of the sample say their offset. `None` without times.
    pub zoned: Option<bool>,
    /// The values at the path of the severity and of the kind, most frequent
    /// first.
    pub severities: Vec<Counted>,
    pub kinds: Vec<Counted>,
    /// What a screen calls the kinds of the events below.
    pub called: BTreeMap<String, String>,
    pub files: BTreeMap<String, String>,
    /// Why the files cannot be used as they are.
    pub problem: Option<String>,
    /// The first records as the files read them.
    pub events: Vec<Shown>,
}

/// Where the records have a value.
#[derive(Debug, Serialize)]
pub struct Path {
    pub path: String,
    /// A field name for it, if it is kept as one more value.
    pub name: String,
    /// Some of its values.
    pub values: Vec<String>,
    pub records: usize,
}

#[derive(Debug, PartialEq, Eq, Serialize)]
pub struct Counted {
    pub value: String,
    pub records: usize,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Shown {
    Event(Box<Event>),
    /// Why the record cannot be read.
    Unread(String),
}

/// `named` are the kinds that have a name already, with it.
pub fn draft(
    wanted: Wanted,
    named: &BTreeMap<String, String>,
    now: Millis,
) -> Result<Draft, ConnectorError> {
    let refused = |reason: String| ConnectorError::new(None, reason);
    let sample = Sample::read(&wanted.sample).map_err(refused)?;
    time::check_offset(&wanted.offset).map_err(refused)?;
    let mut choices = match wanted.choices {
        Some(choices) => choices,
        None => guess::paths(&sample),
    };
    check(&choices, &sample).map_err(refused)?;
    guess::values(&mut choices, &sample, &wanted.title, named);
    let kinds = kinds(&choices.kinds, &wanted.name, named);

    let time = choices.fields.get(OCCURRED_AT);
    let time = time.and_then(|path| time::find(&sample.values(path)));
    let counted = |path: Option<&String>| {
        let mut counted = path.map_or_else(Vec::new, |path| sample.counted(path));
        counted.truncate(MAX_VALUES);
        counted
    };
    let writer = write::Writer {
        name: &wanted.name,
        title: &wanted.title,
        offset: &wanted.offset,
        sample: &sample,
        choices: &choices,
        kinds: &kinds,
        named,
        time,
    };
    let mut files = writer.files();
    // The examples are what the files without them give.
    let connector = read(&files);
    let outcomes: Vec<Outcome> = match &connector {
        Ok(connector) => sample
            .records
            .iter()
            .map(|(text, _)| {
                let raw = Raw {
                    id: String::new(),
                    connector: wanted.name.clone(),
                    received_at: now,
                    body: text.clone(),
                };
                worker::outcome(connector, &raw)
            })
            .collect(),
        Err(_) => Vec::new(),
    };
    files.insert(super::EXAMPLES.to_owned(), writer.examples(&outcomes));
    let problem = match connector {
        Ok(_) => read(&files).err(),
        Err(error) => Some(error),
    };
    let events = outcomes.into_iter().take(MAX_SHOWN);
    Ok(Draft {
        records: sample.records.len(),
        paths: sample.paths(),
        zoned: time.map(|time| !time.is_local()),
        severities: counted(choices.fields.get(SOURCE_SEVERITY)),
        kinds: counted(choices.kind.as_ref()),
        problem: problem.map(|error| error.to_string()),
        events: events.map(shown).collect(),
        called: kinds.into_iter().map(|(name, id)| (id, name)).collect(),
        files,
        choices,
    })
}

/// From the names of kinds to the kinds. A new one is called after the first
/// value that has its name.
fn kinds(
    names: &BTreeMap<String, String>,
    connector: &str,
    named: &BTreeMap<String, String>,
) -> BTreeMap<String, String> {
    let mut kinds: BTreeMap<String, String> = BTreeMap::new();
    for (value, name) in names {
        if kinds.contains_key(name) {
            continue;
        }
        let known = named.iter().find(|(_, known)| *known == name);
        let id = known.map_or_else(
            || {
                let own = plain(connector);
                let id = match plain(value) {
                    id if id.is_empty() => own.clone(),
                    id => id,
                };
                let is_free = |id: &String| {
                    !named.contains_key(id) && !kinds.values().any(|other| other == id)
                };
                let later = (2..).map(|number| format!("{own}_{number}"));
                let mut ids = [id.clone(), format!("{own}_{id}")].into_iter().chain(later);
                ids.find(is_free).unwrap_or_default()
            },
            |(id, _)| id.clone(),
        );
        kinds.insert(name.clone(), id);
    }
    kinds
}

fn shown(outcome: Outcome) -> Shown {
    match outcome {
        Outcome::Event(event) => Shown::Event(event),
        Outcome::Quarantined { reason } => Shown::Unread(reason),
        Outcome::Asset(_) => Shown::Unread("an asset".to_owned()),
    }
}

fn read(files: &BTreeMap<String, String>) -> Result<Connector, ConnectorError> {
    Files::new(files.clone()).and_then(Connector::read)
}

use super::check::field::{OCCURRED_AT, SOURCE_SEVERITY};

/// A name that no field can have: the parser reads the kind into it.
const KIND_SOURCE: &str = "kind_source";
const TIME_SOURCE: &str = "time_source";

/// Only names and paths that can be written as they are.
fn check(choices: &Choices, sample: &Sample) -> Result<(), String> {
    use super::check::field;
    const DECIDED: [&str; 4] = [field::KIND, field::RULE, field::TECHNIQUES, field::SEVERITY];
    let is_name = |c: char| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_';
    let fields = choices.fields.keys().map(String::as_str);
    for name in fields.clone() {
        if !is_label(name, is_name) {
            return Err(format!(
                "`{name}` must be 1 to {} of the characters a-z, 0-9 and _",
                super::MAX_LABEL
            ));
        }
    }
    let own = [KIND_SOURCE, TIME_SOURCE];
    if let Some(name) = fields
        .clone()
        .find(|name| DECIDED.contains(name) || own.contains(name))
    {
        return Err(format!("the field `{name}` is not read from a path"));
    }
    let paths = choices.fields.values().chain(&choices.event_id);
    match paths.chain(&choices.kind).find(|path| !sample.has(path)) {
        Some(path) => Err(format!("no record has a value at `{path}`")),
        None => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: Millis = 1_767_700_000_000;

    fn wanted(sample: &str, choices: Option<Choices>) -> Wanted {
        Wanted {
            name: "fw-01".to_owned(),
            title: "방화벽".to_owned(),
            sample: sample.to_owned(),
            offset: "+09:00".to_owned(),
            choices,
        }
    }

    fn made(sample: &str, choices: Option<Choices>) -> Draft {
        let named = [("login_failed".to_owned(), "로그인 실패".to_owned())].into();
        let draft = draft(wanted(sample, choices), &named, NOW).unwrap();
        assert_eq!(draft.problem, None, "{:#?}", draft.files);
        let connector = read(&draft.files).unwrap();
        assert!(
            connector.warnings().is_empty(),
            "{:?}",
            connector.warnings()
        );
        draft
    }

    fn events(draft: &Draft) -> Vec<&Event> {
        let events = draft.events.iter().map(|one| match one {
            Shown::Event(event) => &**event,
            Shown::Unread(reason) => panic!("{reason}"),
        });
        events.collect()
    }

    #[test]
    fn a_sample_becomes_a_bundle_without_a_question() {
        let draft = made(
            r#"{"id":1,"ts":"2026-01-05 10:00:00","type":"Login Failed","severity":"High","src":{"ip":"192.0.2.1"},"user":"jkim","port":22,"device":{"name":"fw"}}
               {"id":2,"ts":"2026-01-05 10:00:01.250","type":"Port Scan","severity":"Low","src":{"ip":"192.0.2.2"},"dst":{"ip":"198.51.100.1","port":443}}"#,
            None,
        );
        assert_eq!(draft.records, 2);
        assert_eq!(draft.zoned, Some(false));
        let events = events(&draft);
        let class = |at: usize| events[at].class.as_ref().unwrap().kind.as_str();
        assert_eq!((class(0), class(1)), ("login_failed", "port_scan"));
        assert_eq!(events[0].severity, Severity::High);
        assert_eq!(events[0].subject.user.as_deref(), Some("jkim"));
        assert_eq!(events[0].subject.host.as_deref(), Some("fw"));
        assert_eq!(events[1].subject.src_ip.as_deref(), Some("192.0.2.2"));
        assert_eq!(events[1].subject.dst_ip.as_deref(), Some("198.51.100.1"));
        // 10:00 at +09:00.
        assert_eq!(events[0].occurred_at, 1_767_574_800_000);
        assert_eq!(events[1].occurred_at, 1_767_574_801_250);
        assert!(events.iter().all(|event| event.unread_fields.is_empty()));
        // Another connector has a name for the other kind.
        let kinds = ["Login Failed", "Port Scan"].map(|one| &*draft.choices.kinds[one]);
        assert_eq!(kinds, ["로그인 실패", "Port Scan"]);
        let names = &draft.files["names.yaml"];
        assert!(names.contains("port_scan: {name: \"Port Scan\"}") && !names.contains("login"));
        assert_eq!(draft.choices.event_id.as_deref(), Some("/id"));
    }

    #[test]
    fn what_somebody_chose_stays() {
        let sample = r#"[{"a":3,"b":"x","c":"2026-01-05T10:00:00Z"},{"a":1,"b":"y"}]"#;
        let first = made(sample, None);
        assert_eq!(first.choices.fields, BTreeMap::new());
        assert_eq!(
            first.choices.kinds,
            [(String::new(), "방화벽".into())].into()
        );
        assert_eq!(events(&first)[0].severity, Severity::Medium);

        let mut choices = first.choices;
        let fields = [("source_severity", "/a"), ("occurred_at", "/c")];
        choices.fields = fields.map(|(a, b)| (a.to_owned(), b.to_owned())).into();
        choices.kind = Some("/b".to_owned());
        choices.kinds = [("x".to_owned(), "이상".to_owned())].into();
        choices.severities = [
            ("3".to_owned(), Severity::Info),
            ("1".to_owned(), Severity::Critical),
        ]
        .into();
        let second = made(sample, Some(choices));
        let events = events(&second);
        assert_eq!(events[0].severity, Severity::Info);
        assert_eq!(events[1].severity, Severity::Critical);
        assert_eq!(events[0].class.as_ref().unwrap().kind, "x");
        assert_eq!(events[1].class.as_ref().unwrap().kind, "y");
        assert_eq!(events[0].occurred_at, 1_767_607_200_000);
        assert!(!events[1].has_own_time);
        assert_eq!(second.severities.len(), 2);
    }

    #[test]
    fn numbers_between_those_of_the_sample_have_a_severity() {
        let sample = "{\"level\":3}\n{\"level\":10}\n{\"level\":7}";
        let mut choices = made(sample, None).choices;
        assert!(choices
            .severities
            .values()
            .all(|one| *one == Severity::Medium));
        let severities = [
            ("3", Severity::Low),
            ("7", Severity::Medium),
            ("10", Severity::High),
        ];
        choices.severities = severities.map(|(a, b)| (a.to_owned(), b)).into();
        let draft = made(sample, Some(choices));
        let connector = read(&draft.files).unwrap();
        let severity = |body: &str| {
            let raw = Raw {
                id: String::new(),
                connector: String::new(),
                received_at: NOW,
                body: body.to_owned(),
            };
            match connector.normalize(&raw) {
                Outcome::Event(event) => event.severity,
                other => panic!("{other:?}"),
            }
        };
        assert_eq!(severity(r#"{"level":0}"#), Severity::Low);
        assert_eq!(severity(r#"{"level":9.5}"#), Severity::Medium);
        assert_eq!(severity(r#"{"level":15}"#), Severity::High);
        assert_eq!(severity(r#"{"level":"?"}"#), Severity::Medium);
        assert_eq!(severity("{}"), Severity::Medium);
    }

    #[test]
    fn the_times_of_many_sources_are_read() {
        const AT: Millis = 1_767_607_200_000;
        for (time, zoned) in [
            ("\"2026-01-05T10:00:00Z\"", true),
            ("\"2026-01-05T10:00:00.000000+00:00\"", true),
            ("\"2026-01-05T10:00:00.000+0000\"", true),
            ("\"2026-01-05 10:00:00 +0000\"", true),
            ("\"05/Jan/2026:10:00:00 +0000\"", true),
            ("1767607200", true),
            ("\"1767607200\"", true),
            ("1767607200000", true),
            ("1767607200000000", true),
            ("1767607200000000000", true),
            ("\"2026-01-05T19:00:00\"", false),
            ("\"2026-01-05 19:00:00.000\"", false),
            ("\"2026/01/05 19:00:00\"", false),
            ("\"20260105190000\"", false),
            ("\"Jan  5 19:00:00\"", false),
        ] {
            let draft = made(&format!("{{\"time\":{time}}}"), None);
            assert_eq!(draft.zoned, Some(zoned), "{time}");
            assert_eq!(events(&draft)[0].occurred_at, AT, "{time}");
        }
        let draft = made(r#"{"time":"soon","date":12}"#, None);
        assert_eq!(draft.zoned, None);
    }

    #[test]
    fn odd_texts_stay_texts() {
        let draft = made(
            r#"{"type":"a\": {b}\n- 'c' #d","severity":"no","a/b~c":{"사용자":"x"},"user":"null"}"#,
            None,
        );
        let event = events(&draft)[0];
        assert_eq!(event.subject.user.as_deref(), Some("null"));
        assert!(draft.paths.iter().any(|one| one.path == "/a~1b~0c/사용자"));
        // Nobody said what it means.
        assert_eq!(draft.choices.severities["no"], Severity::Medium);
        assert_eq!(event.severity, Severity::Medium);

        let mut choices = draft.choices.clone();
        let fields = [("user", "/a~1b~0c/사용자"), ("more", "/type")];
        choices.fields = fields.map(|(a, b)| (a.to_owned(), b.to_owned())).into();
        let draft = made(
            r#"{"type":"a\": {b}\n- 'c' #d","severity":"no","a/b~c":{"사용자":"x"},"user":"null"}"#,
            Some(choices),
        );
        assert_eq!(events(&draft)[0].subject.user.as_deref(), Some("x"));
    }

    #[test]
    fn a_name_is_one_kind() {
        let sample = r#"[{"type":"login failed"},{"type":"b"},{"type":"c"},{"type":"?"}]"#;
        let mut choices = made(sample, None).choices;
        assert_eq!(choices.kinds["login failed"], "로그인 실패");
        // Another name than the one of the kind with the same id.
        choices.kinds = [
            ("login failed", "관리자"),
            ("b", "공통"),
            ("c", "공통"),
            ("?", "로그인 실패"),
        ]
        .map(|(value, name)| (value.to_owned(), name.to_owned()))
        .into();
        let draft = made(sample, Some(choices));
        let events = events(&draft);
        let kind = |at: usize| events[at].class.as_ref().unwrap().kind.as_str();
        assert_eq!(
            [0, 1, 2, 3].map(kind),
            ["fw_01_login_failed", "b", "b", "login_failed"]
        );
    }

    #[test]
    fn a_guess_prefers_what_most_records_have() {
        let draft = made(
            r#"[{"alert":{"severity":1,"type":"x"},"rule":{"level":3},"src":"192.0.2.1"},
                {"rule":{"level":5},"src":"gateway"},{"rule":{"level":5},"src":"192.0.2.2"}]"#,
            None,
        );
        assert_eq!(draft.choices.fields.get("host"), None);
        let path = |name: &str| draft.choices.fields.get(name).map(String::as_str);
        assert_eq!(path("source_severity"), Some("/rule/level"));
        assert_eq!(path("src_ip"), Some("/src"));
        assert_eq!(draft.choices.kind, None);
        assert_eq!(events(&draft)[1].unread_fields, ["src_ip"]);
    }

    #[test]
    fn one_path_can_be_read_more_than_once() {
        let sample = "{\"id\":\"a\",\"n\":\"\u{7f}\u{85}\u{2028}\u{feff}\"}\n{\"id\":\"b\"}";
        let mut choices = made(sample, None).choices;
        assert_eq!(choices.event_id.as_deref(), Some("/id"));
        choices.kind = Some("/n".to_owned());
        let fields = [("source_id", "/id"), ("run", "/id"), ("host", "/n")];
        choices.fields = fields.map(|(a, b)| (a.to_owned(), b.to_owned())).into();
        let draft = made(sample, Some(choices));
        assert_eq!(events(&draft)[0].subject.run.as_deref(), Some("a"));
        // Without a value there, a record is an event without a class.
        assert!(events(&draft)[1].class.is_none());
    }

    #[test]
    fn what_cannot_be_written_is_refused() {
        let named = BTreeMap::new();
        for sample in ["", "hello", "[1]", "{}", "{\"a\":1}\nhello", r#"{"a":[1]}"#] {
            assert!(
                draft(wanted(sample, None), &named, NOW).is_err(),
                "{sample}"
            );
        }
        for (field, path) in [
            ("severity", "/a"),
            ("kind_source", "/a"),
            ("a: b", "/a"),
            ("host", "/b"),
        ] {
            let fields = [(field.to_owned(), path.to_owned())].into();
            let choices = Choices {
                fields,
                ..Choices::default()
            };
            let wanted = wanted(r#"{"a":1}"#, Some(choices));
            assert!(draft(wanted, &named, NOW).is_err(), "{field} {path}");
        }
        let mut bad = wanted(r#"{"a":1}"#, None);
        bad.offset = "\", x: \"".to_owned();
        assert!(draft(bad, &named, NOW).is_err());
        let mut named_badly = wanted(r#"{"a":1}"#, None);
        named_badly.name = "방화벽".to_owned();
        let draft = draft(named_badly, &named, NOW).unwrap();
        assert!(draft.problem.unwrap().contains("connector.yaml"));
    }
}
