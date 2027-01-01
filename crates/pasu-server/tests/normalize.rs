//! Loads the bundles under `connectors/`, and copies of them with one change.

use std::fs;
use std::path::{Path, PathBuf};

use pasu_server::detect::Detector;
use pasu_server::event::{Event, Outcome, Raw, Severity, Value};
use pasu_server::names::Names;
use pasu_server::normalize::Connector;
use pasu_server::playbook::Playbooks;
use tempfile::TempDir;

/// 2026-01-05T12:00:00Z
const RECEIVED_AT: i64 = 1_767_614_400_000;
/// 2026-01-05T10:00:00Z
const TEN: i64 = 1_767_607_200_000;

const BUNDLES: [&str; 5] = [
    "generic-alert",
    "agent-activity",
    "pasu-decisions",
    "otel-agent",
    "wazuh",
];

fn shipped(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("connectors")
        .join(name)
}

fn load(name: &str) -> Connector {
    Connector::load(&shipped(name)).unwrap()
}

/// A copy of a shipped bundle to change.
struct Copy(TempDir);

impl Copy {
    fn of(name: &str) -> Self {
        let copy = Self(TempDir::new().unwrap());
        fs::create_dir(copy.path("rules")).unwrap();
        for directory in ["", "rules"] {
            for entry in fs::read_dir(shipped(name).join(directory)).unwrap() {
                let entry = entry.unwrap();
                if entry.file_type().unwrap().is_file() {
                    let to = copy.path(directory).join(entry.file_name());
                    fs::copy(entry.path(), to).unwrap();
                }
            }
        }
        copy
    }

    fn path(&self, file: &str) -> PathBuf {
        self.0.path().join(file)
    }

    fn write(self, file: &str, text: impl AsRef<[u8]>) -> Self {
        fs::write(self.path(file), text).unwrap();
        self
    }

    fn edit(self, file: &str, from: &str, to: &str) -> Self {
        let text = fs::read_to_string(self.path(file)).unwrap();
        assert!(text.contains(from), "{file} has no {from}");
        self.write(file, text.replacen(from, to, 1))
    }

    fn load(&self) -> Connector {
        Connector::load(self.0.path()).unwrap()
    }

    /// Asserts that the bundle is refused, naming `file` and `reason`.
    #[track_caller]
    fn refused(&self, file: &str, reason: &str) {
        let error = Connector::load(self.0.path()).unwrap_err().to_string();
        assert!(error.contains(file), "{error}");
        assert!(error.contains(reason), "{error}");
    }
}

fn raw(body: &str) -> Raw {
    Raw {
        id: "raw-1".to_owned(),
        connector: "generic-alert".to_owned(),
        received_at: RECEIVED_AT,
        body: body.to_owned(),
    }
}

#[track_caller]
fn event(connector: &Connector, body: &str) -> Event {
    match connector.normalize(&raw(body)) {
        Outcome::Event(event) => *event,
        Outcome::Asset(asset) => panic!("no event: {asset:?}"),
        Outcome::Quarantined { reason } => panic!("quarantined: {reason}"),
    }
}

#[track_caller]
fn quarantined(connector: &Connector, body: &str) -> String {
    match connector.normalize(&raw(body)) {
        Outcome::Event(event) => panic!("not quarantined: {event:?}"),
        Outcome::Asset(asset) => panic!("not quarantined: {asset:?}"),
        Outcome::Quarantined { reason } => reason,
    }
}

#[test]
fn shipped_bundles_load_without_warnings() {
    for name in BUNDLES {
        let connector = load(name);
        assert_eq!(connector.name(), name);
        assert_eq!(connector.version(), "1");
        assert!(connector.warnings().is_empty());
    }
}

#[test]
fn shipped_rules_parse_and_carry_the_name_of_the_bundle() {
    for name in BUNDLES {
        let connector = load(name);
        assert_eq!(connector.rules().is_empty(), name == "otel-agent");
        for (file, text) in connector.rules() {
            assert!(file.starts_with(&format!("{name}/rules/")), "{file}");
            chainette::RuleSet::from_yaml(text).unwrap();
            let rules: yaml_serde::Value = yaml_serde::from_str(text).unwrap();
            for rule in rules["rules"].as_sequence().unwrap() {
                let id = rule["id"].as_str().unwrap();
                assert!(id.starts_with(&format!("{name}-")), "{id}");
            }
        }
    }
}

#[test]
fn a_record_becomes_an_event() {
    let event = event(
        &load("generic-alert"),
        r#"{"time":"2026-01-05T19:00:00.250+09:00","severity":"High","message":"Failed login",
            "host":"web-01","user":"jkim","process":"sshd","source_ip":"::ffff:192.0.2.10",
            "destination_ip":"198.51.100.7","destination_port":22}"#,
    );
    assert_eq!(event.id, "raw-1");
    assert_eq!(event.connector, "generic-alert");
    assert_eq!(event.connector_version, "1");
    assert_eq!(event.received_at, RECEIVED_AT);
    assert_eq!(event.occurred_at, TEN + 250);
    assert!(event.has_own_time);
    assert_eq!(event.severity, Severity::High);
    assert_eq!(event.source_severity.as_deref(), Some("High"));
    let subject = &event.subject;
    assert_eq!(subject.host.as_deref(), Some("web-01"));
    assert_eq!(subject.user.as_deref(), Some("jkim"));
    assert_eq!(subject.process.as_deref(), Some("sshd"));
    assert_eq!(subject.src_ip.as_deref(), Some("192.0.2.10"));
    assert_eq!(subject.dst_ip.as_deref(), Some("198.51.100.7"));
    assert_eq!(subject.run, None);
    assert_eq!(event.values.len(), 2);
    assert_eq!(event.values["dst_port"], Value::Number(22.0));
    assert_eq!(
        event.values["message"],
        Value::Text("Failed login".to_owned())
    );
    assert!(event.unread_fields.is_empty());
}

#[test]
fn the_classifier_names_the_rule_that_applied() {
    let connector = load("generic-alert");
    let class = |body| event(&connector, body).class.unwrap();

    let scan = class(r#"{"category":"ids","message":"port scan"}"#);
    assert_eq!((&*scan.kind, &*scan.rule), ("network_alert", "port-scan"));
    assert_eq!(scan.techniques, ["T1046"]);

    let other = class(r#"{"category":"ids","message":"unusual answer"}"#);
    assert_eq!(
        (&*other.kind, &*other.rule),
        ("network_alert", "network-category")
    );
    assert!(other.techniques.is_empty());
}

#[test]
fn a_record_that_no_rule_applies_to_has_no_class() {
    let event = event(&load("generic-alert"), r#"{"message":"disk 80% full"}"#);
    assert_eq!(event.class, None);
    assert_eq!(event.severity, Severity::Medium);
}

#[test]
fn every_severity_is_read() {
    let copy = Copy::of("generic-alert");
    let connector = copy.load();
    for (word, severity) in [
        ("info", Severity::Info),
        ("low", Severity::Low),
        ("medium", Severity::Medium),
        ("high", Severity::High),
        ("critical", Severity::Critical),
    ] {
        let body = format!(r#"{{"severity":"{word}"}}"#);
        assert_eq!(event(&connector, &body).severity, severity);
    }
}

#[test]
fn received_at_stands_in_for_a_missing_time() {
    let connector = load("generic-alert");

    let without = event(&connector, r#"{"message":"disk full"}"#);
    assert_eq!(without.occurred_at, RECEIVED_AT);
    assert!(!without.has_own_time);
    assert!(without.unread_fields.is_empty());

    let unreadable = event(&connector, r#"{"time":"yesterday"}"#);
    assert_eq!(unreadable.occurred_at, RECEIVED_AT);
    assert!(!unreadable.has_own_time);
    assert_eq!(unreadable.unread_fields, ["occurred_at"]);
}

#[test]
fn a_time_without_a_year_is_read_near_received_at() {
    let connector = Copy::of("generic-alert")
        .edit(
            "normalize.yaml",
            "mapper:\n  schema: {name: event, version: 1}\n",
            "mapper:
  schema: {name: event, version: 1}
  rules:
    - target: occurred_at
      from: occurred_at
      via: [{timestamp: {formats: ['[month]-[day] [hour]:[minute]'], offset: '+09:00'}}]
",
        )
        .write(
            "examples.yaml",
            r#"[{record: '{"id":"a","time":"12-31 23:00"}', fields: {occurred_at: "2025-12-31T14:00:00Z"}}]"#,
        )
        .load();
    let mut old = raw(r#"{"time":"01-05 19:00"}"#);
    let time = |raw: &Raw| match connector.normalize(raw) {
        Outcome::Event(event) => event.occurred_at,
        Outcome::Asset(asset) => panic!("no event: {asset:?}"),
        Outcome::Quarantined { reason } => panic!("{reason}"),
    };
    assert_eq!(time(&old), TEN);

    const YEAR: i64 = 365 * 24 * 60 * 60 * 1000;
    old.received_at -= YEAR;
    assert_eq!(time(&old), TEN - YEAR);
}

#[test]
fn a_field_that_cannot_be_read_is_listed() {
    let event = event(
        &load("generic-alert"),
        r#"{"message":"m","source_ip":"unknown","destination_port":"https"}"#,
    );
    assert_eq!(event.subject.src_ip, None);
    assert_eq!(event.unread_fields, ["src_ip", "dst_port"]);
}

#[test]
fn a_number_that_would_be_rounded_is_listed() {
    let connector = load("generic-alert");
    let exact = event(&connector, r#"{"destination_port":9007199254740992}"#);
    assert_eq!(
        exact.values["dst_port"],
        Value::Number(9_007_199_254_740_992.0)
    );
    let rounded = event(&connector, r#"{"destination_port":9007199254740993}"#);
    assert!(!rounded.values.contains_key("dst_port"));
    assert_eq!(rounded.unread_fields, ["dst_port"]);
}

#[test]
fn a_blank_text_is_no_value() {
    let event = event(
        &load("generic-alert"),
        r#"{"host":"","user":"  ","message":"","source_ip":"192.0.2.1"}"#,
    );
    assert_eq!(event.subject.host, None);
    assert_eq!(event.subject.user, None);
    assert!(event.values.is_empty());
    assert_eq!(event.entity().as_deref(), Some("ip:192.0.2.1"));
}

#[test]
fn a_text_that_is_no_technique_is_listed() {
    let techniques = |ids: &str| {
        let connector = Copy::of("generic-alert")
            .edit(
                "classifier.yaml",
                "technique_ids: T1110",
                &format!("technique_ids: '{ids}'"),
            )
            .write(
                "examples.yaml",
                "[{record: '{\"id\":\"a\",\"message\":\"m\"}'}]",
            )
            .load();
        let event = event(&connector, r#"{"message":"failed login"}"#);
        (event.class.unwrap().techniques, event.unread_fields)
    };
    let valid = techniques("T1110,T1110.001");
    assert_eq!(valid.0, ["T1110", "T1110.001"]);
    assert!(valid.1.is_empty());

    let invalid = techniques("T1110,T11,T1110.1,brute force");
    assert_eq!(invalid.0, ["T1110"]);
    assert_eq!(invalid.1, ["techniques"]);
}

#[test]
fn techniques_without_a_class_are_listed() {
    let connector = Copy::of("generic-alert")
        .edit("classifier.yaml", "from: technique_ids", "from: category")
        .write(
            "examples.yaml",
            "[{record: '{\"id\":\"a\",\"message\":\"m\"}'}]",
        )
        .load();
    let unclassified = event(&connector, r#"{"category":"T1046"}"#);
    assert_eq!(unclassified.class, None);
    assert_eq!(unclassified.unread_fields, ["techniques"]);

    let classified = event(&connector, r#"{"category":"T1046","message":"port scan"}"#);
    assert_eq!(classified.class.unwrap().techniques, ["T1046"]);
    assert!(classified.unread_fields.is_empty());
}

#[test]
fn quarantine_names_fields_and_quotes_nothing() {
    const SECRET: &str = "s3cret";
    const MALFORMED: &str = "malformed: the parser cannot read the record";
    let connector = load("generic-alert");
    let strict = Copy::of("generic-alert")
        .edit(
            "normalize.yaml",
            "resp:\n  schema: {name: event, version: 1}",
            "resp:\n  schema: {name: event, version: 1}\n  strict: true",
        )
        .load();
    let words = Copy::of("generic-alert")
        .edit(
            "classifier.yaml",
            "            - lookup:",
            "            - replace: {pattern: '^s3', with: ''}\n            - lookup:",
        )
        .edit(
            "classifier.yaml",
            "low: low",
            "low: low\n                  cret: s3cret",
        )
        .load();

    for (connector, body, expected) in [
        (
            &connector,
            r#"{"severity":"s3cret"}"#,
            "missing required: severity (no value from lookup)",
        ),
        (&words, r#"{"severity":"s3cret"}"#, "severity: not one of"),
        (
            &strict,
            r#"{"source_ip":"s3cret"}"#,
            "fields without a value: src_ip (no value from type)",
        ),
        (&connector, "s3cret", MALFORMED),
        (&connector, r#"{"message":"s3cret""#, MALFORMED),
        (&connector, r#""s3cret""#, MALFORMED),
        (&connector, r#"["s3cret"]"#, MALFORMED),
        (&connector, "", MALFORMED),
    ] {
        let reason = quarantined(connector, body);
        assert!(reason.contains(expected), "{body}: {reason}");
        assert!(!reason.contains(SECRET), "{reason}");
    }
}

#[test]
fn one_body_is_one_record() {
    let connector = load("generic-alert");
    let records = |body: &[u8]| connector.records(body);
    assert_eq!(
        records(b"\xef\xbb\xbf{\n\"id\": 1}\r\n").unwrap(),
        ["{\n\"id\": 1}"]
    );
    assert!(records(b"").is_err());
    assert!(records(b" \n").is_err());
    assert!(records(b"{\"a\":\"\xff\"}").is_err());
    assert!(records(&vec![b'a'; 1 << 20]).is_ok());
    assert!(records(&vec![b'a'; (1 << 20) + 1]).is_err());
}

#[test]
fn each_line_is_a_record() {
    let connector = load("agent-activity");
    let records = |body: &[u8]| connector.records(body);
    assert_eq!(
        records(b"{}\r\n\nnot json\n{}").unwrap(),
        ["{}", "not json", "{}"]
    );
    assert!(records(b"\n\n").is_err());
    assert!(records(b"{}\n\xff\n").is_err());
    assert_eq!(records(&b"{}\n".repeat(10_000)).unwrap().len(), 10_000);
    assert!(records(&b"{}\n".repeat(10_001)).is_err());
    let mut long = b"{}\n".to_vec();
    long.resize(long.len() + (1 << 20) + 1, b'a');
    assert!(records(&long).is_err());
}

#[test]
fn each_element_of_an_array_is_a_record() {
    let connector = Copy::of("generic-alert")
        .edit("connector.yaml", "records: one", "records: json_array")
        .load();
    let records = |body: &[u8]| connector.records(body);
    assert_eq!(
        records(br#" [{"id":"a,]"}, 7 ,{"b":[1,2]}]"#).unwrap(),
        [r#"{"id":"a,]"}"#, "7", r#"{"b":[1,2]}"#]
    );
    assert!(records(b"[]").unwrap().is_empty());
    for bad in [
        &b"{}"[..],
        b"{} {}",
        b"[{}",
        b"[{},]",
        b"[{}] {}",
        b"[{}}]",
        b"",
    ] {
        assert!(records(bad).is_err(), "{}", String::from_utf8_lossy(bad));
    }
}

#[test]
fn source_id_is_a_text_or_a_whole_number() {
    let connector = load("generic-alert");
    let id = |record| connector.source_id(record);
    assert_eq!(id(r#"{"id":"a-1"}"#).as_deref(), Some("a-1"));
    assert_eq!(
        id(r#"{"id":18446744073709551615}"#).as_deref(),
        Some("18446744073709551615")
    );
    for record in [
        r#"{"id":18446744073709551616}"#,
        r#"{"id":""}"#,
        r#"{"id":null}"#,
        r#"{"id":["a"]}"#,
        r#"{"other":"a"}"#,
        "not json",
    ] {
        assert_eq!(id(record), None, "{record}");
    }
    let unnamed = Copy::of("generic-alert")
        .edit("connector.yaml", "event_id: /id\n", "")
        .load();
    assert_eq!(unnamed.source_id(r#"{"id":"a-1"}"#), None);
}

#[test]
fn a_missing_file_is_refused() {
    for file in [
        "connector.yaml",
        "normalize.yaml",
        "classifier.yaml",
        "examples.yaml",
    ] {
        let copy = Copy::of("generic-alert");
        fs::remove_file(copy.path(file)).unwrap();
        copy.refused(file, "");
    }
    assert!(Connector::load(Path::new("/nonexistent/bundle")).is_err());
}

#[test]
fn rules_are_optional_but_not_misspelled() {
    let copy = Copy::of("generic-alert");
    fs::rename(copy.path("rules"), copy.path("rule")).unwrap();
    copy.refused("rule", "not a file of a bundle");
    fs::remove_dir_all(copy.path("rule")).unwrap();
    assert!(copy.load().rules().is_empty());

    Copy::of("generic-alert")
        .write("rules/more.yml", "rules: []")
        .refused("rules/more.yml", "must end in .yaml");
}

#[test]
fn rule_files_are_sorted_and_returned_as_they_are() {
    let copy = Copy::of("generic-alert")
        .write("rules/b.yaml", "not: checked")
        .write("rules/a.yaml", "")
        .write("rules/.hidden", "");
    let connector = copy.load();
    let names: Vec<&str> = connector.rules().iter().map(|(name, _)| &**name).collect();
    assert_eq!(
        names,
        [
            "generic-alert/rules/a.yaml",
            "generic-alert/rules/b.yaml",
            "generic-alert/rules/logins.yaml"
        ]
    );
    assert_eq!(connector.rules()[1].1, "not: checked");
}

#[test]
fn a_bad_manifest_is_refused() {
    for (from, to, reason) in [
        ("records: one", "records: one\nport: 1", "port"),
        ("records: one", "records: pages", "pages"),
        ("records: one\n", "", "records"),
        ("name: generic-alert", "name: ../other", "name"),
        ("name: generic-alert", "name: ''", "name"),
        (r#"version: "1""#, r#"version: "1 2""#, "version"),
        ("event_id: /id", "event_id: id", "JSON pointer"),
    ] {
        Copy::of("generic-alert")
            .edit("connector.yaml", from, to)
            .refused("connector.yaml", reason);
    }
}

#[test]
fn an_event_id_that_no_example_has_is_refused() {
    Copy::of("generic-alert")
        .edit("connector.yaml", "event_id: /id", "event_id: /uid")
        .refused("examples.yaml", "event_id");
}

#[test]
fn a_bad_configuration_is_refused() {
    let host = "- {name: host, type: string}";
    for (from, to, reason) in [
        ("parser:\n", "parsers: {}\nparser:\n", "parsers"),
        (host, "- {name: hostname, type: string}", "`host`"),
        (host, "- {name: host, type: int}", "`host`"),
        (host, "- {name: host, type: string, list: true}", "`host`"),
        (
            "{name: src_ip, type: ip}",
            "{name: src_ip, type: string}",
            "`src_ip`",
        ),
        ("type: string, required: true", "type: string", "`severity`"),
        (
            "{name: kind, type: string}",
            "{name: kind, type: string, required: true}",
            "`kind`",
        ),
        (
            "{name: message, type: string}",
            "{name: entity, type: string}",
            "`entity`",
        ),
        (
            "{name: message, type: string}",
            "{name: message, type: string, list: true}",
            "`message`",
        ),
        (
            "{name: message, type: string}",
            "{name: message, type: timestamp}",
            "`message`",
        ),
        (
            "    host: /host",
            "    severity: /host",
            "`severity` belongs to classifier.yaml",
        ),
        (
            "mapper:\n  schema: {name: event, version: 1}\n",
            "mapper:\n  schema: {name: event, version: 1}\n  rules: [{target: kind, constant: x}]\n",
            "`kind` belongs to classifier.yaml",
        ),
        (
            "mapper:\n  schema: {name: event, version: 1}\n",
            "mapper:\n  schema: {name: event, version: 1}\n  classifiers: [{from: message, fields: [kind], rules: []}]\n",
            "mapper.classifiers belongs to classifier.yaml",
        ),
        (
            "mapper:\n  schema: {name: event, version: 1}\n",
            "mapper:\n  schema: {name: event, version: 1}\n  rules: [{target: user, from: nobody}]\n",
            "mapper.rules[0]",
        ),
        (
            "mapper:\n",
            "limits: {backtrack_steps: 1000}\nmapper:\n",
            "backtrack_steps",
        ),
    ] {
        Copy::of("generic-alert")
            .edit("normalize.yaml", from, to)
            .refused("normalize.yaml", reason);
    }
}

#[test]
fn a_bad_classifier_is_refused() {
    let first_rule = "{kind: login_failed, rule: failed-login, technique_ids: T1110";
    for (from, to, reason) in [
        (
            "mapper:\n",
            "parser: {format: json, fields: {a: /a}}\nmapper:\n",
            "only mapper",
        ),
        (
            "{name: event, version: 1}",
            "{name: event, version: 2}",
            "schema",
        ),
        (
            "target: techniques",
            "target: host",
            "`host` belongs to normalize.yaml",
        ),
        ("from: technique_ids", "from: nothing", "mapper.rules[1]"),
        ("from: message", "from: nothing", "mapper.classifiers[0]"),
        ("from: message", "form: message", "line 5"),
        (
            first_rule,
            "{kind: login_failed, technique_ids: T1110",
            "both",
        ),
        (
            first_rule,
            "{rule: failed-login, technique_ids: T1110",
            "both",
        ),
        (
            first_rule,
            "{kind: Login Failed, rule: failed-login, technique_ids: T1110",
            "Login Failed",
        ),
        (
            first_rule,
            "{kind: login_failed, rule: ' ', technique_ids: T1110",
            "empty",
        ),
        (
            first_rule,
            "{kind: login_failed, rule: port-scan, technique_ids: T1110",
            "`port-scan`",
        ),
        (
            "  rules:\n    # The",
            "      default: {kind: other}\n  rules:\n    # The",
            "default",
        ),
        (
            "  rules:\n    # The",
            "  rules:\n    - {target: kind, constant: other}\n    # The",
            "`kind`",
        ),
    ] {
        Copy::of("generic-alert")
            .edit("classifier.yaml", from, to)
            .refused("classifier.yaml", reason);
    }
    // The number of a rule is the one in its own file.
    Copy::of("generic-alert")
        .edit(
            "normalize.yaml",
            "mapper:\n  schema: {name: event, version: 1}\n",
            "mapper:\n  schema: {name: event, version: 1}\n  rules: [{target: user, from: user}]\n",
        )
        .edit("classifier.yaml", "from: technique_ids", "from: nothing")
        .refused("classifier.yaml", "mapper.rules[1]");
}

#[test]
fn a_header_record_needs_lines() {
    let copy = Copy::of("generic-alert");
    let text = fs::read_to_string(copy.path("normalize.yaml")).unwrap();
    let start = text.find("parser:").unwrap();
    let end = text.find("mapper:").unwrap();
    let parser = "parser:
  format: delimited
  delimiter: ','
  header: true
  fields: {source_severity: '0', category: '1', message: '2'}
";
    copy.write(
        "normalize.yaml",
        [&text[..start], parser, &text[end..]].concat(),
    )
    .refused("normalize.yaml", "records: lines");
}

#[test]
fn a_severity_outside_the_enum_is_refused() {
    Copy::of("agent-activity")
        .edit(
            "classifier.yaml",
            "rule: file, severity: info",
            "rule: file, severity: none",
        )
        .refused("classifier.yaml", "`none`");
    Copy::of("agent-activity")
        .edit(
            "classifier.yaml",
            "default: {severity: info}",
            "default: {severity: Info}",
        )
        .refused("classifier.yaml", "`Info`");
    Copy::of("generic-alert")
        .edit("classifier.yaml", "high: high", "high: High")
        .refused("examples.yaml", "`failed login`: severity");
}

#[test]
fn a_failing_example_is_refused() {
    for (from, to, reason) in [
        ("severity: high", "severity: low", "severity"),
        ("rule: failed-login", "rule: other", "rule"),
        (
            "techniques: [T1110]",
            "techniques: [T1110, T1046]",
            "techniques",
        ),
        (
            "occurred_at: \"2026-01-05T10:00:00Z\"",
            "occurred_at: \"2026-01-05T10:00:01Z\"",
            "occurred_at",
        ),
        (
            "source_severity: null",
            "source_severity: Low",
            "source_severity",
        ),
        ("user: jkim\n", "user: null\n", "user"),
        ("user: jkim\n", "username: jkim\n", "username"),
        ("status: malformed", "status: emptied", "malformed"),
        ("status: missing_required", "fields: {}", "severity"),
        ("- name: failed login\n", "- label: failed login\n", "label"),
    ] {
        Copy::of("generic-alert")
            .edit("examples.yaml", from, to)
            .refused("examples.yaml", reason);
    }
}

#[test]
fn an_expected_time_can_have_another_offset() {
    let copy = Copy::of("generic-alert").edit(
        "examples.yaml",
        "occurred_at: \"2026-01-05T10:00:00Z\"",
        "occurred_at: \"2026-01-05T19:00:00+09:00\"",
    );
    copy.load();
}

#[test]
fn an_example_does_not_pass_with_an_unread_technique() {
    Copy::of("generic-alert")
        .edit(
            "classifier.yaml",
            "technique_ids: T1110",
            "technique_ids: T11",
        )
        .edit("examples.yaml", "techniques: [T1110]", "techniques: [T11]")
        .refused("examples.yaml", "techniques");
}

#[test]
fn examples_must_give_an_event() {
    for text in ["[]", "[{record: 'x', status: malformed}]"] {
        Copy::of("generic-alert")
            .write("examples.yaml", text)
            .refused("examples.yaml", "no example gives an event");
    }
}

#[test]
fn a_rule_without_an_example_or_a_use_is_a_warning() {
    let connector = Copy::of("generic-alert")
        .edit(
            "classifier.yaml",
            "        - when: {field: category",
            "        - pattern: '(?i)port ?scan'
          values: {kind: network_alert, rule: second-scan}
        - when: {field: category",
        )
        .load();
    let warnings = connector.warnings().join("\n");
    assert!(warnings.contains("`second-scan`"), "{warnings}");
    assert_eq!(connector.warnings().len(), 2, "{warnings}");
}

#[test]
fn sizes_and_counts_are_bounded() {
    let large = "#".repeat((1 << 20) + 1);
    for file in ["connector.yaml", "rules/large.yaml"] {
        Copy::of("generic-alert")
            .write(file, &large)
            .refused(file, "larger than");
    }
    Copy::of("generic-alert")
        .write("rules/large.yaml", &large[..1 << 20])
        .load();

    let mut copy = Copy::of("generic-alert");
    for index in 1..64 {
        copy = copy.write(&format!("rules/{index}.yaml"), "");
    }
    assert_eq!(copy.load().rules().len(), 64);
    copy.write("rules/64.yaml", "")
        .refused("rules", "more than 64");
}

#[test]
fn a_file_that_is_not_utf_8_is_refused() {
    Copy::of("generic-alert")
        .write("rules/bytes.yaml", b"\xff")
        .refused("rules/bytes.yaml", "UTF-8");
}

#[cfg(unix)]
#[test]
fn a_link_is_followed_only_inside_the_bundle() {
    use std::os::unix::fs::symlink;

    let inside = Copy::of("generic-alert");
    fs::create_dir(inside.path(".data")).unwrap();
    fs::rename(
        inside.path("examples.yaml"),
        inside.path(".data/examples.yaml"),
    )
    .unwrap();
    symlink(".data/examples.yaml", inside.path("examples.yaml")).unwrap();
    inside.load();

    let other = Copy::of("generic-alert");
    let outside = Copy::of("generic-alert");
    fs::remove_file(outside.path("examples.yaml")).unwrap();
    symlink(other.path("examples.yaml"), outside.path("examples.yaml")).unwrap();
    outside.refused("examples.yaml", "leaves the directory");

    let outside = Copy::of("generic-alert");
    fs::remove_dir_all(outside.path("rules")).unwrap();
    symlink(other.path("rules"), outside.path("rules")).unwrap();
    outside.refused("rules", "leaves the directory");

    let directory = Copy::of("generic-alert");
    fs::create_dir(directory.path("rules/nested.yaml")).unwrap();
    directory.refused("rules/nested.yaml", "not a regular file");
}

fn names(connectors: &[Connector]) -> (Names, Vec<String>) {
    let rules: Vec<_> = connectors
        .iter()
        .flat_map(|one| one.rules().to_vec())
        .collect();
    let rules = Detector::new(&rules).unwrap().rules();
    let connectors: Vec<_> = connectors.iter().map(|one| (one, false)).collect();
    let (playbooks, odd) = Playbooks::new(&connectors, &rules).unwrap();
    let connectors = connectors.into_iter().map(|(one, _)| one);
    let (names, mut warnings) = Names::new(connectors, &rules, &playbooks);
    warnings.extend(odd);
    (names, warnings)
}

#[test]
fn everything_in_the_shipped_bundles_has_a_name() {
    let connectors = BUNDLES.map(load);
    let (names, warnings) = names(&connectors);
    assert_eq!(warnings, [""; 0]);
    for connector in &connectors {
        assert!(names.connectors.contains_key(connector.name()));
        for kind in connector.kinds() {
            assert!(names.kinds.contains_key(kind), "{kind}");
        }
        for (_, text) in connector.rules() {
            let ids = text.lines().filter_map(|line| line.split_once("- id: "));
            for (_, id) in ids {
                assert!(names.rules.contains_key(id), "{id}");
            }
        }
    }
}

#[test]
fn names_are_optional_and_checked() {
    let copy = Copy::of("generic-alert");
    fs::remove_file(copy.path("names.yaml")).unwrap();
    let (found, warnings) = names(&[copy.load()]);
    assert!(found.connectors.is_empty() && found.kinds.is_empty() && warnings.is_empty());

    for (text, reason) in [
        ("connector: { name: '' }", "one line of 1 to 60"),
        ("connector: { name: ' a' }", "without spaces"),
        ("kinds: { a: { name: \"a\\nb\" } }", "a: a name must be"),
        (
            "kinds: { a: { name: a, icon: '<svg>' } }",
            "an icon must be",
        ),
        ("kinds: { a: { name: a, color: red } }", "color"),
        ("kind: {}", "kind"),
    ] {
        Copy::of("generic-alert")
            .write("names.yaml", text)
            .refused("names.yaml", reason);
    }
}

#[test]
fn a_name_for_something_unknown_is_reported() {
    let first = Copy::of("generic-alert")
        .write(
            "names.yaml",
            "kinds: { login_failed: { name: A }, typo: { name: B } }\nrules: { gone: { name: C } }",
        )
        .load();
    let second = Copy::of("agent-activity")
        .write("names.yaml", "kinds: { login_failed: { name: D } }")
        .load();
    let (names, warnings) = names(&[first, second]);
    assert_eq!(names.kinds["login_failed"].name, "A");
    let warnings = warnings.join("\n");
    for part in [
        "is a `typo`",
        "no rule `gone`",
        "calls `login_failed` \"A\"",
    ] {
        assert!(warnings.contains(part), "{warnings}");
    }
}
