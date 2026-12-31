//! The correlation of the server, with synthetic events.

use std::collections::{BTreeMap, BTreeSet};

use pasu_server::detect::{
    divide, same_result, Detector, Division, Evaluation, Match, WINDOW_MARGIN,
};
use pasu_server::event::{Class, Event, Millis, Severity, Subject, Value};

const SECOND: Millis = 1_000;
const MINUTE: Millis = 60 * SECOND;
const HOUR: Millis = 60 * MINUTE;
const START: Millis = 1_767_571_200_000;

const FAILURES: &str = "
rules:
  - id: burst
    version: 3
    events: [{ as: f, kind: login_failed, count: { gte: 3 }, span: 5m }]
    relate: [{ same: entity, of: [f] }]
    emit: { kind: login_burst, entity: f }
";

const NO_BACKUP: &str = "
rules:
  - id: change-without-backup
    events:
      - { as: change, kind: config_changed }
      - { as: backup, kind: backup_done, count: 0 }
    relate: [{ same: entity, of: [change, backup] }]
    time: [{ from: backup, to: change, max: 30m }]
    emit: { kind: unsafe_change, entity: change }
";

const NO_LOGOUT: &str = "
rules:
  - id: no-logout
    events:
      - { as: login, kind: login }
      - { as: logout, kind: logout, count: 0 }
    relate: [{ same: user, of: [login, logout] }]
    time: [{ from: login, to: logout, max: 10m }]
    emit: { kind: open_session, entity: login }
";

const CHAIN: &str = "
rules:
  - id: takeover
    events:
      - { as: burst, kind: login_burst }
      - { as: login, kind: login }
    relate: [{ same: entity, of: [burst, login] }]
    time: [{ from: burst, to: login, max: 10m }]
    emit: { kind: account_takeover, entity: login }
";

fn detector(texts: &[&str]) -> Detector {
    Detector::new(&files(texts)).unwrap()
}

fn files(texts: &[&str]) -> Vec<(String, String)> {
    let named = texts.iter().enumerate();
    named
        .map(|(index, text)| (format!("rules-{index}.yaml"), (*text).to_owned()))
        .collect()
}

fn refused(texts: &[&str]) -> String {
    Detector::new(&files(texts)).unwrap_err().to_string()
}

fn event(id: &str, kind: &str, host: &str, after: Millis) -> Event {
    Event {
        id: id.into(),
        connector: "syslog".into(),
        connector_version: "1.0.0".into(),
        received_at: START + after,
        occurred_at: START + after,
        has_own_time: true,
        severity: Severity::Medium,
        source_severity: None,
        class: Some(Class {
            kind: kind.into(),
            rule: "synthetic".into(),
            techniques: vec!["T1110".into()],
        }),
        subject: Subject {
            host: Some(host.into()),
            user: Some("alice".into()),
            src_ip: Some("192.0.2.10".into()),
            ..Subject::default()
        },
        values: BTreeMap::new(),
        unread_fields: Vec::new(),
    }
}

fn failures(ids: &[(&str, Millis)]) -> Vec<Event> {
    let events = ids.iter();
    events
        .map(|(id, minute)| event(id, "login_failed", "web-1", minute * MINUTE))
        .collect()
}

fn found(events: &[Event], texts: &[&str], as_of: Millis) -> Vec<Match> {
    let evaluation = detector(texts).evaluate(events, START + as_of).unwrap();
    assert!(evaluation.skipped.is_empty() && evaluation.invalid_events.is_empty());
    evaluation.matches
}

fn result(rule: &str, id: &str, at: Millis, events: &[&str]) -> Match {
    Match {
        id: id.into(),
        rule: rule.into(),
        rule_version: 1,
        kind: "k".into(),
        entity: "host:web-1".into(),
        at,
        events: events.iter().map(|&id| id.into()).collect(),
    }
}

fn divided(previous: &[Match], matches: Vec<Match>) -> Division {
    let evaluation = Evaluation {
        matches,
        ..Evaluation::default()
    };
    divide(previous, &evaluation)
}

#[test]
fn a_detector_can_run_on_a_worker_thread() {
    fn check<T: Send + Sync>() {}
    check::<Detector>();
}

#[test]
fn a_match_has_all_fields_and_can_be_stored() {
    let events = failures(&[("e1", 0), ("e2", 1), ("e3", 2)]);
    let matches = found(&events, &[FAILURES], HOUR);
    let expected = Match {
        id: "burst#e1".into(),
        rule: "burst".into(),
        rule_version: 3,
        kind: "login_burst".into(),
        entity: "host:web-1".into(),
        at: START + 2 * MINUTE,
        events: vec!["e1".into(), "e2".into(), "e3".into()],
    };
    assert_eq!(matches, [expected]);
    let text = serde_json::to_string(&matches).unwrap();
    assert_eq!(serde_json::from_str::<Vec<Match>>(&text).unwrap(), matches);
}

#[test]
fn a_group_stays_one_result_while_the_window_moves() {
    let all = failures(&[("e1", 0), ("e2", 1), ("e3", 2), ("e4", 3)]);
    let first = found(&all, &[FAILURES], HOUR);
    let later = found(&all[1..], &[FAILURES], HOUR);
    let mut with_late = failures(&[("e0", -1)]);
    with_late.extend(all.clone());
    let late = found(&with_late, &[FAILURES], HOUR);
    assert_eq!(
        [&first[0].id, &later[0].id, &late[0].id],
        ["burst#e1", "burst#e2", "burst#e0"]
    );
    for next in [later, late] {
        assert!(same_result(&first[0], &next[0]));
        let division = divided(&first, next);
        assert!(division.new.is_empty());
        assert_eq!(division.continued[0].previous, 0);
    }
}

#[test]
fn a_second_group_and_another_host_are_new_results() {
    let first = found(
        &failures(&[("e1", 0), ("e2", 1), ("e3", 2)]),
        &[FAILURES],
        HOUR,
    );
    let mut events = failures(&[("e1", 0), ("e2", 1), ("e3", 2)]);
    events.extend(failures(&[("f1", 30), ("f2", 31), ("f3", 32)]));
    for (id, minute) in [("g1", 0), ("g2", 1), ("g3", 2)] {
        events.push(event(id, "login_failed", "web-2", minute * MINUTE));
    }
    let next = found(&events, &[FAILURES], HOUR);
    assert_eq!(next.len(), 3);
    let division = divided(&first, next);
    assert_eq!(division.continued.len(), 1);
    let new: Vec<&str> = division.new.iter().map(|of| of[0].id.as_str()).collect();
    assert_eq!(new, ["burst#g1", "burst#f1"]);
}

#[test]
fn two_failures_or_three_outside_of_the_span_do_not_match() {
    for ids in [
        &[("e1", 0), ("e2", 1)][..],
        &[("e1", 0), ("e2", 4), ("e3", 8)],
    ] {
        assert!(found(&failures(ids), &[FAILURES], HOUR).is_empty());
    }
}

#[test]
fn the_order_of_events_and_files_has_no_effect() {
    let mut events = failures(&[("e1", 0), ("e2", 1), ("e3", 1), ("e4", 3)]);
    events.push(event("l1", "login", "web-1", 4 * MINUTE));
    events.push(event("l2", "login", "web-1", 55 * MINUTE));
    events.push(event("", "login", "web-1", 5 * MINUTE));
    events.push(event("c1", "config_changed", "web-1", 5 * MINUTE));
    // Two different events with one id: neither is used.
    events.push(event("b1", "backup_done", "web-1", 0));
    events.push(event("b1", "backup_done", "web-1", MINUTE));
    let mut texts = [FAILURES, CHAIN, NO_LOGOUT, NO_BACKUP];
    let expected = detector(&texts).evaluate(&events, START + HOUR).unwrap();
    assert_eq!(expected.matches.len(), 4);
    assert_eq!(expected.candidates.len(), 1);
    assert_eq!(expected.invalid_events.len(), 2);

    let mut random = Random(7);
    for _ in 0..50 {
        for place in (1..events.len()).rev() {
            events.swap(place, random.below(place as u64 + 1) as usize);
        }
        texts.rotate_left(1);
        let found = detector(&texts).evaluate(&events, START + HOUR).unwrap();
        assert_eq!(found, expected);
    }
}

#[test]
fn absence_after_an_event_is_a_candidate_until_the_time_has_passed() {
    let detector = detector(&[NO_LOGOUT]);
    let login = event("l1", "login", "web-1", 0);
    let before = detector
        .evaluate(std::slice::from_ref(&login), START + 10 * MINUTE - 1)
        .unwrap();
    assert!(before.matches.is_empty());
    assert_eq!(before.candidates.len(), 1);
    assert_eq!(before.candidates[0].rule, "no-logout");
    assert_eq!(before.candidates[0].events, ["l1"]);
    assert_eq!(before.candidates[0].until, START + 10 * MINUTE);

    let after = detector
        .evaluate(std::slice::from_ref(&login), START + 10 * MINUTE)
        .unwrap();
    assert_eq!(after.matches[0].events, ["l1"]);
    assert!(after.candidates.is_empty());

    let events = [login, event("o1", "logout", "web-1", 9 * MINUTE)];
    for as_of in [9 * MINUTE, HOUR] {
        let found = detector.evaluate(&events, START + as_of).unwrap();
        assert_eq!(found, Evaluation::default());
    }
}

#[test]
fn a_provisional_match_is_one_candidate_and_no_match() {
    let text = NO_LOGOUT.replace("events:", "provisional: true\n    events:");
    let evaluation = detector(&[&text])
        .evaluate(&[event("l1", "login", "web-1", 0)], START + MINUTE)
        .unwrap();
    assert!(evaluation.matches.is_empty());
    assert_eq!(evaluation.candidates.len(), 1);
}

#[test]
fn a_rule_with_a_cause_gives_no_match_and_no_candidate() {
    let text = NO_LOGOUT.replace(
        "    emit: { kind: open_session, entity: login }",
        "    cause: login",
    );
    let text = text.replace(
        "      - { as: logout",
        "      - { as: alert, kind: alert }\n      - { as: logout",
    );
    let text = text.replace("time: [", "time: [{ from: login, to: alert, max: 5m }, ");
    let events = [
        event("l1", "login", "web-1", 0),
        event("a1", "alert", "web-1", MINUTE),
    ];
    for as_of in [2 * MINUTE, HOUR] {
        let evaluation = detector(&[&text]).evaluate(&events, START + as_of).unwrap();
        assert_eq!(evaluation, Evaluation::default());
    }
}

#[test]
fn an_event_older_than_the_window_does_not_count_as_absent() {
    let detector = detector(&[NO_BACKUP]);
    let backup = event("b1", "backup_done", "web-1", 0);
    let change = event("c1", "config_changed", "web-1", 20 * MINUTE);
    let as_of = START + 45 * MINUTE;
    let from = as_of - detector.window();
    assert!(from > backup.occurred_at && from < change.occurred_at);

    let all = [backup, change.clone()];
    assert!(detector.evaluate(&all, as_of).unwrap().matches.is_empty());
    let part = std::slice::from_ref(&change);
    let window = detector.evaluate_window(part, from, as_of).unwrap();
    assert!(window.matches.is_empty());
    // Without the start of the window, the backup seems to be missing.
    assert_eq!(detector.evaluate(part, as_of).unwrap().matches.len(), 1);

    // A change for which the window contains all 30 minutes is reported.
    let decided = START + 20 * MINUTE;
    let from = decided - detector.window();
    let window = detector.evaluate_window(part, from, decided).unwrap();
    assert_eq!(window.matches.len(), 1);
}

#[test]
fn a_rule_over_the_limit_is_skipped_and_the_others_are_not() {
    let pairs = "
rules:
  - id: pairs
    events: [{ as: a, kind: probe }, { as: b, kind: answer, count: { gte: 1 } }]
    time: [{ from: a, to: b, max: 1h }]
    emit: { kind: pair, entity: a }
  - id: after-pairs
    events: [{ as: p, kind: pair, count: { gte: 1 }, span: 1h }]
    emit: { kind: scan, entity: p }
";
    let events = |number: i64| -> Vec<Event> {
        let kinds = [("p", "probe", 0), ("a", "answer", MINUTE)];
        let all = kinds.into_iter().flat_map(|(prefix, kind, after)| {
            (0..number).map(move |n| event(&format!("{prefix}{n}"), kind, "web-1", after + n))
        });
        all.chain(failures(&[("e1", 0), ("e2", 1), ("e3", 2)]))
            .collect()
    };
    let detector = detector(&[pairs, FAILURES]);
    let evaluation = detector.evaluate(&events(1_100), START + HOUR).unwrap();
    let skipped: Vec<&str> = evaluation
        .skipped
        .iter()
        .map(|(id, _)| id.as_str())
        .collect();
    assert_eq!(skipped, ["pairs", "after-pairs"]);
    assert!(
        evaluation.skipped[0].1.contains("1000000"),
        "{:?}",
        evaluation.skipped
    );
    assert_eq!(evaluation.matches.len(), 1);
    assert_eq!(evaluation.matches[0].rule, "burst");

    let evaluation = detector.evaluate(&events(3), START + HOUR).unwrap();
    assert!(evaluation.skipped.is_empty());
    assert_eq!(evaluation.matches.len(), 3 + 1 + 1);
}

#[test]
fn invalid_events_are_listed_and_the_others_are_evaluated() {
    let mut events = failures(&[("e1", 0), ("e2", 1), ("e3", 2)]);
    events.push(event(" ", "login_failed", "web-1", 0));
    events.push(event("no-kind", "", "web-1", 0));
    let mut infinite = event("infinite", "login_failed", "web-1", 0);
    infinite
        .values
        .insert("bytes".into(), Value::Number(f64::INFINITY));
    events.push(infinite);
    let evaluation = detector(&[FAILURES])
        .evaluate(&events, START + HOUR)
        .unwrap();
    assert_eq!(evaluation.matches[0].events, ["e1", "e2", "e3"]);
    assert_eq!(evaluation.invalid_events.len(), 3);
    for part in ["empty id", "`no-kind`", "`infinite`"] {
        let mut all = evaluation.invalid_events.iter();
        assert!(all.any(|reason| reason.contains(part)), "{part}");
    }
}

#[test]
fn events_without_a_class_or_an_entity_are_not_used() {
    let mut events = failures(&[("e1", 0), ("e2", 1), ("e3", 2)]);
    events[1].class = None;
    assert!(found(&events, &[FAILURES], HOUR).is_empty());
    let mut events = failures(&[("e1", 0), ("e2", 1), ("e3", 2)]);
    events[1].subject = Subject::default();
    assert!(found(&events, &[FAILURES], HOUR).is_empty());
}

#[test]
fn a_chain_lists_the_received_events() {
    let mut events = failures(&[("e3", 0), ("e1", 1), ("e2", 2)]);
    events.push(event("l1", "login", "web-1", 5 * MINUTE));
    let matches = found(&events, &[CHAIN, FAILURES], HOUR);
    let rules: Vec<&str> = matches.iter().map(|one| one.rule.as_str()).collect();
    assert_eq!(rules, ["burst", "takeover"]);
    assert_eq!(matches[1].events, ["e1", "e2", "e3", "l1"]);

    events[3] = event("l1", "login", "web-2", 5 * MINUTE);
    assert_eq!(found(&events, &[CHAIN, FAILURES], HOUR).len(), 1);
}

#[test]
fn rules_can_use_all_documented_names() {
    let conditions = [
        "value: { severity: { gte: 2, lt: 3 } }",
        "value: { values.bytes: { gte: 10 } }",
        "tag: T1110",
    ];
    let relations = [
        "host",
        "user",
        "process",
        "src_ip",
        "dst_ip",
        "run",
        "connector",
        "values.user",
    ];
    let mut one = event("e1", "login", "web-1", 0);
    one.subject.process = Some("sshd".into());
    one.subject.dst_ip = Some("198.51.100.7".into());
    one.subject.run = Some("run-1".into());
    one.values.insert("bytes".into(), Value::Number(10.0));
    one.values.insert("user".into(), Value::Text("bob".into()));
    let other = Event {
        id: "e2".into(),
        ..one.clone()
    };
    let rule = |condition: &str, relation: &str| {
        format!(
            "
rules:
  - id: r
    events: [{{ as: e, kind: login, {condition}, count: {{ gte: 2 }}, span: 1m }}]
    relate: [{{ same: {relation}, of: [e] }}]
    emit: {{ kind: k, entity: e }}
"
        )
    };
    let events = [one, other];
    for condition in conditions {
        assert_eq!(found(&events, &[&rule(condition, "user")], HOUR).len(), 1);
    }
    for relation in relations {
        assert_eq!(
            found(&events, &[&rule("tag: T1110", relation)], HOUR).len(),
            1
        );
    }
    for wrong in ["value: { severity: { gt: 2 } }", "tag: T1021"] {
        assert!(found(&events, &[&rule(wrong, "user")], HOUR).is_empty());
    }
}

#[test]
fn a_value_of_a_connector_does_not_replace_the_subject() {
    let text = FAILURES.replace("same: entity", "same: user");
    let mut events = failures(&[("e1", 0), ("e2", 1), ("e3", 2)]);
    for (one, user) in events.iter_mut().zip(["alice", "bob", "carol"]) {
        one.subject.user = Some(user.into());
        one.values.insert("user".into(), Value::Text("same".into()));
    }
    assert!(found(&events, &[&text], HOUR).is_empty());
    let text = FAILURES.replace("same: entity", "same: values.user");
    assert_eq!(found(&events, &[&text], HOUR).len(), 1);
}

#[test]
fn kinds_lists_what_is_received() {
    let one = detector(&[CHAIN, FAILURES, NO_LOGOUT]);
    assert_eq!(one.kinds(), ["login", "login_failed", "logout"]);
    assert_eq!(
        one.created_kinds(),
        ["account_takeover", "login_burst", "open_session"]
    );

    // The events of a disabled rule are not needed, and it creates none.
    let disabled = FAILURES.replace("version: 3", "enabled: false");
    let one = detector(&[CHAIN, &disabled]);
    assert_eq!(one.kinds(), ["login", "login_burst"]);
    assert_eq!(one.created_kinds(), ["account_takeover"]);

    let grouped = "
rules:
  - first_match:
      - { id: a, events: [{ as: e, kinds: [x, z] }], emit: { kind: k, entity: e } }
      - { id: b, events: [{ as: e, kind: x }], emit: { kind: k, entity: e } }
  - unique_match:
      - { id: c, events: [{ as: e, kind: y }], emit: { kind: k, entity: e } }
";
    assert_eq!(detector(&[grouped]).kinds(), ["x", "y", "z"]);
}

fn reach(texts: &[&str]) -> Millis {
    detector(texts).window() - WINDOW_MARGIN
}

#[test]
fn window_is_the_longest_time_of_a_rule_or_a_chain() {
    assert_eq!(reach(&[FAILURES]), 5 * MINUTE);
    assert_eq!(reach(&[NO_LOGOUT]), 10 * MINUTE);
    assert_eq!(reach(&[FAILURES, NO_BACKUP]), 30 * MINUTE);
    // Without the rule that creates its events, only its own time remains.
    assert_eq!(reach(&[CHAIN]), 10 * MINUTE);
    assert_eq!(reach(&[CHAIN, FAILURES]), 15 * MINUTE);

    let setting = FAILURES
        .replace("span: 5m", "span: $time")
        .replace("rules:", "settings: { time: 90s }\nrules:");
    assert_eq!(reach(&[&setting]), 90 * SECOND);

    let both_sides = NO_BACKUP.replace("max: 30m", "min: -20m, max: 30m");
    assert_eq!(reach(&[&both_sides]), 50 * MINUTE);

    let first = |second: &str| {
        format!(
            "
rules:
  - first_match:
      - id: slow
        events: [{{ as: s, kind: start }}, {{ as: e, kind: end, count: 0 }}]
        time: [{{ from: s, to: e, max: 1h }}]
        emit: {{ kind: slow, entity: s }}
      - id: other
        events: [{{ as: s, kind: start }}]
        emit: {{ kind: other, entity: s }}
      - id: last
        events: [{{ as: s, kind: start }}]
        emit: {{ kind: {second}, entity: s }}
"
        )
    };
    assert_eq!(reach(&[&first("last")]), 2 * HOUR);
}

#[test]
fn window_includes_events_on_both_sides_of_created_ones() {
    let text = "
rules:
  - id: source
    events: [{ as: x, kind: x }, { as: m, kind: m }, { as: y, kind: y }]
    time:
      - { from: x, to: m, max: 12m }
      - { from: m, to: y, max: 12m }
      - { from: x, to: y, max: 12m }
    emit: { kind: s, entity: m, at: m }
  - id: twice
    events: [{ as: first, kind: s }, { as: second, kind: s }]
    time: [{ from: first, to: second, min: 1ms, max: 10m }]
    emit: { kind: t, entity: second }
";
    assert_eq!(reach(&[text]), 34 * MINUTE);
    let events: Vec<Event> = [
        ("x", 0),
        ("m", 12),
        ("y", 12),
        ("x", 22),
        ("m", 22),
        ("y", 34),
    ]
    .into_iter()
    .map(|(kind, minute)| event(&format!("{kind}{minute}"), kind, "web-1", minute * MINUTE))
    .collect();
    let twice = |events: &[Event]| {
        let matches = found(events, &[text], 34 * MINUTE);
        matches.iter().filter(|one| one.rule == "twice").count()
    };
    assert_eq!(twice(&events), 1);
    assert_eq!(twice(&events[1..]), 0);
}

#[test]
fn window_without_rules_is_the_margin() {
    let detector = Detector::new(&[]).unwrap();
    assert_eq!(detector.window(), WINDOW_MARGIN);
    assert!(detector.kinds().is_empty());
    let events = failures(&[("e1", 0), ("e2", 1), ("e3", 2)]);
    assert_eq!(
        detector.evaluate(&events, START + HOUR).unwrap(),
        Evaluation::default()
    );
}

/// Every result that was decided within the margin is found with the events of
/// the window, and nothing is found that all events contradict.
#[test]
fn the_window_gives_the_same_results_as_all_events() {
    let sets: [&[&str]; 5] = [
        &["
rules:
  - id: mixed
    events:
      - { as: a, kind: a }
      - { as: b, kind: b, count: { gte: 1 } }
      - { as: c, kind: c }
      - { as: d, kind: d, count: 0 }
    relate: [{ same: entity, of: [a, b, c, d] }]
    time:
      - { from: a, to: b, min: -3m, max: 7m }
      - { from: a, to: c, max: 9m }
      - { from: d, to: a, min: -4m, max: 11m }
    emit: { kind: m, entity: a }
"],
        &[
            "
rules:
  - id: source
    events: [{ as: a, kind: a }, { as: b, kind: b }]
    relate: [{ same: entity, of: [a, b] }]
    time: [{ from: a, to: b, max: 12m }]
    emit: { kind: s, entity: a, at: a }
",
            "
rules:
  - id: user
    events: [{ as: s, kind: s }, { as: c, kind: c }, { as: d, kind: d, count: 0 }]
    relate: [{ same: entity, of: [s, c, d] }]
    time: [{ from: c, to: s, max: 10m }, { from: d, to: c, max: 8m }]
    emit: { kind: u, entity: c }
",
        ],
        &["
rules:
  - id: source
    events: [{ as: a, kind: a }, { as: b, kind: b, count: 0 }]
    relate: [{ same: entity, of: [a, b] }]
    time: [{ from: b, to: a, max: 12m }]
    emit: { kind: s, entity: a }
  - id: user
    events: [{ as: c, kind: c }, { as: s, kind: s, count: 0 }]
    relate: [{ same: entity, of: [s, c] }]
    time: [{ from: s, to: c, min: -5m, max: 6m }]
    emit: { kind: u, entity: c }
"],
        &["
rules:
  - first_match:
      - id: first
        events: [{ as: a, kind: a }, { as: b, kind: b }, { as: d, kind: d, count: 0 }]
        relate: [{ same: entity, of: [a, b, d] }]
        time: [{ from: b, to: a, max: 9m }, { from: d, to: b, max: 9m }]
        emit: { kind: f, entity: a }
      - id: second
        events: [{ as: a, kind: a }, { as: c, kind: c }]
        relate: [{ same: entity, of: [a, c] }]
        time: [{ from: a, to: c, max: 10m }]
        emit: { kind: f, entity: a }
"],
        &["
rules:
  - id: groups
    events:
      - { as: a, kind: a }
      - { as: b, kind: b, count: { gte: 2 }, span: 4m }
    relate: [{ same: entity, of: [a, b] }]
    time: [{ from: a, to: b, min: -10m, max: 10m }]
    emit: { kind: g, entity: a }
"],
    ];
    let mut random = Random(11);
    for texts in sets {
        let detector = detector(texts);
        let (mut reported, mut left_out) = (0, 0);
        for _ in 0..40 {
            let events: Vec<Event> = (0..120)
                .map(|n| {
                    let kind = ["a", "a", "b", "b", "c", "c", "d"][random.below(7) as usize];
                    let host = ["web-1", "web-2"][random.below(2) as usize];
                    let after = random.below(300) as Millis * MINUTE;
                    event(&format!("e{n}"), kind, host, after)
                })
                .collect();
            let known = |as_of: Millis, from: Millis| -> Vec<Event> {
                let all = events.iter();
                all.filter(|one| (from..=as_of).contains(&one.occurred_at))
                    .cloned()
                    .collect()
            };
            for minute in [100, 150, 200, 250] {
                let as_of = START + minute * MINUTE;
                let all = |as_of| detector.evaluate(&known(as_of, 0), as_of).unwrap();
                let before: BTreeSet<String> = all(as_of - WINDOW_MARGIN)
                    .matches
                    .into_iter()
                    .map(|one| one.id)
                    .collect();
                let from = as_of - detector.window();
                let part = known(as_of, from);
                let window = detector.evaluate_window(&part, from, as_of).unwrap();
                let complete = all(as_of);
                let new = complete
                    .matches
                    .iter()
                    .filter(|one| !before.contains(&one.id));
                for one in new {
                    assert!(window.matches.contains(one), "missing: {one:?}");
                    reported += 1;
                }
                // Only a group without a condition on absence can be cut.
                for one in window.matches.iter().filter(|one| one.rule != "groups") {
                    assert!(complete.matches.contains(one), "wrong: {one:?}");
                }
                assert_eq!(window.candidates, complete.candidates);
                let raw = detector.evaluate(&part, as_of).unwrap();
                left_out += raw.matches.len() - window.matches.len();
            }
        }
        assert!(reported > 20, "{reported} results");
        assert!(left_out > 0 || texts[0].contains("groups"));
    }
}

#[test]
fn a_faulty_file_is_refused_by_name() {
    let faulty = [
        ("rules: [", "syntax"),
        ("rules:\n  - { id: a, evnts: [] }", "unknown key"),
        (
            &NO_BACKUP.replace("from: backup", "from: bakcup"),
            "unknown entry",
        ),
        (
            &FAILURES.replace("same: entity", "same: { group: site }"),
            "group",
        ),
        (
            &FAILURES.replace("kind: login_failed", "tag: T1110"),
            "tag only",
        ),
        (&FAILURES.replace("span: 5m", "span: 400d"), "too long"),
        (
            &FAILURES.replace("span: 5m", "span: 99999999999999999d"),
            "overflow",
        ),
        (&FAILURES.replace("id: burst", "id: takeover"), "same id"),
        (&"#".repeat(1024 * 1024 + 1), "size"),
    ];
    for (text, problem) in faulty {
        let message = refused(&[CHAIN, text]);
        assert!(message.contains("rules-1.yaml"), "{problem}: {message}");
    }
    detector(&[CHAIN, FAILURES]);
}

#[test]
fn the_size_of_all_files_is_limited() {
    let comment = "#".repeat(1024 * 1024 - 1);
    let mut texts = vec![FAILURES];
    texts.extend([comment.as_str(); 8]);
    assert!(refused(&texts).contains("8388608 bytes"));

    let rules = |number: usize| {
        let rules = (0..number).map(|n| {
            format!("  - {{ id: r{n}, events: [{{ as: e, kind: x }}], emit: {{ kind: k, entity: e }} }}\n")
        });
        format!("rules:\n{}", rules.collect::<String>())
    };
    assert!(refused(&[&rules(2_001)]).contains("2000 rules"));
    detector(&[&rules(50)]);
}

#[test]
fn same_result_requires_the_rule_and_an_event() {
    let one = result("r", "r#a", 0, &["a", "b"]);
    assert!(same_result(&one, &result("r", "r#b", 1, &["b", "c"])));
    assert!(!same_result(&one, &result("r", "r#c", 1, &["c"])));
    assert!(!same_result(&one, &result("s", "s#a", 0, &["a", "b"])));
}

#[test]
fn a_match_that_connects_two_previous_ones_continues_the_earlier_one() {
    let previous = [
        result("r", "r#x", 0, &["x"]),
        result("r", "r#c", 5, &["c", "d"]),
        result("r", "r#a", 1, &["a", "b"]),
    ];
    let division = divided(&previous, vec![result("r", "r#b", 5, &["b", "c"])]);
    assert!(division.new.is_empty());
    assert_eq!(division.continued.len(), 1);
    assert_eq!(division.continued[0].previous, 2);
    assert_eq!(division.continued[0].merged, [1]);
}

#[test]
fn two_matches_can_continue_one_previous_match() {
    let previous = [result("r", "r#a", 0, &["a", "b", "c", "d"])];
    let next = vec![
        result("r", "r#a", 0, &["a", "b"]),
        result("r", "r#c", 3, &["c", "d"]),
    ];
    let division = divided(&previous, next.clone());
    assert!(division.new.is_empty());
    let continued = division.continued.iter();
    assert!(continued
        .zip(&next)
        .all(|(one, next)| { one.previous == 0 && one.merged.is_empty() && one.current == *next }));
    assert_eq!(division.continued.len(), 2);

    // The same events under another rule are another result.
    let other = divided(&previous, vec![result("s", "s#a", 0, &["a", "b"])]);
    assert_eq!((other.new.len(), other.continued.len()), (1, 0));
}

#[test]
fn new_matches_with_a_common_event_are_one_new_result() {
    let next = vec![
        result("r", "r#a", 0, &["a", "b"]),
        result("r", "r#z", 1, &["z"]),
        result("r", "r#b", 2, &["b", "c"]),
    ];
    let division = divided(&[], next.clone());
    assert!(division.continued.is_empty());
    let expected = [
        vec![next[0].clone(), next[2].clone()],
        vec![next[1].clone()],
    ];
    assert_eq!(division.new, expected);

    // The first one continues a previous match, and so does the second one.
    let division = divided(&[result("r", "r#0", 0, &["0", "a"])], next);
    assert_eq!((division.new.len(), division.continued.len()), (1, 2));
}

#[test]
fn the_division_agrees_with_same_result() {
    let mut random = Random(3);
    for _ in 0..300 {
        let all: Vec<Match> = (0..10)
            .map(|n| {
                let ids: BTreeSet<String> = (0..1 + random.below(3))
                    .map(|_| format!("e{:02}", random.below(25)))
                    .collect();
                let ids: Vec<&str> = ids.iter().map(String::as_str).collect();
                let rule = ["r", "s"][random.below(2) as usize];
                result(rule, &format!("{rule}#{n}"), n, &ids)
            })
            .collect();
        let connected = |from: usize| {
            let mut reached = BTreeSet::from([from]);
            loop {
                let next: Vec<usize> = (0..all.len())
                    .filter(|other| !reached.contains(other))
                    .filter(|&other| {
                        reached
                            .iter()
                            .any(|&one| same_result(&all[one], &all[other]))
                    })
                    .collect();
                if next.is_empty() {
                    return reached;
                }
                reached.extend(next);
            }
        };
        let (previous, next) = all.split_at(5);
        let division = divided(previous, next.to_vec());
        let new: usize = division.new.iter().map(Vec::len).sum();
        assert_eq!(new + division.continued.len(), next.len());
        for (index, one) in (5..).zip(next) {
            let expected: Vec<usize> = connected(index).into_iter().filter(|&i| i < 5).collect();
            let continued = division.continued.iter().find(|of| of.current == *one);
            let found =
                continued.map_or(Vec::new(), |of| [&[of.previous][..], &of.merged].concat());
            assert_eq!(found, expected);
        }
    }
}

/// `cargo test --release -p pasu-server --test detect -- --ignored --nocapture`
#[test]
#[ignore = "measures the time of an evaluation"]
fn time_of_an_evaluation() {
    let probes = "
rules:
  - id: many-users
    events: [{ as: f, kind: login_failed, count: { gte: 5, distinct: user }, span: 10m }]
    relate: [{ same: src_ip, of: [f] }]
    emit: { kind: spraying, entity: f }
  - id: process-after-login
    events: [{ as: l, kind: login }, { as: p, kind: process_started, value: { severity: { gte: 3 } } }]
    relate: [{ same: entity, of: [l, p] }]
    time: [{ from: l, to: p, max: 5m }]
    emit: { kind: suspicious_process, entity: p }
";
    let detector = detector(&[FAILURES, CHAIN, NO_LOGOUT, NO_BACKUP, probes]);
    let kinds = [
        "login_failed",
        "login",
        "logout",
        "process_started",
        "config_changed",
        "backup_done",
    ];
    for number in [10_000_u64, 50_000] {
        let mut random = Random(number);
        let events: Vec<Event> = (0..number)
            .map(|n| {
                let kind = kinds[random.below(6) as usize];
                let host = format!("host-{}", random.below(500));
                let after = random.below(HOUR as u64) as Millis;
                let mut one = event(&format!("event-{n:08}"), kind, &host, after);
                one.subject.user = Some(format!("user-{}", random.below(1_000)));
                one.subject.src_ip = Some(format!("198.51.100.{}", random.below(250)));
                if random.below(10) == 0 {
                    one.severity = Severity::High;
                }
                one
            })
            .collect();
        let mut times = Vec::new();
        let mut last = Evaluation::default();
        for _ in 0..7 {
            let start = std::time::Instant::now();
            last = detector.evaluate(&events, START + HOUR).unwrap();
            times.push(start.elapsed());
        }
        times.sort_unstable();
        println!(
            "{number} events: median {:?}, longest {:?}, {} matches, {} candidates, {} skipped",
            times[3],
            times[6],
            last.matches.len(),
            last.candidates.len(),
            last.skipped.len()
        );
    }
}

/// A fixed sequence of numbers (xorshift), so that a failure can be repeated.
struct Random(u64);

impl Random {
    fn below(&mut self, limit: u64) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 >> 16) % limit
    }
}

#[test]
fn an_entity_waits_until_a_match_uses_its_events_or_they_are_too_old() {
    let detector = detector(&[FAILURES, CHAIN]);
    let waiting = |events: &[Event], as_of: Millis| {
        let as_of = START + as_of;
        let matches = detector.evaluate(events, as_of).unwrap().matches;
        let open = detector.open(events, &matches, as_of);
        let all: BTreeSet<_> = open.iter().map(|one| (one.rule, &one.entity)).collect();
        let mut rules = BTreeMap::new();
        for (rule, _) in all {
            *rules.entry(rule.to_owned()).or_default() += 1;
        }
        rules
    };
    let count = |rule: &str, count| BTreeMap::from([(rule.to_owned(), count)]);

    let mut events = failures(&[("e1", 0), ("e2", 1)]);
    events.push(event("e3", "login_failed", "web-2", MINUTE));
    events.push(event("e4", "backup_done", "web-3", MINUTE));
    assert_eq!(waiting(&events, 2 * MINUTE), count("burst", 2));
    assert_eq!(waiting(&events, 6 * MINUTE), count("burst", 1 + 1));
    assert_eq!(waiting(&events, 7 * MINUTE), BTreeMap::new());

    // The match of one rule waits for the next event of the other one.
    let mut events = failures(&[("e1", 0), ("e2", 1), ("e3", 2)]);
    assert_eq!(waiting(&events, 3 * MINUTE), count("takeover", 1));
    // A login alone is not the beginning of anything.
    let alone = event("e5", "login", "web-2", 2 * MINUTE);
    assert_eq!(waiting(&[alone], 3 * MINUTE), BTreeMap::new());
    events.push(event("e4", "login", "web-1", 3 * MINUTE));
    assert_eq!(waiting(&events, 4 * MINUTE), BTreeMap::new());
}

#[test]
fn a_rule_names_what_it_reads_and_creates() {
    let rules = detector(&[CHAIN, FAILURES]).rules();
    let rules: Vec<_> = rules
        .iter()
        .map(|rule| {
            (
                rule.name.as_str(),
                rule.reads.join(" "),
                rule.creates.as_deref(),
            )
        })
        .collect();
    let expected = [
        ("burst", "login_failed".to_owned(), Some("login_burst")),
        (
            "takeover",
            "login_burst login".to_owned(),
            Some("account_takeover"),
        ),
    ];
    assert_eq!(rules, expected);
}
