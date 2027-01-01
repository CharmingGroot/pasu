//! Evaluations over a store: what one finding is, over time and restarts.

use std::sync::Mutex;

use pasu_server::correlate::Correlation;
use pasu_server::detect::Detector;
use pasu_server::event::{Class, Event, Millis, Outcome, Raw, Severity, Subject};
use pasu_server::incident::{Actor, Incident, State, Step, Verdict};
use pasu_server::store::{Finding, IncidentFilter, Page, Stepped, Store};

const RULES: &str = "
rules:
  - id: burst
    events: [{as: one, kind: failure, count: {gte: 3}, span: 5m}]
    relate: [{same: entity, of: [one]}]
    emit: {kind: burst, entity: one}
  - id: silent
    events:
      - {as: stop, kind: stopped}
      - {as: start, kind: started, count: 0}
    relate: [{same: entity, of: [stop, start]}]
    time: [{from: stop, to: start, max: 10m}]
    emit: {kind: silent, entity: stop}
  - id: entered
    events:
      - {as: tries, kind: failure, count: {gte: 3}, span: 5m}
      - {as: login, kind: login}
    relate: [{same: user, of: [tries, login]}]
    time: [{from: tries, to: login, max: 10m}]
    emit: {kind: entered, entity: login}
";
const LATENESS: u32 = 60;
const MINUTE: Millis = 60_000;
const START: Millis = 1_800_000_000_000;

struct Server {
    store: Mutex<Store>,
    correlation: Correlation,
    dir: tempfile::TempDir,
}

fn correlation() -> Correlation {
    let detector = Detector::new(&[("rules.yaml".into(), RULES.into())]).unwrap();
    Correlation::new(detector, LATENESS)
}

impl Server {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        Self {
            store: Mutex::new(Store::open(&dir.path().join("db")).unwrap()),
            correlation: correlation(),
            dir,
        }
    }

    fn restart(self) -> Self {
        let Self { store, dir, .. } = self;
        drop(store);
        Self {
            store: Mutex::new(Store::open(&dir.path().join("db")).unwrap()),
            correlation: correlation(),
            dir,
        }
    }

    /// Stores one event each: id, kind and minutes after the start.
    fn events(&self, events: &[(&str, &str, Millis)]) {
        let mut store = self.store.lock().unwrap();
        for (id, kind, minutes) in events {
            let raw = Raw {
                id: (*id).into(),
                connector: "c".into(),
                received_at: START,
                body: (*id).into(),
            };
            store.append(&[raw]).unwrap();
            let seq = store.progress("normalize").unwrap() + 1;
            let event = event(id, kind, START + minutes * MINUTE);
            store
                .finish("normalize", &[(seq, Outcome::Event(Box::new(event)))])
                .unwrap();
        }
    }

    /// Evaluates at a minute, and returns the number of new findings.
    fn at(&self, minute: Millis) -> usize {
        self.correlation
            .step(&self.store, START + minute * MINUTE)
            .unwrap()
    }

    fn findings(&self) -> Vec<Finding> {
        self.store
            .lock()
            .unwrap()
            .findings(Page::After(0, 100))
            .unwrap()
    }

    fn incidents(&self) -> Vec<Incident> {
        let store = self.store.lock().unwrap();
        store
            .incidents(Page::After(0, 100), &IncidentFilter::default())
            .unwrap()
    }

    fn resolve(&self, number: i64, minute: Millis) -> Incident {
        let step = Step {
            from: State::Waiting,
            to: State::Resolved,
            verdict: Some(Verdict::TruePositive),
        };
        let now = START + minute * MINUTE;
        let mut store = self.store.lock().unwrap();
        match store
            .step(number, step, &Actor::Person.into(), now)
            .unwrap()
        {
            Stepped::Done(incident) => *incident,
            other => panic!("{other:?}"),
        }
    }
}

fn event(id: &str, kind: &str, at: Millis) -> Event {
    Event {
        id: id.into(),
        connector: "c".into(),
        connector_version: "1".into(),
        received_at: at,
        occurred_at: at,
        has_own_time: true,
        severity: Severity::Low,
        source_severity: None,
        class: Some(Class {
            kind: kind.into(),
            rule: kind.into(),
            techniques: Vec::new(),
        }),
        // A login that the identity provider reports has no host.
        subject: Subject {
            host: (kind != "login").then(|| "a".into()),
            user: Some("u".into()),
            ..Subject::default()
        },
        values: [].into(),
        unread_fields: Vec::new(),
    }
}

const BURST: [(&str, &str, Millis); 3] = [
    ("1", "failure", 0),
    ("2", "failure", 1),
    ("3", "failure", 2),
];

#[test]
fn a_finding_is_stored_once_and_grows() {
    let server = Server::new();
    server.events(&BURST[..2]);
    assert_eq!(server.at(3), 0);
    server.events(&BURST[2..]);
    assert_eq!(server.at(3), 1);
    assert_eq!(server.at(3), 0);
    server.events(&[("4", "failure", 3)]);
    assert_eq!(server.at(4), 0);

    let server = server.restart();
    assert_eq!(server.at(5), 0);
    let [finding] = &server.findings()[..] else {
        panic!("{:?}", server.findings());
    };
    assert_eq!(finding.rule, "burst");
    assert_eq!(finding.entity, "host:a");
    assert_eq!(finding.events, ["1", "2", "3", "4"]);
    assert_eq!(finding.event_count, 4);
}

#[test]
fn a_long_burst_stays_one_finding_while_its_start_leaves_the_period() {
    let server = Server::new();
    for minute in 0..90 {
        server.events(&[(&minute.to_string(), "failure", minute)]);
        server.at(minute);
    }
    let findings = server.findings();
    assert_eq!(findings.len(), 1, "{findings:?}");
    assert_eq!(findings[0].event_count, 90);
    assert!(findings[0].last_at >= START + 80 * MINUTE);
}

#[test]
fn a_later_burst_is_another_finding() {
    let server = Server::new();
    server.events(&BURST);
    server.at(3);
    server.events(&[
        ("4", "failure", 60),
        ("5", "failure", 61),
        ("6", "failure", 62),
    ]);
    assert_eq!(server.at(62), 1);
    assert_eq!(server.findings().len(), 2);
}

#[test]
fn an_earlier_event_that_arrives_late_joins_the_finding() {
    let server = Server::new();
    server.events(&BURST);
    server.at(3);
    server.events(&[("0", "failure", -1)]);
    assert_eq!(server.at(4), 0);
    assert_eq!(server.findings()[0].events, ["0", "1", "2", "3"]);
}

#[test]
fn events_that_arrive_hours_late_are_still_found() {
    let server = Server::new();
    server.events(&[("x", "failure", 600)]);
    server.at(600);
    server.events(&BURST);
    assert_eq!(server.at(601), 1);
}

#[test]
fn findings_that_a_late_event_connects_become_one() {
    let server = Server::new();
    server.events(&BURST);
    server.events(&[
        ("7", "failure", 9),
        ("8", "failure", 10),
        ("9", "failure", 11),
    ]);
    assert_eq!(server.at(11), 2);
    server.events(&[("5", "failure", 5)]);
    assert_eq!(server.at(12), 0);
    let findings = server.findings();
    assert_eq!(findings[0].event_count, 7);
    assert_eq!(findings[0].merged_into, None);
    assert!(findings[0].last_at >= START + 11 * MINUTE);
    assert_eq!(findings[1].merged_into, Some(findings[0].number));
    assert_eq!(findings[1].event_count, 0);

    // What continues the second one continues the first one now.
    server.events(&[("a", "failure", 12)]);
    assert_eq!(server.at(13), 0);
    assert_eq!(server.findings()[0].event_count, 8);
}

#[test]
fn absence_is_a_candidate_until_it_is_decided() {
    let server = Server::new();
    server.events(&[("stop", "stopped", 0)]);
    assert_eq!(server.at(5), 0);
    let status = server.correlation.status();
    assert_eq!(status.candidates.len(), 1);
    assert_eq!(status.candidates[0].until, START + 10 * MINUTE);
    // Decided at the tenth minute, but an event may still arrive for one more.
    assert_eq!(server.at(10), 0);
    assert_eq!(server.at(11), 1);
    assert!(server.correlation.status().candidates.is_empty());
}

#[test]
fn a_start_that_arrives_in_time_prevents_the_finding() {
    let server = Server::new();
    server.events(&[("stop", "stopped", 0)]);
    server.at(10);
    server.events(&[("start", "started", 9)]);
    assert_eq!(server.at(11), 0);
    assert_eq!(server.at(60), 0);
}

#[test]
fn a_decision_that_was_due_while_the_server_was_off_is_made_up_for() {
    let server = Server::new();
    server.events(&[("stop", "stopped", 0)]);
    server.at(1);
    let server = server.restart();
    assert_eq!(server.at(3 * 24 * 60), 1);
}

#[test]
fn a_long_burst_that_arrived_at_once_is_not_found_again() {
    let server = Server::new();
    let ids: Vec<String> = (0..300).map(|minute| minute.to_string()).collect();
    let events = (0..).zip(&ids).map(|(at, id)| (&id[..], "failure", at));
    server.events(&events.collect::<Vec<_>>());
    assert_eq!(server.at(300), 1);
    assert_eq!(server.at(301), 0);
    server.events(&[("next", "failure", 301)]);
    assert_eq!(server.at(302), 0);
    assert_eq!(server.findings().len(), 1);
}

#[test]
fn results_of_one_entity_close_in_time_are_one_incident() {
    let server = Server::new();
    server.events(&BURST);
    server.events(&[("stop", "stopped", 4)]);
    assert_eq!(server.at(20), 2);
    let [one] = &server.incidents()[..] else {
        panic!("{:?}", server.incidents());
    };
    assert_eq!(one.rules.len(), 2);
    assert_eq!(one.event_count, 4);
    assert_eq!(one.state, State::Waiting);
    assert_eq!(one.severity, Severity::Low);
    assert_eq!(one.entity, "host:a");
    assert_eq!((one.first_at, one.last_at), (START, START + 4 * MINUTE));
    assert_eq!(one.opened_at, START + 20 * MINUTE);

    // The same rule, more than an hour later.
    server.events(&[
        ("7", "failure", 90),
        ("8", "failure", 91),
        ("9", "failure", 92),
    ]);
    assert_eq!(server.at(94), 1);
    let two = &server.incidents()[1];
    assert_eq!((two.event_count, two.previous), (3, None));
    server.at(95);
    assert_eq!(server.restart().incidents().len(), 2);
}

#[test]
fn results_with_the_same_events_are_one_incident_whatever_they_name() {
    let server = Server::new();
    server.events(&BURST);
    assert_eq!(server.at(3), 1);
    server.events(&[("login", "login", 4)]);
    assert_eq!(server.at(5), 1);
    let entities: Vec<_> = server
        .findings()
        .into_iter()
        .map(|one| one.entity)
        .collect();
    assert_eq!(entities, ["host:a", "user:u"]);
    let [one] = &server.incidents()[..] else {
        panic!("{:?}", server.incidents());
    };
    assert_eq!((one.entity.as_str(), one.event_count), ("host:a", 4));
    assert_eq!(one.rules, ["burst", "entered"]);
    // Events that both rules name count once.
    let kinds = one
        .kinds
        .iter()
        .map(|(kind, count)| (kind.as_str(), *count));
    assert_eq!(kinds.collect::<Vec<_>>(), [("failure", 3), ("login", 1)]);
    let targets = one.targets.iter().map(|(field, named)| {
        assert_eq!(named.count, 1);
        (field.as_str(), named.values[0].as_str())
    });
    assert_eq!(targets.collect::<Vec<_>>(), [("host", "a"), ("user", "u")]);
}

#[test]
fn a_result_with_events_of_a_resolved_incident_names_it() {
    let server = Server::new();
    server.events(&BURST);
    server.at(3);
    server.resolve(1, 3);
    server.events(&[("login", "login", 4)]);
    assert_eq!(server.at(5), 1);
    let two = &server.incidents()[1];
    assert_eq!((two.entity.as_str(), two.previous), ("user:u", Some(1)));
    assert_eq!((two.state, two.event_count), (State::Waiting, 4));
}

#[test]
fn an_open_incident_without_a_new_event_can_be_left_out() {
    let server = Server::new();
    server.events(&BURST);
    server.at(3);
    let last = server.incidents()[0].last_at;
    let active = |since| {
        let wanted = IncidentFilter {
            active_since: Some(since),
            ..IncidentFilter::default()
        };
        let store = server.store.lock().unwrap();
        let listed = store.incidents(Page::After(0, 100), &wanted).unwrap();
        (listed.len(), store.incident_groups(&wanted).unwrap().len())
    };
    assert_eq!((active(last), active(last + 1)), ((1, 1), (0, 0)));
    // It is for the open ones alone.
    server.resolve(1, 4);
    assert_eq!(active(last + 1), (1, 1));
}

#[test]
fn what_happens_after_the_end_is_a_new_incident() {
    let server = Server::new();
    server.events(&BURST);
    server.at(3);
    let resolved = server.resolve(1, 4);
    assert_eq!(resolved.state_since, START + 4 * MINUTE);
    let since = |minute| {
        let wanted = IncidentFilter {
            resolved_since: Some(START + minute * MINUTE),
            ..IncidentFilter::default()
        };
        let store = server.store.lock().unwrap();
        let listed = store.incidents(Page::After(0, 100), &wanted).unwrap();
        (listed.len(), store.incident_groups(&wanted).unwrap().len())
    };
    assert_eq!((since(4), since(5)), ((1, 1), (0, 0)));

    // Both belong to the finding of the first incident.
    server.events(&[("late", "failure", 3), ("after", "failure", 5)]);
    assert_eq!(server.at(7), 0);
    let incidents = server.incidents();
    assert_eq!(incidents.len(), 2);
    assert_eq!(incidents[0].event_count, 4);
    assert_eq!(incidents[0].state, State::Resolved);
    assert_eq!(incidents[1].event_count, 1);
    assert_eq!(incidents[1].state, State::Waiting);
    assert_eq!(incidents[1].previous, Some(1));

    // The open one takes what follows.
    server.events(&[("next", "failure", 6)]);
    server.at(8);
    assert_eq!(server.incidents()[1].event_count, 2);
    server.resolve(2, 9);
    server.events(&[
        ("a", "failure", 90),
        ("b", "failure", 91),
        ("c", "failure", 92),
    ]);
    assert_eq!(server.at(94), 1);
    assert_eq!(server.incidents()[2].previous, Some(2));
}

#[test]
fn a_change_is_recorded_and_needs_the_state_it_starts_from() {
    let server = Server::new();
    server.events(&BURST);
    server.at(3);
    let resolved = server.resolve(1, 4);
    let mut store = server.store.lock().unwrap();
    let mut step = |number, from, to, verdict, minute: Millis| {
        let (step, now) = (Step { from, to, verdict }, START + minute * MINUTE);
        store
            .step(number, step, &Actor::Person.into(), now)
            .unwrap()
    };
    let verdict = Some(Verdict::FalsePositive);
    assert_eq!(
        step(1, State::Waiting, State::Running, None, 5),
        Stepped::Elsewhere
    );
    assert_eq!(
        step(9, State::Waiting, State::Running, None, 5),
        Stepped::Unknown
    );
    let Stepped::Done(corrected) = step(1, State::Resolved, State::Resolved, verdict, 6) else {
        panic!("not changed");
    };
    assert_eq!(corrected.verdict, verdict);
    assert_eq!(corrected.state_since, resolved.state_since);
    // The same again is no change.
    step(1, State::Resolved, State::Resolved, verdict, 7);

    let changes = store.incident_changes(1, 100).unwrap();
    let changes: Vec<_> = changes
        .iter()
        .map(|one| ((one.at - START) / MINUTE, one.actor, one.state, one.verdict))
        .collect();
    assert_eq!(
        changes,
        [
            (3, Actor::Rule, State::Waiting, None),
            (
                4,
                Actor::Person,
                State::Resolved,
                Some(Verdict::TruePositive)
            ),
            (6, Actor::Person, State::Resolved, verdict),
        ]
    );
}
