//! Evaluations over a store: what one finding is, over time and restarts.

use std::sync::Mutex;

use pasu_server::correlate::Correlation;
use pasu_server::detect::Detector;
use pasu_server::event::{Class, Event, Millis, Outcome, Raw, Severity, Subject};
use pasu_server::store::{Finding, Page, Store};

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
        subject: Subject {
            host: Some("a".into()),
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
