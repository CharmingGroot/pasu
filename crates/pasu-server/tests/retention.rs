//! Old records go, and what a finding or a rule needs stays.

use std::sync::{Arc, Mutex};

use pasu_server::bus::{lock, Bus, PublishError};
use pasu_server::detect::Match;
use pasu_server::event::{Class, Event, Millis, Outcome, Raw, Severity, Subject};
use pasu_server::retain::{Disk, Level, Retention, DAY};
use pasu_server::store::{Change, Filter, Page, Store};

const NOW: Millis = 1_800_000_000_000;
const GIB: u64 = 1024 * 1024 * 1024;
const LARGE: Disk = Disk {
    free: 100 * GIB,
    total: 500 * GIB,
};
const FULL: Disk = Disk {
    free: GIB / 2,
    total: 500 * GIB,
};

struct Server {
    store: Arc<Mutex<Store>>,
    bus: Bus,
    retention: Retention,
    _dir: tempfile::TempDir,
}

fn event(raw: &Raw) -> Outcome {
    Outcome::Event(Box::new(Event {
        id: raw.id.clone(),
        connector: raw.connector.clone(),
        connector_version: "1".into(),
        occurred_at: raw.received_at,
        has_own_time: true,
        received_at: raw.received_at,
        subject: Subject {
            host: Some("web-01".into()),
            ..Subject::default()
        },
        severity: Severity::High,
        source_severity: None,
        values: std::collections::BTreeMap::new(),
        class: Some(Class {
            kind: "login".into(),
            rule: "r".into(),
            techniques: Vec::new(),
        }),
        unread_fields: Vec::new(),
    }))
}

fn raw(id: &str, received_at: Millis) -> Raw {
    Raw {
        id: id.into(),
        connector: "c".into(),
        received_at,
        body: "{}".into(),
    }
}

impl Server {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(Mutex::new(Store::open(&dir.path().join("db")).unwrap()));
        let bus = Bus::new(Arc::clone(&store), 10_000);
        let retention = Retention::new(Arc::clone(&store), Arc::clone(bus.space()), 90 * DAY);
        Self {
            store,
            bus,
            retention,
            _dir: dir,
        }
    }

    /// Stores records by their age in days, and normalizes them.
    fn receive(&self, records: &[(&str, i64)]) {
        let raws: Vec<_> = records
            .iter()
            .map(|(id, days)| raw(id, NOW - days * DAY))
            .collect();
        self.bus.publish(&raws).unwrap();
        self.normalize();
    }

    fn normalize(&self) {
        let waiting = self.bus.read(10_000).unwrap();
        let outcomes: Vec<_> = waiting
            .iter()
            .map(|(seq, raw)| (*seq, event(raw)))
            .collect();
        self.bus.finish(&outcomes).unwrap();
    }

    /// Ends an evaluation that found something in some events.
    fn evaluate(&self, found: &[&str]) {
        let mut store = lock(&self.store);
        let seq = store.last_event().unwrap();
        let changes = (!found.is_empty()).then(|| Change {
            matches: vec![Match {
                id: "m".into(),
                rule: "r".into(),
                rule_version: 1,
                kind: "k".into(),
                entity: "web-01".into(),
                at: NOW,
                events: found.iter().map(ToString::to_string).collect(),
            }],
            last_at: NOW,
            ..Change::default()
        });
        let changes: Vec<_> = changes.into_iter().collect();
        store.save_findings(&changes, NOW, seq, NOW).unwrap();
    }

    fn clean(&mut self, disk: Disk) -> usize {
        let mut removed = 0;
        loop {
            let swept = self.retention.step(Some(disk), DAY, NOW).unwrap();
            removed += swept.removed;
            if swept.is_last {
                return removed;
            }
        }
    }

    fn ids(&self) -> Vec<String> {
        let events = lock(&self.store)
            .events(Page::After(0, 10_000), &Filter::default())
            .unwrap();
        events.into_iter().map(|(_, event)| event.id).collect()
    }

    /// Cause and number of records.
    fn losses(&self) -> Vec<(String, i64)> {
        let losses = lock(&self.store).losses().unwrap();
        losses
            .into_iter()
            .map(|one| (one.cause, one.records))
            .collect()
    }
}

#[test]
fn old_events_go_and_those_of_an_incident_stay() {
    let mut server = Server::new();
    server.receive(&[("a", 200), ("b", 200), ("c", 91), ("d", 89), ("e", 0)]);
    server.evaluate(&["b"]);
    assert_eq!(server.clean(LARGE), 2);
    assert_eq!(server.ids(), ["b", "d", "e"]);
    assert_eq!(server.losses(), [("age".to_owned(), 2)]);
    let store = lock(&server.store);
    assert_eq!(store.finding_events(1, 10).unwrap().len(), 1);
    assert_eq!(store.counts("normalize").unwrap().received, 3);
    drop(store);
    assert_eq!(server.clean(LARGE), 0);
}

#[test]
fn what_is_not_evaluated_yet_stays() {
    let mut server = Server::new();
    server.receive(&[("a", 200)]);
    assert_eq!(server.clean(LARGE), 0, "no evaluation yet");
    server.evaluate(&[]);
    server.receive(&[("b", 200)]);
    server.bus.publish(&[raw("c", NOW - 200 * DAY)]).unwrap();
    assert_eq!(server.clean(LARGE), 1);
    assert_eq!(server.ids(), ["b"]);
    server.normalize();
    assert_eq!(server.clean(LARGE), 0);
    server.evaluate(&[]);
    assert_eq!(server.clean(LARGE), 2);
}

#[test]
fn records_go_on_after_all_were_removed() {
    let mut server = Server::new();
    let many: Vec<String> = (0..1_234).map(|one| format!("r{one}")).collect();
    let many: Vec<_> = many.iter().map(|id| (id.as_str(), 100)).collect();
    server.receive(&many);
    server.evaluate(&[]);
    assert_eq!(server.clean(LARGE), 1_234);
    let counts = lock(&server.store).counts("normalize").unwrap();
    assert_eq!((counts.received, counts.pending), (0, 0));
    assert!(lock(&server.store).size().unwrap().reusable_bytes > 0);
    server.receive(&[("new", 0)]);
    assert_eq!(server.ids(), ["new"]);
    server.evaluate(&["new"]);
    assert_eq!(server.clean(LARGE), 0);
    let compacted = |server: &Server| {
        let mut store = lock(&server.store);
        store.compact().unwrap();
        store.size().unwrap().reusable_bytes
    };
    assert_eq!(compacted(&server), 0);
    assert_eq!(server.ids(), ["new"]);
}

#[test]
fn a_full_disk_refuses_records_until_there_is_room() {
    let mut server = Server::new();
    server.receive(&[("a", 2)]);
    server.evaluate(&[]);
    server.clean(FULL);
    assert_eq!(server.bus.space().room().level, Level::Refusing);
    // Other files fill the disk: a small database gives nothing back.
    assert_eq!(server.ids(), ["a"]);
    let records = [raw("b", NOW), raw("c", NOW)];
    assert!(matches!(
        server.bus.publish(&records),
        Err(PublishError::NoRoom)
    ));
    server.clean(LARGE);
    assert_eq!(server.losses(), [("refused".to_owned(), 2)]);
    assert_eq!(server.bus.publish(&records).unwrap().stored, 2);
}

#[test]
fn a_database_that_fills_the_disk_gives_up_its_oldest_records() {
    let mut server = Server::new();
    let many: Vec<String> = (0..4_000).map(|one| format!("r{one}")).collect();
    let many: Vec<_> = many.iter().map(|id| (id.as_str(), 5)).collect();
    server.receive(&many);
    server.receive(&[("late", 2), ("new", 0)]);
    server.evaluate(&["r0"]);
    let bytes = lock(&server.store).size().unwrap().bytes;
    // A tenth of the disk is a little more than what is free.
    let disk = Disk {
        free: bytes / 10,
        total: bytes * 2,
    };
    let removed = server.clean(disk);
    assert!((500..4_000).contains(&removed), "{removed}");
    let ids = server.ids();
    assert_eq!(ids[0], "r0", "a finding has it");
    assert!(!ids.contains(&"r1".to_owned()));
    assert!(ids.contains(&"r3999".to_owned()));
    assert!(ids.ends_with(&["late".to_owned(), "new".to_owned()]));
    let removed = i64::try_from(removed).unwrap();
    assert_eq!(server.losses(), [("space".to_owned(), removed)]);
}
