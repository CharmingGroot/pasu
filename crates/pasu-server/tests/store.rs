//! Durability, deduplication and backup of the store and the bus.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::{Arc, Mutex};

use pasu_server::bus::{Bus, PublishError};
use pasu_server::event::{Class, Event, Outcome, Raw, Severity, Subject};
use pasu_server::store::{
    restore, verify, Appended, Bars, Error, Filter, Flow, Page, Reader, Store, TALLY_PERIOD,
};

fn raw(id: &str, body: &str) -> Raw {
    Raw {
        id: id.into(),
        connector: "c".into(),
        received_at: 10,
        body: body.into(),
    }
}

fn bars(since: i64) -> Bars {
    Bars {
        since,
        width: TALLY_PERIOD,
        count: 3,
    }
}

fn event(id: &str, kind: Option<&str>, occurred_at: i64) -> Outcome {
    Outcome::Event(Box::new(Event {
        id: id.into(),
        connector: "c".into(),
        connector_version: "1".into(),
        received_at: 10,
        occurred_at,
        has_own_time: true,
        severity: Severity::Low,
        source_severity: None,
        class: kind.map(|kind| Class {
            kind: kind.into(),
            rule: "r".into(),
            techniques: Vec::new(),
        }),
        subject: Subject::default(),
        values: BTreeMap::new(),
        unread_fields: Vec::new(),
    }))
}

fn open(path: &Path) -> Store {
    Store::open(path).unwrap()
}

fn bus(path: &Path, max_pending: u32) -> Bus {
    Bus::new(Arc::new(Mutex::new(open(path))), max_pending)
}

#[test]
fn a_redelivery_is_stored_once_and_a_changed_one_is_a_conflict() {
    let dir = tempfile::tempdir().unwrap();
    let mut store = open(&dir.path().join("db"));
    let first = store.append(&[raw("1", "a"), raw("2", "b")]).unwrap();
    assert_eq!(first.stored, 2);
    let again = store
        .append(&[raw("1", "a"), raw("2", "changed"), raw("3", "c")])
        .unwrap();
    assert_eq!(
        again,
        Appended {
            stored: 1,
            duplicates: 1,
            conflicts: 1
        }
    );
    let bodies: Vec<_> = store
        .read_after(0, 9)
        .unwrap()
        .into_iter()
        .map(|(_, raw)| raw.body)
        .collect();
    assert_eq!(bodies, ["a", "b", "c"]);
}

#[test]
fn records_are_delivered_again_until_they_are_finished() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("db");
    let first = bus(&path, 9);
    first.publish(&[raw("1", "a"), raw("2", "b")]).unwrap();
    let read = first.read(1).unwrap();
    assert_eq!(read[0].1.id, "1");
    drop(first);

    let second = bus(&path, 9);
    assert_eq!(second.read(1).unwrap(), read);
    second
        .finish(&[(read[0].0, event("1", Some("k"), 5))])
        .unwrap();
    drop(second);

    let third = bus(&path, 9);
    assert_eq!(third.read(9).unwrap()[0].1.id, "2");
}

#[test]
fn a_failed_finish_stores_nothing_and_keeps_the_progress() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("db");
    let mut store = open(&path);
    store.append(&[raw("1", "a"), raw("2", "b")]).unwrap();
    // The second event has the id of the first.
    let outcomes = [(1, event("1", None, 5)), (2, event("1", None, 5))];
    assert!(store.finish("n", &outcomes).is_err());
    assert_eq!(store.progress("n").unwrap(), 0);
    assert!(store
        .events(Page::After(0, 9), &Filter::default())
        .unwrap()
        .is_empty());

    store.finish("n", &[(1, event("1", None, 5))]).unwrap();
    assert!(matches!(
        store.finish("n", &[(1, event("1", None, 5))]),
        Err(Error::Progress)
    ));
}

#[test]
fn a_full_bus_refuses_and_accepts_again_after_progress() {
    let dir = tempfile::tempdir().unwrap();
    let bus = bus(&dir.path().join("db"), 2);
    bus.publish(&[raw("1", "a"), raw("2", "b")]).unwrap();
    assert!(matches!(
        bus.publish(&[raw("3", "c")]),
        Err(PublishError::Full)
    ));
    let read = bus.read(1).unwrap();
    bus.finish(&[(read[0].0, Outcome::Quarantined { reason: "x".into() })])
        .unwrap();
    assert_eq!(bus.publish(&[raw("3", "c")]).unwrap().stored, 1);
}

#[test]
fn a_window_has_the_given_kinds_and_is_never_cut() {
    let dir = tempfile::tempdir().unwrap();
    let mut store = open(&dir.path().join("db"));
    let ids = ["1", "2", "3", "4"];
    store.append(&ids.map(|id| raw(id, id))).unwrap();
    store
        .finish(
            "n",
            &[
                (1, event("1", Some("a"), 30)),
                (2, event("2", Some("b"), 30)),
                (3, event("3", None, 30)),
                (4, event("4", Some("a"), 20)),
            ],
        )
        .unwrap();
    let ids = |since, limit| {
        store
            .window(&["a".into()], since, limit)
            .unwrap()
            .map(|events| events.into_iter().map(|event| event.id).collect::<Vec<_>>())
    };
    assert_eq!(ids(0, 2), Some(vec!["4".into(), "1".into()]));
    assert_eq!(ids(21, 2), Some(vec!["1".into()]));
    assert_eq!(ids(0, 1), None);
    assert_eq!(store.counts("n").unwrap().unclassified, 1);
}

#[test]
fn one_process_owns_the_file() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("db");
    let first = open(&path);
    assert!(matches!(Store::open(&path), Err(Error::InUse)));
    drop(first);
    open(&path);
}

#[test]
fn a_backup_taken_in_use_restores_and_overwrites_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let file = |name: &str| dir.path().join(name);
    let copy = |to: &str| Reader::open(&file("db")).unwrap().copy(&file(to), 20);
    let mut store = open(&file("db"));
    store.append(&[raw("1", "a")]).unwrap();
    copy("copy").unwrap();
    store.append(&[raw("2", "b")]).unwrap();
    assert!(copy("copy").is_err());
    assert!(matches!(
        restore(&file("copy"), &file("db"), 30),
        Err(Error::InUse)
    ));
    assert_eq!(store.read_after(0, 9).unwrap().len(), 2);

    let done = restore(&file("copy"), &file("new"), 30).unwrap();
    assert_eq!((done.backup_at, done.replaced), (20, None));
    assert_eq!(open(&file("new")).read_after(0, 9).unwrap().len(), 1);
    let mut names: Vec<_> = std::fs::read_dir(dir.path())
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .filter(|name| !name.starts_with("db"))
        .collect();
    names.sort_unstable();
    assert_eq!(names, ["copy", "new", "new.lock"]);
}

#[test]
fn a_restored_backup_does_not_take_the_journal_of_the_one_before() {
    let dir = tempfile::tempdir().unwrap();
    let file = |name: &str| dir.path().join(name);
    let mut store = open(&file("live"));
    store.append(&[raw("1", "a")]).unwrap();
    let reader = Reader::open(&file("live")).unwrap();
    reader.copy(&file("copy"), 20).unwrap();
    drop(reader);
    store.append(&[raw("2", "b"), raw("3", "c")]).unwrap();
    // As a server that was killed leaves it: the last records are in the
    // journal only.
    for end in ["", "-wal"] {
        std::fs::copy(file(&format!("live{end}")), file(&format!("db{end}"))).unwrap();
    }
    assert!(std::fs::metadata(file("db-wal")).unwrap().len() > 0);

    let done = restore(&file("copy"), &file("db"), 30).unwrap();
    assert_eq!(open(&file("db")).read_after(0, 9).unwrap().len(), 1);
    let old = done.replaced.unwrap();
    assert_eq!(open(&old).read_after(0, 9).unwrap().len(), 3);
}

#[test]
fn a_database_that_is_no_backup_is_restored_up_to_its_last_record() {
    let dir = tempfile::tempdir().unwrap();
    let file = |name: &str| dir.path().join(name);
    open(&file("db")).append(&[raw("1", "a")]).unwrap();
    let done = restore(&file("db"), &file("new"), 30).unwrap();
    assert_eq!(done.backup_at, 10);
    let gap = open(&file("new")).settle_restored(40).unwrap().unwrap();
    assert_eq!((gap.backup_at, gap.restored_at), (10, 40));
    assert_eq!(open(&file("db")).settle_restored(40).unwrap(), None);
}

#[test]
fn a_foreign_or_damaged_file_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let file = |name: &str| dir.path().join(name);
    sqlite::open(file("other"))
        .unwrap()
        .execute("CREATE TABLE t(x)")
        .unwrap();
    assert!(matches!(Store::open(&file("other")), Err(Error::NotAStore)));

    std::fs::write(file("empty"), "").unwrap();
    assert!(matches!(verify(&file("empty")), Err(Error::NotAStore)));

    let mut store = open(&file("db"));
    for id in 0..200 {
        store
            .append(&[raw(&id.to_string(), &"x".repeat(200))])
            .unwrap();
    }
    Reader::open(&file("db"))
        .unwrap()
        .copy(&file("copy"), 20)
        .unwrap();
    let mut bytes = std::fs::read(file("copy")).unwrap();
    let middle = bytes.len() / 2;
    bytes[middle..middle + 4096].fill(0xff);
    std::fs::write(file("bad"), bytes).unwrap();
    assert!(restore(&file("bad"), &file("new"), 30).is_err());
    assert!(!file("new").exists());
}

#[cfg(unix)]
#[test]
fn files_are_readable_by_their_owner_only() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let mut store = open(&dir.path().join("db"));
    store.append(&[raw("1", "a")]).unwrap();
    Reader::open(&dir.path().join("db"))
        .unwrap()
        .copy(&dir.path().join("copy"), 20)
        .unwrap();
    for entry in std::fs::read_dir(dir.path()).unwrap() {
        let entry = entry.unwrap();
        let mode = entry.metadata().unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "{:?}", entry.file_name());
    }
}

#[test]
fn receipts_are_counted_by_period_connector_and_kind() {
    let dir = tempfile::tempdir().unwrap();
    let mut store = open(&dir.path().join("db"));
    let at = |id: &str, connector: &str, received_at| Raw {
        connector: connector.into(),
        received_at,
        ..raw(id, "x")
    };
    let records = [
        at("1", "a", TALLY_PERIOD - 1),
        at("2", "a", TALLY_PERIOD),
        at("3", "a", TALLY_PERIOD + 1),
        at("4", "a", TALLY_PERIOD + 2),
        at("5", "b", 2 * TALLY_PERIOD),
    ];
    store.append(&records).unwrap();
    let unread = Outcome::Quarantined { reason: "r".into() };
    // The time of the event has no effect, only its receipt has.
    let outcomes = [
        (1, event("1", Some("k"), 5)),
        (2, event("2", Some("k"), 5)),
        (3, event("3", None, 5)),
        (4, unread),
    ];
    store.finish("normalize", &outcomes).unwrap();
    store
        .finish("normalize", &[(5, event("5", Some("k"), 5))])
        .unwrap();

    let flow = |connector: &str, kind: Option<&str>, bars: [i64; 3]| Flow {
        connector: connector.into(),
        kind: kind.map(Into::into),
        events: bars.iter().sum(),
        bars: bars.into(),
    };
    let later = store.totals(bars(TALLY_PERIOD)).unwrap();
    let expected = [
        flow("a", None, [1, 0, 0]),
        flow("a", Some("k"), [1, 0, 0]),
        flow("b", Some("k"), [0, 1, 0]),
    ];
    assert_eq!(later.flows, expected);
    assert_eq!(later.quarantined, [("a".to_owned(), 1)].into());
    let all = store.totals(bars(0)).unwrap();
    assert_eq!(all.flows[1], flow("a", Some("k"), [1, 1, 0]));

    // A redelivery adds no event but shows that the connector works.
    store.append(&[at("1", "a", 9 * TALLY_PERIOD)]).unwrap();
    store.append(&[at("6", "a", 8 * TALLY_PERIOD)]).unwrap();
    let totals = store.totals(bars(0)).unwrap();
    assert_eq!(totals.flows, all.flows);
    assert_eq!(totals.last_received["a"], 9 * TALLY_PERIOD);
}

#[test]
fn a_list_is_read_from_either_end_and_narrowed() {
    let dir = tempfile::tempdir().unwrap();
    let mut store = open(&dir.path().join("db"));
    let of = |id: &str, connector: &str| Raw {
        connector: connector.into(),
        ..raw(id, "x")
    };
    store
        .append(&[of("1", "a"), of("2", "b"), of("3", "a"), of("4", "a")])
        .unwrap();
    let outcomes = [
        (1, event("1", Some("k"), 9)),
        (2, event("2", Some("k"), 8)),
        (3, event("3", None, 7)),
        (4, event("4", Some("k"), 6)),
    ];
    store.finish("normalize", &outcomes).unwrap();

    let list = |page, connector: Option<&str>, kind: Option<&str>| -> Vec<i64> {
        let filter = Filter {
            connector: connector.map(Into::into),
            kind: kind.map(Into::into),
            ..Filter::default()
        };
        let events = store.events(page, &filter).unwrap();
        events.into_iter().map(|(seq, _)| seq).collect()
    };
    assert_eq!(list(Page::After(1, 2), None, None), [2, 3]);
    assert_eq!(list(Page::Before(None, 2), None, None), [4, 3]);
    assert_eq!(list(Page::Before(Some(3), 2), None, None), [2, 1]);
    assert_eq!(list(Page::Before(None, 9), Some("a"), None), [4, 3, 1]);
    assert_eq!(list(Page::Before(None, 9), Some("a"), Some("k")), [4, 1]);
    assert_eq!(list(Page::After(0, 9), None, Some("")), [3]);
}

#[test]
#[ignore = "measures the time of the totals"]
fn time_of_the_totals() {
    const PAIRS: i64 = 200;
    const PERIODS: i64 = 7 * 24 * 12;
    let dir = tempfile::tempdir().unwrap();
    let mut store = open(&dir.path().join("db"));
    for period in 0..PERIODS {
        let id = |pair| format!("{period}-{pair}");
        let records: Vec<_> = (0..PAIRS)
            .map(|pair| Raw {
                connector: format!("c{}", pair % 20),
                received_at: period * TALLY_PERIOD,
                ..raw(&id(pair), "x")
            })
            .collect();
        store.append(&records).unwrap();
        let outcomes: Vec<_> = (0..PAIRS)
            .map(|pair| {
                let kind = format!("k{pair}");
                (period * PAIRS + pair + 1, event(&id(pair), Some(&kind), 5))
            })
            .collect();
        store.finish("normalize", &outcomes).unwrap();
    }
    for (name, periods) in [("hour", 12), ("day", 288), ("week", PERIODS)] {
        let mut times: Vec<_> = (0..21)
            .map(|_| {
                let started = std::time::Instant::now();
                store
                    .totals(Bars {
                        since: (PERIODS - periods) * TALLY_PERIOD,
                        width: TALLY_PERIOD * periods / 12,
                        count: 13,
                    })
                    .unwrap();
                started.elapsed()
            })
            .collect();
        times.sort();
        println!("{name}: median {:?}, longest {:?}", times[10], times[20]);
    }
}
