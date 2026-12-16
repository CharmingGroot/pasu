use pasu_events::{Event, Kind, Quality};
use pasu_journal::*;
use tempfile::tempdir;

fn event(id: &str) -> Event {
    let mut e = Event::decode(
        r#"{"version":1,"source":"audit","id":"one","evidence":"ref:1",
      "occurred":{"clock":"unix","ns":1,"precision_ns":1},
      "collected":{"clock":"unix","ns":2,"precision_ns":1},
      "quality":"observed","kind":"decision","verdict":"deny"}"#,
    )
    .unwrap();
    e.id = id.to_owned();
    e
}

#[test]
fn durable_source_identity_and_cursor() {
    let d = tempdir().unwrap();
    let path = d.path().join("log.db");
    let mut j = Journal::open(&path, 3).unwrap();
    let mut e = event("1");
    assert_eq!(j.append(&e).unwrap(), Write::Stored(1));
    assert_eq!(j.append(&e).unwrap(), Write::Duplicate(1));
    e.evidence = "other".into();
    assert!(matches!(j.append(&e), Err(Error::Conflict)));
    e.source = "another".into();
    assert_eq!(j.append(&e).unwrap(), Write::Stored(2));
    j.ack(1).unwrap();
    drop(j);
    let mut reopened = Journal::open(&path, 3).unwrap();
    assert_eq!(reopened.cursor().unwrap(), 1);
    assert_eq!(reopened.replay(1).unwrap().records, vec![(2, e.into())]);
    assert!(reopened.ack(0).is_err());
    assert!(reopened.ack(99).is_err());
}

#[test]
fn retention_exposes_missing_rows_and_survives_restart() {
    let d = tempdir().unwrap();
    let path = d.path().join("log.db");
    let mut j = Journal::open(&path, 3).unwrap();
    for id in ["1", "2", "3"] {
        j.append(&event(id)).unwrap();
    }
    drop(j);
    let mut j = Journal::open(&path, 2).unwrap();
    let page = j.replay(1).unwrap();
    assert_eq!(page.missing, 1);
    assert_eq!(page.records, vec![(2, event("2").into())]);
    j.ack(2).unwrap();
    let mut gap = event("4");
    gap.kind = Kind::Gap;
    gap.quality = Quality::Unknown;
    gap.verdict = None;
    j.append(&gap).unwrap();
    let page = j.replay(2).unwrap();
    assert_eq!(page.missing, 0);
    assert_eq!(page.records, vec![(3, event("3").into()), (4, gap.into())]);
    assert!(j.replay(0).is_err());
}

#[test]
fn lock_and_invalid_path_are_observable_without_mutating_decisions() {
    let d = tempdir().unwrap();
    let path = d.path().join("log.db");
    assert!(Journal::open(d.path(), 2).is_err());
    let mut j = Journal::open(&path, 2).unwrap();
    let writer = sqlite::Connection::open(&path).unwrap();
    writer.execute("BEGIN IMMEDIATE").unwrap();
    let e = event("denial");
    assert!(matches!(j.append(&e), Err(Error::Storage(_))));
    writer.execute("ROLLBACK").unwrap();
    assert!(j.replay(1).unwrap().records.is_empty());
    assert_eq!(e.verdict, Some(pasu_events::Verdict::Deny));
    assert_eq!(j.append(&e).unwrap(), Write::Stored(1));
}

#[test]
fn read_only_storage_rejects_writes_and_preserves_cursor() {
    let d = tempdir().unwrap();
    let path = d.path().join("log.db");
    let mut j = Journal::open(&path, 3).unwrap();
    j.append(&event("kept")).unwrap();
    drop(j);
    let uri = format!("file:{}?mode=ro", path.display());
    assert!(matches!(Journal::open(uri, 3), Err(Error::Storage(_))));
    let mut j = Journal::open(&path, 3).unwrap();
    assert_eq!(j.cursor().unwrap(), 0);
    assert_eq!(
        j.replay(1).unwrap().records,
        vec![(1, event("kept").into())]
    );
}

#[test]
fn unrelated_database_is_preserved() {
    let d = tempdir().unwrap();
    let path = d.path().join("log.db");
    let db = sqlite::Connection::open(&path).unwrap();
    db.execute("CREATE TABLE unrelated(value TEXT)").unwrap();
    assert!(matches!(Journal::open(&path, 2), Err(Error::Schema)));
    assert!(db.prepare("SELECT value FROM unrelated").is_ok());
}

#[test]
fn bundled_sqlite_includes_the_security_fix() {
    assert!(sqlite::version() >= 3_054_000);
}

#[test]
fn invalid_text_cannot_replay_as_a_valid_prefix_or_advance_the_cursor() {
    let d = tempdir().unwrap();
    let path = d.path().join("log.db");
    let mut journal = Journal::open(&path, 3).unwrap();
    journal.append(&event("1")).unwrap();
    let db = sqlite::open(&path).unwrap();
    db.execute("UPDATE events SET body=body || char(0) || 'invalid'")
        .unwrap();
    assert!(journal.replay(1).is_err());
    assert_eq!(journal.cursor().unwrap(), 0);
    db.execute("UPDATE events SET body=CAST(x'ff' AS TEXT)")
        .unwrap();
    assert!(matches!(journal.replay(1), Err(Error::Encoding)));
    assert_eq!(journal.cursor().unwrap(), 0);
}

#[test]
fn the_cursor_never_moves_backwards() {
    let mut j = Journal::open(":memory:", 3).unwrap();
    for id in ["1", "2"] {
        j.append(&event(id)).unwrap();
    }
    j.ack(2).unwrap();
    assert!(matches!(j.ack(1), Err(Error::InvalidCursor)));
    assert_eq!(j.cursor().unwrap(), 2);
    assert!(j.replay(1).unwrap().records.is_empty());
}

#[test]
fn appending_past_the_limit_evicts_the_oldest_and_reports_them_missing() {
    let mut j = Journal::open(":memory:", 2).unwrap();
    for id in ["1", "2", "3"] {
        j.append(&event(id)).unwrap();
    }
    let page = j.replay(3).unwrap();
    assert_eq!(page.missing, 1);
    assert_eq!(
        page.records,
        vec![(2, event("2").into()), (3, event("3").into())]
    );
}

/// Two runs on one boot each lose records at their first sequence number.
/// `pasu-observe` gives the gaps these identifiers.
#[test]
fn gaps_of_two_runs_are_both_replayed_and_a_resend_is_a_duplicate() {
    let gap = |id: &str, lost: u32| {
        let mut e = event(id);
        e.version = 2;
        e.source = "pasu.ebpf".into();
        e.kind = Kind::Gap;
        e.quality = Quality::Unknown;
        e.verdict = None;
        e.evidence = format!("lost:{lost}");
        e
    };
    let (first, second) = (gap("boot-7:gap:100:1", 3), gap("boot-7:gap:200:1", 5));
    let d = tempdir().unwrap();
    let mut j = Journal::open(d.path().join("log.db"), 10).unwrap();
    assert_eq!(j.append(&first).unwrap(), Write::Stored(1));
    assert_eq!(j.append(&second).unwrap(), Write::Stored(2));
    assert_eq!(j.append(&first).unwrap(), Write::Duplicate(1));
    // A different gap under a stored identifier is refused, not merged.
    assert!(matches!(
        j.append(&gap("boot-7:gap:100:1", 4)),
        Err(Error::Conflict)
    ));
    assert_eq!(
        j.replay(10).unwrap().records,
        vec![(1, first.into()), (2, second.into())]
    );
}

#[test]
fn a_reader_pages_by_sequence_and_leaves_the_file_and_cursor_alone() {
    let d = tempdir().unwrap();
    let path = d.path().join("log.db");
    assert!(Reader::open(&path).is_err(), "a reader creates nothing");
    assert!(!path.exists());

    let mut j = Journal::open(&path, 3).unwrap();
    for id in ["1", "2", "3", "4", "5"] {
        j.append(&event(id)).unwrap();
    }
    j.ack(4).unwrap();
    let before = std::fs::read(&path).unwrap();

    // The first two records were evicted. The cursor at 4 is not consulted.
    let reader = Reader::open(&path).unwrap();
    let first = reader.page(0, 2).unwrap();
    assert_eq!(first.missing, 2);
    assert_eq!(
        first.records,
        vec![(3, event("3").into()), (4, event("4").into())]
    );
    let rest = reader.page(4, 2).unwrap();
    assert_eq!((rest.missing, rest.records.len()), (0, 1));
    assert!(reader.page(5, 2).unwrap().records.is_empty());
    assert!(matches!(reader.page(0, 0), Err(Error::InvalidLimit)));

    // The writer keeps working while a reader is open.
    assert_eq!(j.cursor().unwrap(), 4);
    drop(reader);
    assert_eq!(std::fs::read(&path).unwrap(), before);
    j.append(&event("6")).unwrap();
    assert_eq!(j.cursor().unwrap(), 4);
}
