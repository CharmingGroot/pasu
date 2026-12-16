use pasu_events::Event;
use pasu_journal::{Journal, Submit};

fn sample() -> Event {
    Event::decode(
        r#"{"version":1,"source":"audit","id":"one","evidence":"ref:1",
    "occurred":{"clock":"unix","ns":1,"precision_ns":1},
    "collected":{"clock":"unix","ns":2,"precision_ns":1},
    "quality":"observed","kind":"decision","verdict":"deny"}"#,
    )
    .unwrap()
}

#[test]
fn worker_drains_fifo_and_reports_conflicts() {
    let j = Journal::open(":memory:", 4).unwrap();
    let w = j.worker(4).unwrap();
    let mut e = sample();
    assert_eq!(w.submit(e.clone()), Submit::Queued);
    assert_eq!(w.submit(e.clone()), Submit::Queued);
    e.evidence = "other".into();
    assert_eq!(w.submit(e), Submit::Queued);
    let (mut j, stats) = w.finish().unwrap();
    assert_eq!((stats.stored, stats.duplicates, stats.failed), (1, 1, 1));
    assert!(stats.coverage_unknown());
    assert_eq!(j.replay(1).unwrap().records.len(), 1);
}

#[test]
fn writer_contention_yields_nonblocking_backpressure_and_loss_counts() {
    let d = tempfile::tempdir().unwrap();
    let path = d.path().join("journal.db");
    let j = Journal::open(&path, 5).unwrap();
    let db = sqlite::Connection::open(&path).unwrap();
    db.execute("BEGIN IMMEDIATE").unwrap();
    let w = j.worker(1).unwrap();
    let dropped = (0..100)
        .filter(|_| w.submit(sample()) == Submit::Full)
        .count();
    assert!(dropped > 0);
    let (mut j, stats) = w.finish().unwrap();
    assert_eq!(stats.dropped, dropped as u64);
    assert_eq!(stats.failed + stats.dropped, 100);
    assert!(stats.coverage_unknown());
    db.execute("ROLLBACK").unwrap();
    assert!(j.replay(5).unwrap().records.is_empty());
}
