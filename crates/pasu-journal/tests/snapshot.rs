//! A chain check and the rows read with it describe the same file state.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use pasu_events::Event;
use pasu_journal::{Finding, Journal, Reader, Record};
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

fn journal(dir: &Path, count: u32, limit: u32) -> PathBuf {
    let path = dir.join("log.db");
    let mut j = Journal::open(&path, limit).unwrap();
    for n in 1..=count {
        j.append(&event(&n.to_string())).unwrap();
    }
    path
}

fn ids(records: &[(i64, Record)]) -> Vec<String> {
    records
        .iter()
        .map(|(_, record)| match record {
            Record::Observation(event) => event.id.clone(),
            Record::Legacy(_) => "legacy".into(),
        })
        .collect()
}

fn cursor(path: &Path) -> i64 {
    let db = sqlite::open(path).unwrap();
    let mut q = db.prepare("SELECT cursor FROM progress").unwrap();
    q.next().unwrap();
    q.read(0).unwrap()
}

/// What the check counted is what was read, whatever a writer tried between
/// the two. `change` runs after the check and before the rows are read, and
/// reports whether it got through.
fn consistent_through(path: &Path, change: &mut dyn FnMut() -> bool) -> (Vec<String>, bool) {
    let reader = Reader::open(path).unwrap();
    let mut applied = false;
    let snapshot = reader
        .snapshot_between(None, &mut || applied = change())
        .unwrap();
    assert_eq!(snapshot.chain.finding, Finding::Intact);
    assert_eq!(
        snapshot.chain.records + snapshot.chain.unchained,
        snapshot.rows(),
        "the check and the rows read differ"
    );
    (ids(&snapshot.records), applied)
}

/// The defect: a record committed after the check was replayed under a
/// check that never saw it.
#[test]
fn a_record_added_after_the_check_is_not_among_the_rows_read() {
    let dir = tempdir().unwrap();
    let path = journal(dir.path(), 5, 1_000);
    let before = cursor(&path);
    let mut writer = Journal::open(&path, 1_000).unwrap();
    let (read, _) = consistent_through(&path, &mut || writer.append(&event("late")).is_ok());
    assert_eq!(read, ["1", "2", "3", "4", "5"]);

    // Afterwards the writer goes on, and the next read has the new record
    // under a check that covers it.
    let _ = writer.append(&event("late"));
    let snapshot = Reader::open(&path).unwrap().snapshot(None).unwrap();
    assert_eq!(snapshot.chain.finding, Finding::Intact);
    assert_eq!(snapshot.chain.records, 6);
    assert_eq!(ids(&snapshot.records).last().unwrap(), "late");
    assert_eq!(cursor(&path), before, "reading moved the consumer cursor");
}

#[test]
fn retention_after_the_check_removes_nothing_from_the_rows_read() {
    let dir = tempdir().unwrap();
    let path = journal(dir.path(), 5, 5);
    // The sixth record makes retention remove the first.
    let mut writer = Journal::open(&path, 5).unwrap();
    let (read, _) = consistent_through(&path, &mut || writer.append(&event("6")).is_ok());
    assert_eq!(read, ["1", "2", "3", "4", "5"]);

    let _ = writer.append(&event("6"));
    let snapshot = Reader::open(&path).unwrap().snapshot(None).unwrap();
    assert_eq!(snapshot.chain.finding, Finding::Intact);
    assert_eq!(ids(&snapshot.records), ["2", "3", "4", "5", "6"]);
    assert_eq!(snapshot.missing, 1);
    assert_eq!(snapshot.chain.records, 5);
}

/// A row replaced under its own sequence number. A limit on the sequence
/// number would not notice: the number is unchanged.
#[test]
fn a_row_replaced_after_the_check_is_not_read_as_checked() {
    let dir = tempdir().unwrap();
    let path = journal(dir.path(), 5, 1_000);
    let other = serde_json::to_string(&event("3"))
        .unwrap()
        .replace("deny", "allow");
    let replace = format!("UPDATE events SET body='{other}' WHERE seq=3");
    let behind = sqlite::open(&path).unwrap();
    let (read, applied) = consistent_through(&path, &mut || behind.execute(&replace).is_ok());
    assert_eq!(read, ["1", "2", "3", "4", "5"]);
    assert!(!applied, "the row changed while a checked read was open");

    behind.execute(&replace).unwrap();
    let snapshot = Reader::open(&path).unwrap().snapshot(None).unwrap();
    assert_eq!(snapshot.chain.finding, Finding::Altered { seq: 3 });
    // The rows are still returned. Nothing calls them checked.
    assert_eq!(snapshot.chain.records, 2);
    assert_eq!(snapshot.rows(), 5);
}

#[test]
fn a_row_that_is_no_record_is_reported_and_the_rest_is_read() {
    let dir = tempdir().unwrap();
    let path = journal(dir.path(), 4, 1_000);
    sqlite::open(&path)
        .unwrap()
        .execute("UPDATE events SET body='{\"version\":9}' WHERE seq=2")
        .unwrap();
    let snapshot = Reader::open(&path).unwrap().snapshot(None).unwrap();
    assert_eq!(snapshot.rejected, [2]);
    assert_eq!(ids(&snapshot.records), ["1", "3", "4"]);
    assert_eq!(snapshot.rows(), 4);
    assert_eq!(snapshot.chain.finding, Finding::Altered { seq: 2 });
}

/// A file someone else keeps locked gives an error and no result: not an
/// empty journal, and not a checked one.
#[test]
fn a_locked_file_is_an_error_and_never_a_result() {
    let dir = tempdir().unwrap();
    let path = journal(dir.path(), 3, 1_000);
    let holder = sqlite::open(&path).unwrap();
    holder.execute("BEGIN EXCLUSIVE").unwrap();
    let reader = Reader::open(&path);
    let refused = match reader {
        Err(_) => true,
        Ok(reader) => reader.snapshot(None).is_err(),
    };
    assert!(refused);
    holder.execute("COMMIT").unwrap();
    let snapshot = Reader::open(&path).unwrap().snapshot(None).unwrap();
    assert_eq!(snapshot.rows(), 3);
}

/// A writer appends as fast as it can while the file is read repeatedly.
/// Every read is consistent. What the writer loses to the reader's lock is
/// printed, not asserted: it depends on the machine.
#[test]
fn reads_stay_consistent_beside_a_busy_writer() {
    const INITIAL: u32 = 3_000;
    let dir = tempdir().unwrap();
    let path = journal(dir.path(), INITIAL, 1_000_000);
    let before = cursor(&path);
    let stop = Arc::new(AtomicBool::new(false));
    let writer = std::thread::spawn({
        let (path, stop) = (path.clone(), Arc::clone(&stop));
        move || {
            // Opening needs the file too, and the reader may hold it.
            let mut journal = loop {
                if let Ok(journal) = Journal::open(&path, 1_000_000) {
                    break journal;
                }
            };
            let (mut written, mut refused, mut longest) = (0u32, 0u32, Duration::ZERO);
            while !stop.load(Ordering::Relaxed) {
                let started = Instant::now();
                match journal.append(&event(&format!("w{}", written + refused))) {
                    Ok(_) => written += 1,
                    Err(_) => refused += 1,
                }
                longest = longest.max(started.elapsed());
            }
            (written, refused, longest)
        }
    });
    let (mut reads, mut slowest) = (0, Duration::ZERO);
    let reader = Reader::open(&path).unwrap();
    let started = Instant::now();
    while reads < 10 && started.elapsed() < Duration::from_secs(30) {
        let began = Instant::now();
        // The writer holds the file at times: that read is refused whole.
        let Ok(snapshot) = reader.snapshot(None) else {
            continue;
        };
        slowest = slowest.max(began.elapsed());
        assert_eq!(snapshot.chain.finding, Finding::Intact);
        assert_eq!(snapshot.chain.records, snapshot.rows());
        assert!(snapshot.rows() >= u64::from(INITIAL));
        reads += 1;
    }
    stop.store(true, Ordering::Relaxed);
    let (written, refused, longest) = writer.join().unwrap();
    assert_eq!(reads, 10, "no read completed beside the writer");
    assert_eq!(cursor(&path), before);
    println!(
        "snapshot of >= {INITIAL} rows: slowest {slowest:?}. writer: {written} written, \
         {refused} refused, longest append {longest:?}"
    );
}
