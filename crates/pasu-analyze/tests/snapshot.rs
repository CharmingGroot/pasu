//! A replay states a chain check only for the rows it replayed.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use pasu_events::Event;
use pasu_journal::Journal;
use serde_json::Value;

const BIN: &str = env!("CARGO_BIN_EXE_pasu-analyze");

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

fn journal(dir: &Path, name: &str, count: u32) -> PathBuf {
    let path = dir.join(name);
    let mut j = Journal::open(&path, 1_000_000).unwrap();
    for n in 0..count {
        j.append(&event(&n.to_string())).unwrap();
    }
    path
}

/// `(exit ok, report if one was printed, stderr)`.
fn replay(journals: &[&Path]) -> (bool, Option<Value>, String) {
    let mut command = Command::new(BIN);
    command.args(["replay", "--format", "json"]);
    for path in journals {
        command.args(["--journal", path.to_str().unwrap()]);
    }
    let out = command.output().unwrap();
    (
        out.status.success(),
        serde_json::from_slice(&out.stdout).ok(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

fn cursor(path: &Path) -> i64 {
    let db = sqlite::open(path).unwrap();
    let mut q = db.prepare("SELECT cursor FROM progress").unwrap();
    q.next().unwrap();
    q.read(0).unwrap()
}

/// A guard appends from this process while separate processes replay the
/// file. Each replay either reports a check that covers exactly what it
/// read, or fails without a report.
#[test]
fn replays_beside_a_writer_in_another_process_never_overstate_the_check() {
    let dir = tempfile::tempdir().unwrap();
    let path = journal(dir.path(), "live.db", 2_000);
    let before = cursor(&path);
    let stop = Arc::new(AtomicBool::new(false));
    let writer = std::thread::spawn({
        let (path, stop) = (path.clone(), Arc::clone(&stop));
        move || {
            let mut journal = loop {
                if let Ok(journal) = Journal::open(&path, 1_000_000) {
                    break journal;
                }
            };
            let (mut written, mut refused) = (0u32, 0u32);
            while !stop.load(Ordering::Relaxed) {
                match journal.append(&event(&format!("w{}", written + refused))) {
                    Ok(_) => written += 1,
                    Err(_) => refused += 1,
                }
            }
            (written, refused)
        }
    });
    let (mut reports, mut failures, mut sizes) = (0, 0, Vec::new());
    for _ in 0..12 {
        let (ok, report, stderr) = replay(&[&path]);
        let Some(report) = report else {
            // Refused whole: an error, a failing exit and nothing to misread.
            assert!(!ok && !stderr.is_empty());
            failures += 1;
            continue;
        };
        assert!(ok);
        let integrity = &report["integrity"][0];
        assert_eq!(integrity["verified"], true);
        assert_eq!(integrity["records"], integrity["rows"], "{integrity}");
        assert_eq!(report["input"]["records"], integrity["rows"]);
        assert_eq!(report["complete"], true);
        sizes.push(integrity["rows"].as_u64().unwrap());
        reports += 1;
    }
    stop.store(true, Ordering::Relaxed);
    let (written, refused) = writer.join().unwrap();
    assert!(reports > 0, "no replay completed beside the writer");
    assert!(written > 0, "the writer never got through");
    assert_eq!(cursor(&path), before, "a replay moved the consumer cursor");
    println!(
        "{reports} replays reported {sizes:?} rows, {failures} refused. \
         writer: {written} written, {refused} refused"
    );
}

#[test]
fn each_journal_is_checked_over_its_own_rows() {
    let dir = tempfile::tempdir().unwrap();
    let whole = journal(dir.path(), "whole.db", 7);
    let changed = journal(dir.path(), "changed.db", 5);
    let other = serde_json::to_string(&event("2"))
        .unwrap()
        .replace("deny", "allow");
    sqlite::open(&changed)
        .unwrap()
        .execute(format!("UPDATE events SET body='{other}' WHERE seq=3"))
        .unwrap();
    // The same identities in both files: the second copy differs at one row.
    let (ok, report, stderr) = replay(&[&whole, &changed]);
    assert!(ok, "{stderr}");
    let report = report.unwrap();
    let integrity = report["integrity"].as_array().unwrap();
    assert_eq!(
        (&integrity[0]["verified"], &integrity[0]["rows"]),
        (&true.into(), &7.into())
    );
    assert_eq!(integrity[0]["records"], 7);
    // The altered file: two records check, five rows were read.
    assert_eq!(integrity[1]["verified"], false);
    assert_eq!(
        (&integrity[1]["records"], &integrity[1]["rows"]),
        (&2.into(), &5.into())
    );
}

#[test]
fn a_journal_row_that_is_no_record_makes_the_replay_incomplete() {
    let dir = tempfile::tempdir().unwrap();
    let path = journal(dir.path(), "log.db", 4);
    sqlite::open(&path)
        .unwrap()
        .execute("UPDATE events SET body='{\"version\":9}' WHERE seq=2")
        .unwrap();
    let (ok, report, stderr) = replay(&[&path]);
    assert!(ok, "{stderr}");
    let report = report.unwrap();
    assert_eq!(report["input"]["records"], 3);
    assert_eq!(report["input"]["rejected"], 1);
    assert_eq!(report["complete"], false);
    assert_eq!(report["integrity"][0]["rows"], 4);
    assert_eq!(report["integrity"][0]["verified"], false);
}

#[test]
fn a_locked_journal_fails_the_replay_and_prints_no_report() {
    let dir = tempfile::tempdir().unwrap();
    let path = journal(dir.path(), "log.db", 3);
    let holder = sqlite::open(&path).unwrap();
    holder.execute("BEGIN EXCLUSIVE").unwrap();
    let (ok, report, stderr) = replay(&[&path]);
    assert!(!ok);
    assert!(
        report.is_none(),
        "a report was printed for a file that was not read"
    );
    assert!(stderr.contains("log.db"), "{stderr}");
    holder.execute("COMMIT").unwrap();
    let (ok, report, _) = replay(&[&path]);
    assert!(ok);
    assert_eq!(report.unwrap()["integrity"][0]["rows"], 3);
}
