//! `pasu-analyze verify`: exit codes and the first mismatch, on a journal
//! and on changed copies of it.

use std::path::{Path, PathBuf};
use std::process::Command;

use pasu_events::Event;
use pasu_journal::Journal;
use serde_json::Value;

const BIN: &str = env!("CARGO_BIN_EXE_pasu-analyze");

fn journal(dir: &Path, limit: u32, count: u32) -> PathBuf {
    let path = dir.join("journal.db");
    let mut db = Journal::open(&path, limit).unwrap();
    for n in 1..=count {
        let line = format!(
            r#"{{"version":1,"source":"pasu-proxy","id":"{n}","evidence":"sha256:{n:064x}",
            "occurred":{{"clock":"unix","ns":{n},"precision_ns":1}},
            "collected":{{"clock":"unix","ns":{n},"precision_ns":1}},
            "quality":"observed","kind":"decision","verdict":"deny"}}"#
        );
        db.append(&Event::decode(&line).unwrap()).unwrap();
    }
    path
}

/// A copy of the journal with `sql` applied behind its back.
fn changed(original: &Path, name: &str, sql: &str) -> PathBuf {
    let copy = original.with_file_name(name);
    std::fs::copy(original, &copy).unwrap();
    sqlite::open(&copy).unwrap().execute(sql).unwrap();
    copy
}

fn verify(journal: &Path, extra: &[&str]) -> (Option<i32>, String) {
    let out = Command::new(BIN)
        .args(["verify", "--journal", journal.to_str().unwrap()])
        .args(extra)
        .output()
        .unwrap();
    (out.status.code(), String::from_utf8(out.stdout).unwrap())
}

fn finding(journal: &Path) -> (Option<i32>, Value) {
    let (code, stdout) = verify(journal, &["--format", "json"]);
    (code, serde_json::from_str(&stdout).unwrap())
}

#[test]
fn a_sound_journal_passes_and_each_change_fails_at_its_position() {
    let dir = tempfile::tempdir().unwrap();
    let sound = journal(dir.path(), 1_000, 6);
    let before = std::fs::read(&sound).unwrap();

    let (code, report) = finding(&sound);
    assert_eq!(code, Some(0));
    assert_eq!(report["finding"]["kind"], "intact");
    assert_eq!(
        (&report["first"], &report["records"]),
        (&1.into(), &6.into())
    );
    let head = report["head"].as_str().unwrap().to_string();
    assert_eq!(
        std::fs::read(&sound).unwrap(),
        before,
        "the check writes nothing"
    );

    let cases = [
        (
            "modified.db",
            "UPDATE events SET body=replace(body,'deny','allow') WHERE seq=4",
            serde_json::json!({"kind": "altered", "seq": 4}),
        ),
        (
            "removed.db",
            "DELETE FROM events WHERE seq=2",
            serde_json::json!({"kind": "missing", "from": 2, "to": 2}),
        ),
        (
            "exchanged.db",
            "CREATE TEMP TABLE swap AS SELECT seq,source,id,body,link FROM events WHERE seq IN (3,5);
             DELETE FROM events WHERE seq IN (3,5);
             INSERT INTO events(seq,source,id,body,link) SELECT 8 - seq,source,id,body,link FROM swap;",
            serde_json::json!({"kind": "altered", "seq": 3}),
        ),
        (
            "cut.db",
            "DELETE FROM events WHERE seq>=5",
            serde_json::json!({"kind": "missing", "from": 5, "to": 6}),
        ),
    ];
    for (name, sql, expected) in cases {
        let (code, report) = finding(&changed(&sound, name, sql));
        assert_eq!(code, Some(1), "{name}");
        assert_eq!(report["finding"], expected, "{name}");
        assert_eq!(report["verified"], false, "{name}");
        assert_eq!(report["head"], Value::Null, "{name}");
    }

    // The head ties a later check to this one.
    assert_eq!(verify(&sound, &["--expect-head", &head]).0, Some(0));
    assert_eq!(
        verify(&sound, &["--expect-head", &head.to_uppercase()]).0,
        Some(0)
    );
}

#[test]
fn retention_passes_and_only_a_kept_head_exposes_a_rewritten_tail() {
    let dir = tempfile::tempdir().unwrap();
    // Seven records in a journal that keeps three.
    let kept = journal(dir.path(), 3, 7);
    let (code, report) = finding(&kept);
    assert_eq!(code, Some(0));
    assert_eq!(
        (&report["first"], &report["records"]),
        (&5.into(), &3.into())
    );
    let head = report["head"].as_str().unwrap().to_string();

    // Someone who can write the file removes the newest record and resets
    // SQLite's counter. The chain alone still verifies.
    let cut = changed(
        &kept,
        "cut.db",
        "DELETE FROM events WHERE seq=7; UPDATE sqlite_sequence SET seq=6 WHERE name='events'",
    );
    let (code, text) = verify(&cut, &[]);
    assert_eq!(code, Some(0));
    assert!(text.contains("cannot be ruled out"), "{text}");
    // The head kept from before does not match.
    let (code, text) = verify(&cut, &["--expect-head", &head]);
    assert_eq!(code, Some(1));
    assert!(text.contains("DIFFERS"), "{text}");
}

#[test]
fn a_file_that_is_not_a_journal_is_an_error_and_not_a_finding() {
    let dir = tempfile::tempdir().unwrap();
    let missing = dir.path().join("absent.db");
    let out = Command::new(BIN)
        .args(["verify", "--journal", missing.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty());
    assert!(String::from_utf8_lossy(&out.stderr).contains("check journal"));
    assert!(!missing.exists());
}
