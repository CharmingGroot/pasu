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

#[test]
fn an_anchor_kept_elsewhere_exposes_what_the_chain_alone_accepts() {
    let dir = tempfile::tempdir().unwrap();
    let live = journal(dir.path(), 1_000, 5);
    let anchor = dir.path().join("kept.anchor");
    let export = ["--export-anchor", anchor.to_str().unwrap()];
    let (code, text) = verify(&live, &export);
    assert_eq!(code, Some(0), "{text}");
    assert!(text.contains("anchor written"), "{text}");
    let written = std::fs::read_to_string(&anchor).unwrap();
    assert!(
        written.starts_with("pasu-anchor v1\nmedium journal\n"),
        "{written}"
    );
    assert!(written.contains("\nlast-seq 5\n"));
    // An anchor that exists is never replaced.
    let out = Command::new(BIN)
        .args(["verify", "--journal", live.to_str().unwrap()])
        .args(export)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(std::fs::read_to_string(&anchor).unwrap(), written);

    // The journal grows: the anchor still holds, the old head does not.
    {
        let mut db = Journal::open(&live, 1_000).unwrap();
        let line = r#"{"version":1,"source":"pasu-proxy","id":"later","evidence":"sha256:x",
            "occurred":{"clock":"unix","ns":9,"precision_ns":1},
            "collected":{"clock":"unix","ns":9,"precision_ns":1},
            "quality":"observed","kind":"decision","verdict":"deny"}"#;
        db.append(&Event::decode(line).unwrap()).unwrap();
    }
    let with = ["--anchor", anchor.to_str().unwrap(), "--format", "json"];
    let report = |path: &Path| -> (Option<i32>, Value) {
        let (code, stdout) = verify(path, &with);
        (code, serde_json::from_str(&stdout).unwrap())
    };
    let (code, sound) = report(&live);
    assert_eq!(code, Some(0));
    assert_eq!(
        sound["anchor"],
        serde_json::json!({"status": "matches", "anchored_through": 5, "local_only": 1})
    );

    let cases = [
        // The newest anchored record removed and the counter reset.
        (
            "cut.db",
            "DELETE FROM events WHERE seq>=5; UPDATE sqlite_sequence SET seq=4 WHERE name='events'",
            serde_json::json!({"status": "ahead", "seq": 5, "last": 4}),
        ),
        // A record changed: the chain itself breaks before the anchor.
        (
            "changed.db",
            "UPDATE events SET body=replace(body,'deny','allow') WHERE seq=3",
            serde_json::json!({"status": "not_reached", "seq": 5}),
        ),
    ];
    for (name, sql, expected) in cases {
        let (code, found) = report(&changed(&live, name, sql));
        assert_eq!(code, Some(1), "{name}");
        assert_eq!(found["anchor"], expected, "{name}");
        assert_eq!(found["passes"], false, "{name}");
    }
    // Without the anchor the first of them passes: the chain alone accepts it.
    let cut = dir.path().join("cut.db");
    assert_eq!(verify(&cut, &[]).0, Some(0));

    // A record that existed only after the anchor and was then removed is
    // not found by the anchor either. The output says what is local only.
    let trimmed = changed(
        &live,
        "trimmed.db",
        "DELETE FROM events WHERE seq=6; UPDATE sqlite_sequence SET seq=5 WHERE name='events'",
    );
    let (code, found) = report(&trimmed);
    assert_eq!(code, Some(0));
    assert_eq!(found["anchor"]["local_only"], 0);

    // An anchor of another journal, and a file that is not an anchor.
    let other_dir = tempfile::tempdir().unwrap();
    let other = journal(other_dir.path(), 1_000, 5);
    let (code, found) = report(&other);
    assert_eq!(code, Some(1));
    assert_eq!(found["anchor"]["status"], "other_store");
    let junk = dir.path().join("junk.anchor");
    std::fs::write(&junk, "pasu-anchor v9\n").unwrap();
    let out = Command::new(BIN)
        .args(["verify", "--journal", live.to_str().unwrap()])
        .args(["--anchor", junk.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty());
}

#[test]
fn nothing_is_exported_for_a_journal_that_does_not_verify() {
    let dir = tempfile::tempdir().unwrap();
    let sound = journal(dir.path(), 1_000, 4);
    let broken = changed(&sound, "broken.db", "DELETE FROM events WHERE seq=2");
    let anchor = dir.path().join("never.anchor");
    let (code, text) = verify(&broken, &["--export-anchor", anchor.to_str().unwrap()]);
    assert_eq!(code, Some(1));
    assert!(text.contains("no anchor written"), "{text}");
    assert!(!anchor.exists());
}
