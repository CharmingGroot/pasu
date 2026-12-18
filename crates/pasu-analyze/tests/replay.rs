//! `pasu-analyze replay` on the controls, read from a run record file and a
//! journal the way a deployment stores them.

use std::path::{Path, PathBuf};
use std::process::Command;

use pasu_events::{Event, Kind};
use pasu_journal::Journal;
use serde_json::Value;

const BIN: &str = env!("CARGO_BIN_EXE_pasu-analyze");

fn control(name: &str) -> (Vec<Event>, Value) {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../SPEC/controls");
    let read = |dir: &str| -> Value {
        let path = root.join(dir).join(format!("{name}.json"));
        serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
    };
    let records = read("inputs")["records"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| Event::decode(&r.to_string()).unwrap())
        .collect();
    (records, read("answers"))
}

/// Guard decisions go to a journal and everything else to a run record
/// file, with a four-field audit line that no analysis can place.
fn store(dir: &Path, records: &[Event]) -> (PathBuf, PathBuf) {
    let (events, journal) = (dir.join("events.jsonl"), dir.join("journal.db"));
    let mut lines = String::from(
        "{\"layer\":\"app\",\"subject\":\"read\",\"verdict\":\"allow\",\"reason\":null}\n\n",
    );
    let mut db = Journal::open(&journal, 1_000).unwrap();
    for record in records {
        if record.kind == Kind::Decision {
            db.append(record).unwrap();
        } else {
            lines.push_str(&serde_json::to_string(record).unwrap());
            lines.push('\n');
        }
    }
    std::fs::write(&events, lines).unwrap();
    (events, journal)
}

fn replay(args: &[&str]) -> (bool, String, String) {
    let out = Command::new(BIN).arg("replay").args(args).output().unwrap();
    (
        out.status.success(),
        String::from_utf8(out.stdout).unwrap(),
        String::from_utf8(out.stderr).unwrap(),
    )
}

#[test]
fn the_report_matches_the_answer_and_the_journal_is_untouched() {
    let dir = tempfile::tempdir().unwrap();
    let (records, answers) = control("shared-worker");
    let (events, journal) = store(dir.path(), &records);
    let mut db = Journal::open(&journal, 1_000).unwrap();
    db.ack(1).unwrap();
    drop(db);
    let before = std::fs::read(&journal).unwrap();

    let args = [
        "--events",
        events.to_str().unwrap(),
        "--journal",
        journal.to_str().unwrap(),
        "--format",
        "json",
    ];
    let (ok, stdout, stderr) = replay(&args);
    assert!(ok, "{stderr}");
    let report: Value = serde_json::from_str(&stdout).unwrap();

    // The consumer acknowledged one record. The analysis still read both
    // decisions and moved nothing.
    assert_eq!(std::fs::read(&journal).unwrap(), before);
    assert_eq!(Journal::open(&journal, 1_000).unwrap().cursor().unwrap(), 1);
    assert_eq!(report["input"]["records"], records.len());
    assert_eq!(report["input"]["skipped"], 1, "the four-field line");
    assert_eq!(report["rules"], pasu_correlation::LEGACY_RULES);

    let incident = &report["incidents"][0];
    assert_eq!(incident["run"], "run-1");
    let (action, want) = answers["actions"]
        .as_object()
        .unwrap()
        .iter()
        .next()
        .unwrap();
    let cause = &incident["causes"][0];
    assert_eq!(cause["action"], *action);
    assert_eq!(cause["level"], want["cause"]["level"]);
    assert_eq!(cause["calls"], want["cause"]["calls"]);
    assert_eq!(cause["reason"]["rule"], "claimed_for_run");
    assert_eq!(cause["evidence"].as_array().unwrap().len(), 2);
    let membership = incident["memberships"]
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["record"] == *action)
        .unwrap();
    assert_eq!(membership["level"], want["run"]["level"]);
    // Both decisions are referenced, each from the call it carries.
    for reference in incident["references"].as_array().unwrap() {
        assert_eq!(reference["decisions"].as_array().unwrap().len(), 1);
    }

    // The same stores give the same bytes.
    assert_eq!(replay(&args).1, stdout);
}

#[test]
fn the_text_summary_states_levels_and_limits() {
    let dir = tempfile::tempdir().unwrap();
    let (records, _) = control("gap-over-the-action");
    let (events, journal) = store(dir.path(), &records);
    let (ok, stdout, stderr) = replay(&[
        "--events",
        events.to_str().unwrap(),
        "--journal",
        journal.to_str().unwrap(),
    ]);
    assert!(ok, "{stderr}");
    assert!(stdout.contains("run run-1 (incomplete)"), "{stdout}");
    assert!(
        stdout.contains("run membership: candidate  cause: candidate [run-1/call_a]"),
        "{stdout}"
    );
    assert!(stdout.contains("note: {\"kind\":\"gap\""), "{stdout}");
}

#[test]
fn a_broker_is_trusted_only_when_named() {
    let dir = tempfile::tempdir().unwrap();
    let (records, _) = control("positive-dedicated-workers");
    let (events, journal) = store(dir.path(), &records);
    let base = [
        "--events",
        events.to_str().unwrap(),
        "--journal",
        journal.to_str().unwrap(),
    ];
    let (_, unnamed, _) = replay(&base);
    assert!(!unnamed.contains("cause: confirmed"), "{unnamed}");
    let (_, named, _) = replay(&[&base[..], &["--broker", "pasu.broker"]].concat());
    assert_eq!(named.matches("cause: confirmed").count(), 2, "{named}");
}

#[test]
fn a_missing_input_fails_and_creates_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let journal = dir.path().join("absent.db");
    let (ok, _, stderr) = replay(&["--journal", journal.to_str().unwrap()]);
    assert!(!ok);
    assert!(stderr.contains("open journal"), "{stderr}");
    assert!(!journal.exists());
    let (ok, _, stderr) = replay(&[]);
    assert!(!ok);
    assert!(stderr.contains("nothing to read"), "{stderr}");
    // A file that is not a journal is refused as it is.
    let other = dir.path().join("notes.txt");
    std::fs::write(&other, "not a database").unwrap();
    assert!(!replay(&["--journal", other.to_str().unwrap()]).0);
    assert_eq!(std::fs::read(&other).unwrap(), b"not a database");
}

#[test]
fn rows_evicted_before_reading_make_the_report_incomplete() {
    let dir = tempfile::tempdir().unwrap();
    let (records, _) = control("shared-worker");
    let (events, journal) = store(dir.path(), &records);
    // A journal that keeps one row has already dropped the first decision.
    drop(Journal::open(&journal, 1).unwrap());
    let (ok, stdout, _) = replay(&[
        "--events",
        events.to_str().unwrap(),
        "--journal",
        journal.to_str().unwrap(),
        "--format",
        "json",
    ]);
    assert!(ok);
    let report: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(report["input"]["evicted"], 1);
    assert_eq!(report["complete"], false);
}

/// The example the timeline work reads is this program's real output.
#[test]
fn the_published_example_is_the_current_output() {
    let dir = tempfile::tempdir().unwrap();
    let (records, _) = control("shared-worker");
    let events = dir.path().join("events.jsonl");
    let lines: String = records
        .iter()
        .map(|r| serde_json::to_string(r).unwrap() + "\n")
        .collect();
    std::fs::write(&events, lines).unwrap();
    let (ok, stdout, stderr) = replay(&["--events", events.to_str().unwrap(), "--format", "json"]);
    assert!(ok, "{stderr}");
    let example = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../SPEC/examples/replay-shared-worker.json");
    assert_eq!(stdout, std::fs::read_to_string(example).unwrap());
}

/// Approval decisions as a guard journal holds them, beside an older record.
#[test]
fn approvals_are_reported_with_response_approver_and_outcome_apart() {
    let dir = tempfile::tempdir().unwrap();
    let decision = |id: &str, verdict: &str, approval: Value| {
        serde_json::json!({"version":3,"source":"pasu-proxy","id":id,"evidence":"sha256:00",
            "occurred":{"clock":"unix","ns":10,"precision_ns":1000},
            "collected":{"clock":"unix","ns":10,"precision_ns":1000},
            "quality":"observed","kind":"decision","verdict":verdict,
            "target":{"tool":"transfer_funds"},
            "cause":{"source":"gen_ai.tool.call","id":"call_1"},
            "approval":approval})
        .to_string()
    };
    let lines = [
        // A four-field audit line and a version 1 record replay beside them.
        r#"{"layer":"llm-proxy","subject":"read","verdict":"allow","reason":null}"#.to_string(),
        r#"{"version":1,"source":"audit","id":"old-1","evidence":"ref:1","occurred":{"clock":"unix","ns":5,"precision_ns":1},"collected":{"clock":"unix","ns":5,"precision_ns":1},"quality":"observed","kind":"decision","verdict":"allow"}"#.to_string(),
        decision("d-1", "ask", serde_json::json!({"request_id":"r-1"})),
        decision(
            "d-2",
            "allow",
            serde_json::json!({"request_id":"r-1","response_kind":"approved","actor_id":"alice"}),
        ),
        decision("d-3", "ask", serde_json::json!({"request_id":"r-2"})),
        decision(
            "d-4",
            "deny",
            serde_json::json!({"request_id":"r-2","response_kind":"approved","refusal":"actor_unidentified"}),
        ),
        decision("d-5", "ask", serde_json::json!({"request_id":"r-3"})),
    ];
    let events = dir.path().join("events.jsonl");
    std::fs::write(&events, lines.join("\n")).unwrap();

    let (ok, stdout, stderr) = replay(&["--events", events.to_str().unwrap(), "--format", "json"]);
    assert!(ok, "{stderr}");
    let report: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(report["input"]["skipped"], 1);
    assert_eq!(report["input"]["records"], 6);
    let approvals = report["approvals"].as_array().unwrap();
    assert_eq!(approvals.len(), 3);
    assert_eq!(
        approvals[0],
        serde_json::json!({
            "source":"pasu-proxy","request_id":"r-1",
            "ask":"pasu-proxy/d-1","answer":"pasu-proxy/d-2",
            "outcome":"allowed","response_kind":"approved",
            "actor_identified":true,"actor_id":"alice","refusal":null,
            "target":{"tool":"transfer_funds"},"target_from":"pasu-proxy/d-1",
            "call":"call_1","call_from":"pasu-proxy/d-1",
            "answer_may_be_unread":false
        })
    );
    // An approval that named nobody: approved, unidentified and denied.
    assert_eq!(approvals[1]["response_kind"], "approved");
    assert_eq!(approvals[1]["actor_identified"], false);
    assert_eq!(approvals[1]["refusal"], "actor_unidentified");
    assert_eq!(approvals[1]["outcome"], "denied");
    // No answer recorded: nothing is said about why.
    assert_eq!(approvals[2]["outcome"], "unanswered");
    assert_eq!(approvals[2]["response_kind"], Value::Null);
    assert_eq!(approvals[2]["answer"], Value::Null);

    let (ok, text, _) = replay(&["--events", events.to_str().unwrap()]);
    assert!(ok);
    assert!(text.contains(
        "approval pasu-proxy/r-1  recorded outcome: allowed  response: approved  approver: alice"
    ));
    assert!(text.contains(
        "approval pasu-proxy/r-3  recorded outcome: unanswered  response: none recorded  approver: nobody identified\n"
    ));
}
