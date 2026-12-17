//! What a replay says about approvals when the records disagree, when some
//! input could not be read, and across the page boundary of a journal.

use std::path::Path;
use std::process::Command;

use pasu_events::Event;
use pasu_journal::Journal;
use serde_json::{json, Value};

const BIN: &str = env!("CARGO_BIN_EXE_pasu-analyze");

fn decision(id: &str, verdict: &str, approval: Value) -> Value {
    json!({"version":3,"source":"guard","id":id,"evidence":"ref",
        "occurred":{"clock":"unix","ns":1,"precision_ns":1},
        "collected":{"clock":"unix","ns":1,"precision_ns":1},
        "quality":"observed","kind":"decision","verdict":verdict,
        "target":{"tool":"read"},
        "cause":{"source":"gen_ai.tool.call","id":"call-A"},
        "approval":approval})
}

fn ask() -> Value {
    decision("q", "ask", json!({"request_id":"request"}))
}

fn allow() -> Value {
    decision(
        "a",
        "allow",
        json!({"request_id":"request","response_kind":"approved","actor_id":"user1"}),
    )
}

fn with(mut record: Value, change: impl FnOnce(&mut Value)) -> Value {
    change(&mut record);
    record
}

fn replay_lines(lines: &[String]) -> (Value, String) {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("events.jsonl");
    std::fs::write(&file, lines.join("\n")).unwrap();
    let run = |format: &str| {
        let out = Command::new(BIN)
            .args([
                "replay",
                "--events",
                file.to_str().unwrap(),
                "--format",
                format,
            ])
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout).unwrap()
    };
    (serde_json::from_str(&run("json")).unwrap(), run("text"))
}

fn replay(records: &[Value]) -> (Value, String) {
    let lines: Vec<String> = records.iter().map(Value::to_string).collect();
    replay_lines(&lines)
}

#[test]
fn an_answer_about_another_target_or_call_is_reported_and_not_listed() {
    let cases = [
        (
            with(allow(), |v| v["target"] = json!({"tool":"write"})),
            "target",
        ),
        (
            with(allow(), |v| v["cause"]["id"] = json!("call-B")),
            "call",
        ),
    ];
    for (answer, why) in cases {
        let (report, text) = replay(&[ask(), answer]);
        assert_eq!(report["approvals"], json!([]), "{why}");
        assert_eq!(report["complete"], false);
        assert_eq!(
            report["notes"],
            json!([{"kind":"approval_conflict","source":"guard","request":"request",
                "why":why,"records":["guard/a","guard/q"]}])
        );
        // The text does not present the pair as an approval either.
        assert!(!text.contains("approval guard/request"), "{text}");
        assert!(text.contains("approval_conflict"), "{text}");
    }
}

#[test]
fn a_missing_reference_is_absence_and_keeps_where_the_other_came_from() {
    let bare = with(allow(), |v| {
        v.as_object_mut().unwrap().remove("target");
        v.as_object_mut().unwrap().remove("cause");
    });
    let (report, _) = replay(&[ask(), bare]);
    assert_eq!(report["complete"], true);
    let only = &report["approvals"][0];
    assert_eq!(only["target"], json!({"tool":"read"}));
    assert_eq!(only["call"], "call-A");
    assert_eq!(
        (&only["target_from"], &only["call_from"]),
        (&json!("guard/q"), &json!("guard/q"))
    );
}

/// A line that cannot be read is not a request nobody answered.
#[test]
fn input_that_was_not_read_is_told_apart_from_no_answer() {
    // No answer, and everything was read: nothing is inferred.
    let (report, text) = replay(&[ask()]);
    assert_eq!(report["complete"], true);
    assert_eq!(
        report["input"],
        json!({"records":1,"skipped":0,"legacy":0,"rejected":0,"evicted":0})
    );
    assert_eq!(report["approvals"][0]["outcome"], "unanswered");
    assert_eq!(report["approvals"][0]["answer_may_be_unread"], false);
    assert!(!text.contains("was not read"), "{text}");

    let unreadable = [
        // An allow that was not approved.
        decision(
            "a",
            "allow",
            json!({"request_id":"request","response_kind":"expired"}),
        ),
        // A version this reader does not know.
        with(allow(), |v| v["version"] = json!(4)),
        // Refused for naming nobody, and naming somebody.
        decision(
            "a",
            "deny",
            json!({"request_id":"request","response_kind":"approved","actor_id":"user1",
                "refusal":"actor_unidentified"}),
        ),
    ];
    for answer in unreadable {
        let (report, text) = replay(&[ask(), answer.clone()]);
        assert_eq!(report["complete"], false, "{answer}");
        assert_eq!(
            report["input"],
            json!({"records":1,"skipped":1,"legacy":0,"rejected":1,"evicted":0})
        );
        let only = &report["approvals"][0];
        assert_eq!(only["outcome"], "unanswered");
        assert_eq!(only["answer_may_be_unread"], true);
        assert!(text.contains("1 line(s) REJECTED"), "{text}");
        assert!(text.contains("some input was not read"), "{text}");
    }
    let (report, _) = replay_lines(&[ask().to_string(), "{not json".to_string()]);
    assert_eq!(report["input"]["rejected"], 1);
    assert_eq!(report["complete"], false);
}

/// The line a guard writes for a JSONL sink is counted apart. It loses
/// nothing, so the result stays complete.
#[test]
fn four_field_audit_lines_are_not_rejected_input() {
    let audit = r#"{"layer":"llm-proxy","subject":"read","verdict":"allow","reason":null}"#;
    let (report, text) = replay_lines(&[audit.to_string(), ask().to_string(), allow().to_string()]);
    assert_eq!(
        report["input"],
        json!({"records":2,"skipped":1,"legacy":1,"rejected":0,"evicted":0})
    );
    assert_eq!(report["complete"], true);
    assert_eq!(report["approvals"][0]["answer_may_be_unread"], false);
    assert!(
        text.contains("1 audit line(s) without time or run, 0 line(s) REJECTED"),
        "{text}"
    );
    // Four fields with those names are not enough: each has a type and
    // the verdict a set of values. The same contract as the journal import.
    for other in [
        r#"{"layer":"llm-proxy","subject":"read","verdict":"unknown","reason":null}"#,
        r#"{"layer":null,"subject":[],"verdict":{},"reason":5}"#,
        r#"{"layer":"llm-proxy","subject":"read","verdict":"allow","reason":5}"#,
        r#"{"layer":"llm-proxy","subject":"read","verdict":"allow","reason":{}}"#,
        r#"{"layer":7,"subject":"read","verdict":"allow","reason":null}"#,
        r#"{"layer":"llm-proxy","subject":["read"],"verdict":"allow","reason":null}"#,
        r#"{"layer":" ","subject":"read","verdict":"allow","reason":null}"#,
        r#"{"layer":"llm-proxy","subject":"","verdict":"allow","reason":null}"#,
        r#"{"layer":"llm-proxy","subject":"read","verdict":"Allow","reason":null}"#,
        r#"{"layer":"llm-proxy","subject":"read","verdict":"allow","reason":null,"verdict":"deny"}"#,
        r#"{"layer":"a","layer":"b","subject":"read","verdict":"allow","reason":null}"#,
        r#"{"layer":"llm-proxy","subject":"read","verdict":"allow"}"#,
    ] {
        let (report, text) = replay_lines(&[ask().to_string(), other.to_string()]);
        assert_eq!(
            report["input"],
            json!({"records":1,"skipped":1,"legacy":0,"rejected":1,"evicted":0}),
            "{other}"
        );
        assert_eq!(report["complete"], false, "{other}");
        // The request beside it may have been answered by what was not read.
        assert_eq!(
            report["approvals"][0]["answer_may_be_unread"], true,
            "{other}"
        );
        assert!(text.contains("1 line(s) REJECTED"), "{text}");
    }
    // Every verdict and both kinds of reason are audit lines.
    for (verdict, reason) in [("allow", "null"), ("ask", "\"why\""), ("deny", "\"\"")] {
        let line = format!(
            r#"{{"layer":"llm-proxy","subject":"read","verdict":"{verdict}","reason":{reason}}}"#
        );
        let (report, _) = replay_lines(&[ask().to_string(), line]);
        assert_eq!(
            (&report["input"]["legacy"], &report["input"]["rejected"]),
            (&json!(1), &json!(0))
        );
        assert_eq!(report["complete"], true);
        assert_eq!(report["approvals"][0]["answer_may_be_unread"], false);
    }
    // The size limit of a record applies to an audit line too.
    let long = format!(
        r#"{{"layer":"llm-proxy","subject":"read","verdict":"allow","reason":"{}"}}"#,
        "x".repeat(64 * 1024)
    );
    let (report, _) = replay_lines(&[ask().to_string(), long]);
    assert_eq!(
        (&report["input"]["legacy"], &report["input"]["rejected"]),
        (&json!(0), &json!(1))
    );
    // A line ending left by another system is not part of the line.
    let (report, _) = replay_lines(&[format!("{audit}\r"), ask().to_string()]);
    assert_eq!(report["input"]["legacy"], 1);
    // Five fields, or three, is not that line.
    for other in [
        r#"{"layer":"a","subject":"b","verdict":"allow","reason":null,"extra":1}"#,
        r#"{"layer":"a","subject":"b","verdict":"allow"}"#,
        r#"["layer","subject","verdict","reason"]"#,
    ] {
        let (report, _) = replay_lines(&[other.to_string()]);
        assert_eq!(
            (&report["input"]["legacy"], &report["input"]["rejected"]),
            (&json!(0), &json!(1))
        );
    }
}

#[test]
fn the_recorded_outcome_and_the_approval_behind_it_are_separate_fields() {
    let unidentified = decision(
        "a",
        "allow",
        json!({"request_id":"request","response_kind":"approved"}),
    );
    let (report, text) = replay(&[ask(), unidentified]);
    let only = &report["approvals"][0];
    // What the guard recorded, and that nobody was identified for it.
    assert_eq!(only["outcome"], "allowed");
    assert_eq!(
        (&only["actor_identified"], &only["actor_id"]),
        (&json!(false), &Value::Null)
    );
    assert!(
        text.contains("recorded outcome: allowed  response: approved  approver: nobody identified"),
        "{text}"
    );
}

#[test]
fn order_repeats_and_sources_do_not_change_the_pairs() {
    let other_ask = decision("q2", "ask", json!({"request_id":"other"}));
    let other_deny = decision(
        "a2",
        "deny",
        json!({"request_id":"other","response_kind":"denied","actor_id":"user2"}),
    );
    let forward = replay(&[ask(), other_ask.clone(), other_deny.clone(), allow()]).0;
    let backward = replay(&[allow(), other_deny, ask(), other_ask, ask(), allow()]).0;
    assert_eq!(forward["approvals"], backward["approvals"]);
    assert_eq!(forward["approvals"].as_array().unwrap().len(), 2);
    assert_eq!(backward["notes"], json!([]));

    // The same key from another source is another request.
    let elsewhere = with(allow(), |v| v["source"] = json!("other"));
    let (report, _) = replay(&[ask(), elsewhere]);
    assert_eq!(report["approvals"].as_array().unwrap().len(), 2);
    assert_eq!(report["approvals"][0]["outcome"], "unanswered");

    // A second, different request or answer under one key.
    for records in [
        vec![ask(), with(ask(), |v| v["id"] = json!("q3")), allow()],
        vec![ask(), allow(), with(allow(), |v| v["id"] = json!("a3"))],
    ] {
        let (report, _) = replay(&records);
        assert_eq!(report["approvals"], json!([]));
        assert_eq!(report["notes"][0]["why"], "repeated");
        assert_eq!(report["complete"], false);
    }
}

fn store(path: &Path, records: &[Value]) {
    let mut journal = Journal::open(path, 10_000).unwrap();
    for record in records {
        journal
            .append(&Event::decode(&record.to_string()).unwrap())
            .unwrap();
    }
}

/// Records of all three versions in one journal, with the request as the
/// last row of the first page and its answer as the first of the next.
#[test]
fn a_request_and_its_answer_join_across_a_page_of_mixed_versions() {
    let old = json!({"version":1,"source":"guard","id":"legacy","evidence":"ref",
        "occurred":{"clock":"unix","ns":1,"precision_ns":1},
        "collected":{"clock":"unix","ns":1,"precision_ns":1},
        "quality":"observed","kind":"decision","verdict":"allow"});
    let plain = |i: usize| {
        with(old.clone(), |v| {
            v["version"] = json!(2);
            v["id"] = json!(format!("auto-{i}"));
        })
    };
    for filler in [253, 254, 255] {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("journal.db");
        let mut records = vec![old.clone()];
        records.extend((0..filler).map(plain));
        records.extend([ask(), allow()]);
        store(&path, &records);
        let before = std::fs::read(&path).unwrap();

        let out = Command::new(BIN)
            .args([
                "replay",
                "--journal",
                path.to_str().unwrap(),
                "--format",
                "json",
            ])
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let report: Value = serde_json::from_slice(&out.stdout).unwrap();
        let total = filler + 3;
        assert_eq!(
            report["input"],
            json!({"records":total,"skipped":0,"legacy":0,"rejected":0,"evicted":0}),
            "{filler}"
        );
        assert_eq!(report["integrity"][0]["verified"], true);
        assert_eq!(report["integrity"][0]["records"], total);
        assert_eq!(report["complete"], true);
        assert_eq!(report["approvals"].as_array().unwrap().len(), 1);
        assert_eq!(report["approvals"][0]["actor_id"], "user1");
        assert_eq!(report["approvals"][0]["ask"], "guard/q");
        assert_eq!(
            std::fs::read(&path).unwrap(),
            before,
            "the journal file changed"
        );
    }
}

fn replay_bytes(content: &[u8]) -> Value {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("events.jsonl");
    std::fs::write(&file, content).unwrap();
    let out = Command::new(BIN)
        .args([
            "replay",
            "--events",
            file.to_str().unwrap(),
            "--format",
            "json",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout).unwrap()
}

/// Whether the journal imports `content` as one audit line.
fn imports(content: &[u8]) -> bool {
    let dir = tempfile::tempdir().unwrap();
    let mut journal = Journal::open_for_import(dir.path().join("import.db"), 100).unwrap();
    journal.import_audit("batch", content).is_ok()
}

/// The journal import and the replay read the same bytes the same way: the
/// 64 KiB limit applies to the line without its one line ending, and a line
/// ending is removed once.
#[test]
fn import_and_replay_agree_on_the_same_bytes_at_the_size_limit() {
    const LIMIT: usize = 64 * 1024;
    let audit = r#"{"layer":"llm-proxy","subject":"read","verdict":"allow","reason":null}"#;
    // (line length before the ending, ending, an audit line?)
    let mut cases = Vec::new();
    for (ending, at_limit) in [
        (&b"\n"[..], true),
        (b"\r\n", true),
        // The second carriage return is part of the line, which is then one
        // byte over.
        (b"\r\r\n", false),
        // No line feed: nothing is removed.
        (b"\r", false),
        (b"", true),
    ] {
        cases.push((LIMIT - 1, ending, true));
        cases.push((LIMIT, ending, at_limit));
        cases.push((LIMIT + 1, ending, false));
    }
    for (length, ending, expected) in cases {
        let mut content = audit.as_bytes().to_vec();
        content.resize(length, b' ');
        content.extend_from_slice(ending);
        let name = format!("{length} bytes + {ending:?}");
        assert_eq!(imports(&content), expected, "import: {name}");
        let report = replay_bytes(&content);
        let (legacy, rejected) = if expected { (1, 0) } else { (0, 1) };
        assert_eq!(
            report["input"],
            json!({"records":0,"skipped":1,"legacy":legacy,"rejected":rejected,"evicted":0}),
            "replay: {name}"
        );
        assert_eq!(report["complete"], expected, "replay: {name}");
    }
}

/// A line too long to be anything is one rejected line, whatever follows it,
/// and the request beside it may have had its answer there.
#[test]
fn an_overlong_line_is_rejected_once_and_the_lines_after_it_are_read() {
    let audit = r#"{"layer":"llm-proxy","subject":"read","verdict":"allow","reason":null}"#;
    let mut content = ask().to_string().into_bytes();
    content.push(b'\n');
    content.extend(vec![b'x'; 300_000]);
    content.push(b'\n');
    content.extend_from_slice(audit.as_bytes());
    content.extend_from_slice(b"\r\n\r\n   \n");
    let report = replay_bytes(&content);
    assert_eq!(
        report["input"],
        json!({"records":1,"skipped":2,"legacy":1,"rejected":1,"evicted":0})
    );
    assert_eq!(report["complete"], false);
    assert_eq!(report["approvals"][0]["answer_may_be_unread"], true);
    // Bytes that are not text are a rejected line, not a failed replay.
    let report = replay_bytes(&[b'{', 0xff, 0xfe, b'}', b'\n']);
    assert_eq!(
        (&report["input"]["rejected"], &report["complete"]),
        (&json!(1), &json!(false))
    );
}
