//! Tool executions read from OTLP/JSON trace exports.

use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::{json, Value};

const BIN: &str = env!("CARGO_BIN_EXE_pasu-analyze");
const COLLECTED: &str = "1800000000000000000";
const TRACE: &str = "5b8efff798038103d269b633813fc60c";

fn replay(args: &[&str]) -> (bool, String, String) {
    let out = Command::new(BIN).arg("replay").args(args).output().unwrap();
    (
        out.status.success(),
        String::from_utf8(out.stdout).unwrap(),
        String::from_utf8(out.stderr).unwrap(),
    )
}

fn text(key: &str, value: &str) -> Value {
    json!({"key": key, "value": {"stringValue": value}})
}

/// An `execute_tool` span as semantic-conventions-genai 0.1.0 names it, with
/// the arguments and the result an application may choose to export.
fn tool_span(span: &str, tool: &str, call: &str) -> Value {
    json!({
        "traceId": TRACE,
        "spanId": span,
        "name": format!("execute_tool {tool}"),
        "startTimeUnixNano": "1797389853733146705",
        "endTimeUnixNano": "1797389853833146705",
        "attributes": [
            text("gen_ai.operation.name", "execute_tool"),
            text("gen_ai.tool.name", tool),
            text("gen_ai.tool.call.id", call),
            text("gen_ai.tool.call.arguments", r#"{"password":"synthetic-secret"}"#),
            text("gen_ai.tool.call.result", "synthetic-result"),
        ],
    })
}

fn export(run: Option<&str>, spans: Vec<Value>) -> String {
    let resource: Vec<Value> = run
        .map(|run| text("pasu.run.id", run))
        .into_iter()
        .collect();
    json!({"resourceSpans": [{
        "resource": {"attributes": resource},
        "scopeSpans": [{"scope": {"name": "agent"}, "spans": spans}],
    }]})
    .to_string()
}

fn write(dir: &Path, name: &str, content: &str) -> PathBuf {
    let path = dir.join(name);
    std::fs::write(&path, content).unwrap();
    path
}

fn otlp(paths: &[&Path], more: &[&str]) -> (bool, Value, String) {
    let mut args = vec!["--otlp-collected-unix-ns", COLLECTED, "--format", "json"];
    for path in paths {
        args.extend(["--otlp-json", path.to_str().unwrap()]);
    }
    args.extend(more);
    let (ok, stdout, stderr) = replay(&args);
    let report = serde_json::from_str(&stdout).unwrap_or(Value::Null);
    (ok, report, stderr)
}

/// The launcher records of one run, so a span's claim has something to meet.
fn run_records(dir: &Path) -> PathBuf {
    let scope = json!({"host":"h","boot":"b","cgroup":7,"generation":1});
    let record = |id: &str, kind: &str, ns: u64| {
        json!({"version":2,"source":"pasu.run","id":id,"evidence":"launcher",
            "occurred":{"clock":"boot","ns":ns,"precision_ns":1},
            "collected":{"clock":"unix","ns":5,"precision_ns":1},
            "quality":"observed","kind":kind,"scope":scope,"claimed_run":"run-1"})
        .to_string()
    };
    write(
        dir,
        "run.jsonl",
        &format!(
            "{}\n{}\n",
            record("s", "run_start", 100),
            record("e", "run_end", 900)
        ),
    )
}

#[test]
fn a_file_alone_is_enough_and_replays_to_the_same_bytes() {
    let dir = tempfile::tempdir().unwrap();
    let file = write(
        dir.path(),
        "trace.json",
        &export(
            Some("run-1"),
            vec![
                tool_span("00f067aa0ba902b7", "read_file", "call_1"),
                json!({"traceId": TRACE, "spanId": "00f067aa0ba902b8", "name": "chat",
                    "attributes": [text("gen_ai.operation.name", "chat")]}),
            ],
        ),
    );
    let args = [
        "--otlp-json",
        file.to_str().unwrap(),
        "--otlp-collected-unix-ns",
        COLLECTED,
        "--format",
        "json",
    ];
    let (ok, first, stderr) = replay(&args);
    assert!(ok, "{stderr}");
    assert_eq!(replay(&args).1, first);

    let report: Value = serde_json::from_str(&first).unwrap();
    let size = std::fs::metadata(&file).unwrap().len();
    assert_eq!(
        report["input"]["otlp"],
        json!({"source":"app.otlp","files":1,"bytes":size,
            "tool_requests":1,"other_spans":1,"rejected":0,"duplicates":0,"conflicts":0,
            "duplicates_between_files":0,"malformed":0,
            "inputs":[{"path":file.to_str().unwrap(),"bytes":size,"tool_requests":1,
                "other_spans":1,"rejected":0,"malformed":0,"duplicates":0}]})
    );
    assert_eq!(report["input"]["records"], 1);
    // No launcher recorded the run the span names: the claim stays a claim.
    assert_eq!(report["incidents"], json!([]));
    assert_eq!(
        report["notes"],
        json!([{"kind":"unrecorded_run","run":"run-1"}])
    );
    // What the application exported besides names is never read or printed.
    assert!(!first.contains("synthetic-secret") && !first.contains("synthetic-result"));
}

#[test]
fn a_span_is_a_reference_for_its_run_and_confirms_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let run = run_records(dir.path());
    let file = write(
        dir.path(),
        "trace.json",
        &export(
            Some("run-1"),
            vec![tool_span("00f067aa0ba902b7", "read_file", "call_1")],
        ),
    );
    let (ok, report, stderr) = otlp(&[&file], &["--events", run.to_str().unwrap()]);
    assert!(ok, "{stderr}");
    let incident = &report["incidents"][0];
    assert_eq!(incident["run"], "run-1");
    assert_eq!(
        incident["references"],
        json!([{"call":"run-1/call_1","decisions":[],
            "requests":[format!("app.otlp/{TRACE}:00f067aa0ba902b7")]}])
    );
    // A request is no host action: no membership and no cause come from it.
    assert_eq!(incident["memberships"], json!([]));
    assert_eq!(incident["causes"], json!([]));
}

#[test]
fn an_exact_repeat_is_dropped_and_a_differing_one_is_a_conflict() {
    let dir = tempfile::tempdir().unwrap();
    let span = || tool_span("00f067aa0ba902b7", "read_file", "call_1");
    let first = write(
        dir.path(),
        "a.json",
        &export(Some("run-1"), vec![span(), span()]),
    );
    let again = write(dir.path(), "b.json", &export(Some("run-1"), vec![span()]));
    let (ok, report, stderr) = otlp(&[&first, &again], &[]);
    assert!(ok, "{stderr}");
    assert_eq!(report["input"]["otlp"]["tool_requests"], 3);
    assert_eq!(report["input"]["otlp"]["duplicates"], 2);
    assert_eq!(report["input"]["otlp"]["conflicts"], 0);
    assert_eq!(report["input"]["records"], 1);
    assert_eq!(
        report["notes"],
        json!([{"kind":"unrecorded_run","run":"run-1"}])
    );

    // The same trace and span identifier with another tool, another call
    // identifier or another run claim is a different record.
    for other in [
        export(
            Some("run-1"),
            vec![tool_span("00f067aa0ba902b7", "delete_file", "call_1")],
        ),
        export(
            Some("run-1"),
            vec![tool_span("00f067aa0ba902b7", "read_file", "call_2")],
        ),
        export(Some("run-2"), vec![span()]),
    ] {
        let differing = write(dir.path(), "c.json", &other);
        let (ok, report, _) = otlp(&[&first, &differing], &[]);
        assert!(ok);
        assert_eq!(report["input"]["otlp"]["conflicts"], 2);
        let key = format!("app.otlp/{TRACE}:00f067aa0ba902b7");
        assert_eq!(report["notes"], json!([{"kind":"conflict","record":key}]));
        assert_eq!(report["complete"], false);
        // Neither version is used for anything.
        assert_eq!(report["incidents"], json!([]));
    }
}

#[test]
fn the_same_call_identifier_in_two_runs_attaches_to_neither() {
    let dir = tempfile::tempdir().unwrap();
    let a = write(
        dir.path(),
        "a.json",
        &export(
            Some("run-1"),
            vec![tool_span("00f067aa0ba902b7", "read_file", "call_1")],
        ),
    );
    let b = write(
        dir.path(),
        "b.json",
        &export(
            Some("run-2"),
            vec![tool_span("00f067aa0ba902b9", "read_file", "call_1")],
        ),
    );
    let (ok, report, _) = otlp(&[&a, &b], &[]);
    assert!(ok);
    assert_eq!(report["input"]["records"], 2);
    assert_eq!(report["input"]["otlp"]["conflicts"], 0);
    let notes = report["notes"].as_array().unwrap();
    assert!(
        notes.contains(&json!({"kind":"ambiguous_call","call":"call_1"})),
        "{notes:?}"
    );
}

#[test]
fn spans_that_cannot_be_used_are_counted_apart() {
    let dir = tempfile::tempdir().unwrap();
    let mut no_time = tool_span("00f067aa0ba902b1", "read_file", "call_1");
    no_time.as_object_mut().unwrap().remove("startTimeUnixNano");
    let mut no_span_id = tool_span("0000000000000000", "read_file", "call_2");
    no_span_id["traceId"] = json!(TRACE);
    // Another spelling of the operation and of the tool name.
    let old_names = json!({"traceId": TRACE, "spanId": "00f067aa0ba902b3",
        "startTimeUnixNano": "1797389853733146705",
        "attributes": [text("gen_ai.operation", "execute_tool"), text("tool.name", "read_file")]});
    let misnamed_tool = json!({"traceId": TRACE, "spanId": "00f067aa0ba902b4",
        "startTimeUnixNano": "1797389853733146705",
        "attributes": [text("gen_ai.operation.name", "execute_tool"),
            text("tool.name", "read_file")]});
    let open = {
        let mut span = tool_span("00f067aa0ba902b5", "read_file", "call_5");
        span.as_object_mut().unwrap().remove("endTimeUnixNano");
        span
    };
    let file = write(
        dir.path(),
        "trace.json",
        &export(
            None,
            vec![no_time, no_span_id, old_names, misnamed_tool, open],
        ),
    );
    let (ok, report, stderr) = otlp(&[&file], &[]);
    assert!(ok, "{stderr}");
    let seen = &report["input"]["otlp"];
    assert_eq!(
        (&seen["rejected"], &seen["other_spans"]),
        (&json!(3), &json!(1))
    );
    // A span still open is used, as the instant it began.
    assert_eq!(seen["tool_requests"], 1);
}

#[test]
fn input_that_is_not_one_trace_export_is_refused_by_name_only() {
    let dir = tempfile::tempdir().unwrap();
    let span = tool_span("00f067aa0ba902b7", "read_file", "call_1").to_string();
    let line = export(None, vec![]);
    let cases = [
        ("empty.json", String::new()),
        (
            "broken.json",
            r#"{"resourceSpans": [{"password":"synthetic-secret""#.to_string(),
        ),
        ("no-spans.json", json!({"resourceLogs": []}).to_string()),
        ("array.json", format!("[{line}]")),
        ("lines.jsonl", format!("{line}\n{line}\n")),
        ("span-only.json", span),
    ];
    for (name, content) in cases {
        let file = write(dir.path(), name, &content);
        let (ok, _, stderr) = otlp(&[&file], &[]);
        assert!(!ok, "{name} was accepted");
        assert!(
            stderr.contains(name) && stderr.contains("resourceSpans"),
            "{stderr}"
        );
        assert!(!stderr.contains("synthetic-secret"), "{stderr}");
    }
    let binary = dir.path().join("trace.bin");
    std::fs::write(&binary, [0xff, 0xfe, 0x00, 0x0a]).unwrap();
    let (ok, _, stderr) = otlp(&[&binary], &[]);
    assert!(!ok && stderr.contains("not UTF-8"), "{stderr}");
    let (ok, _, stderr) = otlp(&[&dir.path().join("missing.json")], &[]);
    assert!(!ok && stderr.contains("missing.json"), "{stderr}");

    // An export with no spans is valid and holds nothing.
    let none = write(dir.path(), "none.json", &line);
    let (ok, report, _) = otlp(&[&none], &[]);
    assert!(ok);
    assert_eq!(report["input"]["otlp"]["tool_requests"], 0);
}

/// A valid export padded with whitespace to an exact size.
fn sized(dir: &Path, name: &str, bytes: usize) -> PathBuf {
    let mut content = export(None, vec![]);
    content.push_str(&" ".repeat(bytes - content.len()));
    write(dir, name, &content)
}

#[test]
fn sizes_are_limited_before_anything_is_parsed() {
    const FILE: usize = 16 * 1024 * 1024;
    let dir = tempfile::tempdir().unwrap();
    let at_limit = sized(dir.path(), "limit.json", FILE);
    let (ok, report, stderr) = otlp(&[&at_limit], &[]);
    assert!(ok, "{stderr}");
    assert_eq!(report["input"]["otlp"]["bytes"], FILE);

    // One byte more is refused, although it would parse.
    let over = sized(dir.path(), "over.json", FILE + 1);
    let (ok, _, stderr) = otlp(&[&over], &[]);
    assert!(!ok);
    assert!(
        stderr.contains("over.json") && stderr.contains("16777216"),
        "{stderr}"
    );

    // Four files at the limit fill the total exactly. A fifth is refused.
    let small = sized(dir.path(), "small.json", 256);
    let four = [at_limit.as_path(); 4];
    let (ok, report, stderr) = otlp(&four, &[]);
    assert!(ok, "{stderr}");
    assert_eq!(report["input"]["otlp"]["bytes"], 4 * FILE);
    let mut five = four.to_vec();
    five.push(&small);
    let (ok, _, stderr) = otlp(&five, &[]);
    assert!(!ok);
    assert!(
        stderr.contains("small.json") && stderr.contains("67108864"),
        "{stderr}"
    );
}

#[test]
fn the_collection_time_is_given_and_never_guessed() {
    let dir = tempfile::tempdir().unwrap();
    let file = write(dir.path(), "trace.json", &export(None, vec![]));
    let (ok, _, stderr) = replay(&["--otlp-json", file.to_str().unwrap()]);
    assert!(!ok);
    assert!(stderr.contains("--otlp-collected-unix-ns"), "{stderr}");
}

#[test]
fn the_otlp_source_cannot_be_trusted_as_a_launcher_or_a_broker() {
    let dir = tempfile::tempdir().unwrap();
    let file = write(dir.path(), "trace.json", &export(None, vec![]));
    // Nor a host collector's, nor a guard's that states what was allowed.
    for flag in [
        "--launcher",
        "--broker",
        "--host-source",
        "--authorization-source",
    ] {
        let (ok, _, stderr) = otlp(&[&file], &[flag, "app.otlp"]);
        assert!(!ok, "{flag}");
        assert!(
            stderr.contains("cannot be a --launcher, a --broker"),
            "{stderr}"
        );
    }
    // A file cannot name its own source either: launcher records inside an
    // export are not records at all.
    let forged = json!({"resourceSpans": [], "version": 2, "source": "pasu.run",
        "id": "s", "kind": "run_start", "claimed_run": "run-1"});
    let file = write(dir.path(), "forged.json", &forged.to_string());
    let (ok, report, _) = otlp(&[&file], &[]);
    assert!(ok);
    assert_eq!(report["input"]["records"], 0);
    assert_eq!(report["incidents"], json!([]));
}

#[test]
fn a_replay_without_otlp_input_prints_no_otlp_section() {
    let dir = tempfile::tempdir().unwrap();
    let run = run_records(dir.path());
    let (ok, stdout, _) = replay(&["--events", run.to_str().unwrap(), "--format", "json"]);
    assert!(ok);
    let report: Value = serde_json::from_str(&stdout).unwrap();
    assert!(report["input"].get("otlp").is_none());
    let (_, text, _) = replay(&["--events", run.to_str().unwrap()]);
    assert!(!text.contains("OTLP"));
}

/// Exports a real agent framework produced, kept in
/// `SPEC/experiments/genai-spans`. What each instrumentation fills on its
/// own and what needs extra code is recorded there.
#[test]
fn exports_of_a_real_framework_replay_as_their_record_says() {
    let fixtures =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../SPEC/experiments/genai-spans/fixtures");
    // (file, other spans, call reference)
    let expected = [
        ("contrib-v2.json", 7, None),
        ("contrib-v2-call-id.json", 7, Some("call_synthetic_1")),
        ("openllmetry.json", 4, None),
        ("openllmetry-call-id.json", 4, Some("call_synthetic_1")),
    ];
    for (name, other, call) in expected {
        let file = fixtures.join(name);
        let content = std::fs::read_to_string(&file).unwrap();
        // Nothing a fixture keeps is conversation content.
        for kept in [
            "synthetic-result",
            "/srv/records",
            "Use the tool",
            "read the file",
        ] {
            assert!(!content.contains(kept), "{name} keeps {kept:?}");
        }
        let (ok, report, stderr) = otlp(&[&file], &[]);
        assert!(ok, "{name}: {stderr}");
        let seen = &report["input"]["otlp"];
        assert_eq!(
            (
                &seen["tool_requests"],
                &seen["other_spans"],
                &seen["rejected"]
            ),
            (&json!(1), &json!(other), &json!(0)),
            "{name}"
        );

        // With the launcher's records the span becomes a reference for the
        // run it claims, when and only when it carries a call identifier.
        let dir = tempfile::tempdir().unwrap();
        let run = run_records(dir.path());
        let (ok, report, _) = otlp(&[&file], &["--events", run.to_str().unwrap()]);
        assert!(ok);
        let references = report["incidents"][0]["references"].as_array().unwrap();
        match call {
            Some(call) => {
                assert_eq!(references.len(), 1, "{name}");
                assert_eq!(references[0]["call"], format!("run-1/{call}"), "{name}");
            }
            None => assert!(references.is_empty(), "{name}: {references:?}"),
        }
        assert_eq!(report["incidents"][0]["causes"], json!([]), "{name}");
    }
}

/// A record of source `app.otlp` that an earlier collection already wrote to
/// a record file, as a line.
fn recorded(id: &str, evidence: &str) -> String {
    json!({"version":2,"source":"app.otlp","id":id,"evidence":evidence,
        "occurred":{"clock":"unix","ns":10,"precision_ns":1},
        "collected":{"clock":"unix","ns":20,"precision_ns":1},
        "quality":"observed","kind":"tool_request","target":{"tool":"read_file"}})
    .to_string()
}

const EMPTY: &str = r#"{"resourceSpans":[]}"#;

/// An export with nothing in it adds nothing to the counts of OTLP input,
/// whatever the record files hold under the same source name.
#[test]
fn an_empty_export_counts_nothing_of_what_record_files_hold() {
    let dir = tempfile::tempdir().unwrap();
    let empty = write(dir.path(), "empty.json", EMPTY);
    let id = format!("{TRACE}:00f067aa0ba902b7");
    let cases = [
        ("same.jsonl", [recorded(&id, "a"), recorded(&id, "a")]),
        ("differ.jsonl", [recorded(&id, "a"), recorded(&id, "b")]),
    ];
    for (name, lines) in cases {
        let events = write(dir.path(), name, &format!("{}\n{}\n", lines[0], lines[1]));
        let events = events.to_str().unwrap();
        let (ok, report, stderr) = otlp(&[&empty], &["--events", events]);
        assert!(ok, "{stderr}");
        let seen = &report["input"]["otlp"];
        assert_eq!(
            (
                &seen["tool_requests"],
                &seen["duplicates"],
                &seen["conflicts"]
            ),
            (&json!(0), &json!(0), &json!(0)),
            "{name}"
        );
        // And nothing else of the replay differs from one without the file.
        let (ok, stdout, stderr) = replay(&["--events", events, "--format", "json"]);
        assert!(ok, "{stderr}");
        let mut alone: Value = serde_json::from_str(&stdout).unwrap();
        let mut mixed = report;
        mixed["input"].as_object_mut().unwrap().remove("otlp");
        alone["input"].as_object_mut().unwrap().remove("otlp");
        assert_eq!(mixed, alone, "{name}");
    }
}

/// A span of an export and a line of a record file that share an identifier
/// and differ: the analysis says so, and the counts of OTLP input do not.
#[test]
fn a_conflict_with_a_record_file_is_the_analysis_and_not_the_file_count() {
    let dir = tempfile::tempdir().unwrap();
    let file = write(
        dir.path(),
        "trace.json",
        &export(
            None,
            vec![tool_span("00f067aa0ba902b7", "read_file", "call_1")],
        ),
    );
    let events = write(
        dir.path(),
        "old.jsonl",
        &format!(
            "{}\n",
            recorded(&format!("{TRACE}:00f067aa0ba902b7"), "older")
        ),
    );
    let (ok, report, stderr) = otlp(&[&file], &["--events", events.to_str().unwrap()]);
    assert!(ok, "{stderr}");
    let seen = &report["input"]["otlp"];
    assert_eq!(
        (
            &seen["tool_requests"],
            &seen["duplicates"],
            &seen["conflicts"]
        ),
        (&json!(1), &json!(0), &json!(0))
    );
    assert_eq!(report["input"]["records"], 2);
    assert_eq!(report["complete"], false, "{report}");
}

/// Parts of an export that are not what a trace export holds there are
/// counted, and never taken for an export with nothing in it.
#[test]
fn a_structure_that_is_not_a_trace_export_is_not_an_empty_one() {
    let dir = tempfile::tempdir().unwrap();
    let span = tool_span("00f067aa0ba902b7", "read_file", "call_1");
    let cases = [
        (
            "spans",
            json!({"resourceSpans":[{"scopeSpans":[{"spans":{"0": span}}]}]}),
            1,
        ),
        (
            "scopes",
            json!({"resourceSpans":[{"scopeSpans":"none"}]}),
            1,
        ),
        ("resource", json!({"resourceSpans":[7, "x"]}), 2),
        ("scope", json!({"resourceSpans":[{"scopeSpans":[null]}]}), 1),
        (
            "span",
            json!({"resourceSpans":[{"scopeSpans":[{"spans":[3, span]}]}]}),
            1,
        ),
    ];
    for (name, body, malformed) in cases {
        let file = write(dir.path(), &format!("{name}.json"), &body.to_string());
        let (ok, report, stderr) = otlp(&[&file], &[]);
        assert!(ok, "{name}: {stderr}");
        assert_eq!(report["input"]["otlp"]["malformed"], malformed, "{name}");
        assert_eq!(report["complete"], false, "{name}");
        let (ok, text, _) = replay(&[
            "--otlp-collected-unix-ns",
            COLLECTED,
            "--otlp-json",
            file.to_str().unwrap(),
        ]);
        assert!(ok);
        assert!(
            text.contains(&format!("{malformed} part(s) MALFORMED")),
            "{text}"
        );
        assert!(text.contains("INCOMPLETE"), "{text}");
        assert!(!text.contains("synthetic"), "{text}");
    }
    // What is left out is nothing, and that is whole.
    for body in [
        EMPTY,
        r#"{"resourceSpans":[{}]}"#,
        r#"{"resourceSpans":[{"scopeSpans":[{}]}]}"#,
    ] {
        let file = write(dir.path(), "nothing.json", body);
        let (ok, report, stderr) = otlp(&[&file], &[]);
        assert!(ok, "{stderr}");
        assert_eq!(report["input"]["otlp"]["malformed"], 0, "{body}");
        assert_eq!(report["complete"], true, "{body}");
    }
}

/// A tool execution that could not be used was not read. The result says
/// it is not whole, in both forms.
#[test]
fn a_rejected_tool_execution_makes_the_result_incomplete() {
    let dir = tempfile::tempdir().unwrap();
    let mut no_time = tool_span("00f067aa0ba902b1", "read_file", "call_1");
    no_time.as_object_mut().unwrap().remove("startTimeUnixNano");
    let file = write(dir.path(), "trace.json", &export(None, vec![no_time]));
    let (ok, report, stderr) = otlp(&[&file], &[]);
    assert!(ok, "{stderr}");
    assert_eq!(report["input"]["otlp"]["rejected"], 1);
    assert_eq!(report["complete"], false);
    let (_, summary, _) = replay(&[
        "--otlp-collected-unix-ns",
        COLLECTED,
        "--otlp-json",
        file.to_str().unwrap(),
    ]);
    assert!(
        summary.contains("1 REJECTED") && summary.contains("INCOMPLETE"),
        "{summary}"
    );
    // A span of another kind is not a loss.
    let other = json!({"traceId": TRACE, "spanId": "00f067aa0ba902b3",
        "startTimeUnixNano": "1", "attributes": [text("gen_ai.operation.name", "chat")]});
    let file = write(dir.path(), "other.json", &export(None, vec![other]));
    let (_, report, _) = otlp(&[&file], &[]);
    assert_eq!(report["complete"], true);
}

/// A collection time no record can hold is refused as the option it is,
/// before any input is opened.
#[test]
fn a_collection_time_no_record_can_hold_is_refused_before_any_input() {
    let dir = tempfile::tempdir().unwrap();
    let missing = dir.path().join("not-there.json");
    let never = dir.path().join("not-there.jsonl");
    let (ok, stdout, stderr) = replay(&[
        "--events",
        never.to_str().unwrap(),
        "--otlp-json",
        missing.to_str().unwrap(),
        "--otlp-collected-unix-ns",
        "18446744073709551615",
    ]);
    assert!(!ok);
    assert_eq!(stdout, "");
    assert!(stderr.contains("--otlp-collected-unix-ns"), "{stderr}");
    assert!(!stderr.contains("not-there"), "{stderr}");
}

/// Each file is counted under the path it was given by, apart from the
/// source name every one of them shares.
#[test]
fn each_file_is_counted_under_its_own_path() {
    let dir = tempfile::tempdir().unwrap();
    let span = || tool_span("00f067aa0ba902b7", "read_file", "call_1");
    let mut no_time = tool_span("00f067aa0ba902b1", "read_file", "call_2");
    no_time.as_object_mut().unwrap().remove("startTimeUnixNano");
    let first = write(dir.path(), "first.json", &export(None, vec![span()]));
    let second = write(
        dir.path(),
        "second.json",
        &export(None, vec![span(), no_time]),
    );
    let empty = write(dir.path(), "empty.json", EMPTY);
    let (ok, report, stderr) = otlp(&[&first, &second, &empty], &[]);
    assert!(ok, "{stderr}");
    let seen = &report["input"]["otlp"];
    let rows: Vec<_> = seen["inputs"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| {
            (
                i["path"].as_str().unwrap().to_string(),
                i["tool_requests"].as_u64().unwrap(),
                i["duplicates"].as_u64().unwrap(),
                i["rejected"].as_u64().unwrap(),
            )
        })
        .collect();
    let path = |p: &Path| p.to_str().unwrap().to_string();
    assert_eq!(
        rows,
        [
            (path(&first), 1, 0, 0),
            (path(&second), 1, 0, 1),
            (path(&empty), 0, 0, 0)
        ]
    );
    assert_eq!(seen["source"], "app.otlp");
    assert_eq!(
        (&seen["files"], &seen["duplicates"]),
        (&json!(3), &json!(1))
    );
    assert_eq!(seen["duplicates_between_files"], 1);
    assert_eq!(report["input"]["records"], 1);
}

/// The order the inputs are read in changes no count and no finding.
#[test]
fn the_order_of_the_inputs_changes_nothing() {
    use pasu_analyze::{report, Input};
    use pasu_correlation::{analyze, Limits, Trust};
    let dir = tempfile::tempdir().unwrap();
    let id = format!("{TRACE}:00f067aa0ba902b7");
    let events = write(
        dir.path(),
        "old.jsonl",
        &format!(
            "{}\n{}\nnot a record\n",
            recorded(&id, "a"),
            recorded(&id, "a")
        ),
    );
    let journal = dir.path().join("j.db");
    {
        let mut j = pasu_journal::Journal::open(&journal, 1_000_000).unwrap();
        let line = recorded(&format!("{TRACE}:00f067aa0ba902b8"), "j");
        j.append(&pasu_events::Event::decode(&line).unwrap())
            .unwrap();
    }
    let mut no_time = tool_span("00f067aa0ba902b1", "read_file", "call_2");
    no_time.as_object_mut().unwrap().remove("startTimeUnixNano");
    let one = write(
        dir.path(),
        "one.json",
        &export(
            None,
            vec![
                tool_span("00f067aa0ba902b7", "read_file", "call_1"),
                no_time,
            ],
        ),
    );
    let two = write(
        dir.path(),
        "two.json",
        &export(
            None,
            vec![tool_span("00f067aa0ba902b8", "write_file", "call_3")],
        ),
    );
    let empty = write(dir.path(), "empty.json", EMPTY);
    let collected: u64 = COLLECTED.parse().unwrap();
    let read = |order: &[u8]| {
        let mut input = Input::default();
        for step in order {
            match step {
                b'e' => input.read_events(&events).unwrap(),
                b'j' => input.read_journal(&journal).unwrap(),
                b'1' => input.read_otlp(&one, collected).unwrap(),
                b'2' => input.read_otlp(&two, collected).unwrap(),
                _ => input.read_otlp(&empty, collected).unwrap(),
            }
        }
        let trust = Trust {
            launchers: &[],
            brokers: &[],
            ..Trust::default()
        };
        let analysis = analyze(&input.records, trust, Limits { records: 10_000 });
        let mut out = report(&input, &analysis);
        // The per-file rows follow the order given. Everything else is one.
        let mut rows = out["input"]["otlp"]["inputs"]
            .take()
            .as_array()
            .unwrap()
            .clone();
        rows.sort_by_key(|row| row["path"].as_str().unwrap().to_string());
        (out, rows)
    };
    let first = read(b"ej120");
    assert_eq!(first.0["input"]["otlp"]["conflicts"], 0);
    assert_eq!(first.0["input"]["otlp"]["rejected"], 1);
    assert_eq!(first.0["complete"], false);
    for order in [&b"021je"[..], b"1e0j2", b"2j1e0"] {
        assert_eq!(read(order), first, "{}", String::from_utf8_lossy(order));
    }
    // And the same input read again is the same result.
    assert_eq!(read(b"ej120"), first);
}

/// The same tool execution in two files is a repeat between the files and a
/// repeat of neither file. Each file's own count is of what it holds twice
/// itself, so it is the same whichever file is read first.
#[test]
fn a_repeat_between_files_is_counted_apart_from_a_repeat_within_one() {
    let dir = tempfile::tempdir().unwrap();
    let span = || tool_span("00f067aa0ba902b7", "read_file", "call_1");
    let mut no_time = tool_span("00f067aa0ba902b1", "read_file", "call_2");
    no_time.as_object_mut().unwrap().remove("startTimeUnixNano");
    let mut differs = span();
    differs["attributes"][1] = text("gen_ai.tool.name", "write_file");
    let once = export(None, vec![span()]);
    let twice = export(None, vec![span(), span()]);
    let old = write(
        dir.path(),
        "old.jsonl",
        &format!(
            "{}\n",
            recorded(&format!("{TRACE}:00f067aa0ba902b7"), "older")
        ),
    );
    // (files, total duplicates, between files, conflicts, each file's own)
    type Case<'a> = (&'a [(&'a str, String)], u64, u64, u64, &'a [u64]);
    let cases: [Case; 5] = [
        (
            &[("a.json", once.clone()), ("b.json", once.clone())],
            1,
            1,
            0,
            &[0, 0],
        ),
        (
            &[("a.json", twice.clone()), ("b.json", once.clone())],
            2,
            1,
            0,
            &[1, 0],
        ),
        (
            &[("a.json", twice.clone()), ("b.json", twice.clone())],
            3,
            1,
            0,
            &[1, 1],
        ),
        (
            &[
                ("a.json", twice),
                ("b.json", EMPTY.to_string()),
                ("c.json", once.clone()),
            ],
            2,
            1,
            0,
            &[1, 0, 0],
        ),
        (
            &[
                ("a.json", export(None, vec![span(), no_time])),
                ("b.json", export(None, vec![differs, span()])),
            ],
            1,
            1,
            2,
            &[0, 0],
        ),
    ];
    for (n, (files, total, between, conflicts, own)) in cases.into_iter().enumerate() {
        let paths: Vec<PathBuf> = files
            .iter()
            .map(|(name, body)| write(dir.path(), name, body))
            .collect();
        let read = |order: Vec<&Path>, more: &[&str]| {
            let (ok, report, stderr) = otlp(&order, more);
            assert!(ok, "{stderr}");
            let seen = report["input"]["otlp"].clone();
            let mut rows: Vec<(String, u64)> = seen["inputs"]
                .as_array()
                .unwrap()
                .iter()
                .map(|i| {
                    (
                        i["path"].as_str().unwrap().to_string(),
                        i["duplicates"].as_u64().unwrap(),
                    )
                })
                .collect();
            rows.sort();
            let counts = (
                seen["duplicates"].as_u64().unwrap(),
                seen["duplicates_between_files"].as_u64().unwrap(),
                seen["conflicts"].as_u64().unwrap(),
            );
            (
                counts,
                rows.into_iter().map(|row| row.1).collect::<Vec<_>>(),
                report["input"]["records"].clone(),
            )
        };
        let forward: Vec<&Path> = paths.iter().map(PathBuf::as_path).collect();
        let backward: Vec<&Path> = forward.iter().rev().copied().collect();
        let first = read(forward.clone(), &[]);
        assert_eq!(first.0, (total, between, conflicts), "case {n}");
        assert_eq!(first.1, own, "case {n}");
        assert_eq!(read(backward.clone(), &[]), first, "case {n} reversed");
        // A record file's line of the same identifier changes none of them.
        let mixed = read(backward, &["--events", old.to_str().unwrap()]);
        assert_eq!(
            (mixed.0, mixed.1),
            (first.0, first.1.clone()),
            "case {n} mixed"
        );
    }
}
