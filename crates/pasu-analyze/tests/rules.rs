//! `pasu-analyze replay --rules`: an operator's rules over the records of
//! one run at a time.

use std::path::{Path, PathBuf};
use std::process::Command;

use pasu_events::Event;
use serde_json::{json, Value};

const BIN: &str = env!("CARGO_BIN_EXE_pasu-analyze");

/// A connection within ten seconds after the same process opened a file.
const OPEN_THEN_CONNECT: &str = "
rules:
  - id: open-then-connect
    version: 3
    events:
      - { as: open, kind: file_access }
      - { as: connect, kind: connect_attempt }
    relate: [{ same: entity, of: [open, connect] }]
    time: [{ from: open, to: connect, max: 10s }]
    emit: { kind: read_and_sent, entity: connect }
";

const SECOND: u64 = 1_000_000_000;

fn record(id: &str, source: &str, at: u64, cgroup: u64, extra: Value) -> Value {
    let mut out = json!({
        "version": 2, "source": source, "id": id, "evidence": format!("{source}:{id}"),
        "occurred": {"clock": "boot", "ns": at, "precision_ns": 1},
        "collected": {"clock": "unix", "ns": 1_800_000_000_000_000_000_u64, "precision_ns": 1000},
        "quality": "observed",
        "scope": {"host": "host-1", "boot": "boot-1", "cgroup": cgroup, "generation": 1},
    });
    for (key, value) in extra.as_object().unwrap() {
        out[key] = value.clone();
    }
    out
}

fn start(run: &str, cgroup: u64) -> Value {
    record(
        &format!("{run}:start"),
        "pasu.run",
        SECOND,
        cgroup,
        json!({"kind": "run_start", "claimed_run": run}),
    )
}

fn end(run: &str, cgroup: u64) -> Value {
    record(
        &format!("{run}:end"),
        "pasu.run",
        100 * SECOND,
        cgroup,
        json!({"kind": "run_end", "claimed_run": run}),
    )
}

fn open(id: &str, at: u64, cgroup: u64, pid: u32) -> Value {
    record(
        id,
        "pasu.ebpf",
        at,
        cgroup,
        json!({"kind": "file_access", "process": {"pid": pid, "start_ns": SECOND + 1},
               "target": {"path": "/srv/data/report"}}),
    )
}

fn connect(id: &str, at: u64, cgroup: u64, pid: u32) -> Value {
    record(
        id,
        "pasu.ebpf",
        at,
        cgroup,
        json!({"kind": "connect_attempt", "process": {"pid": pid, "start_ns": SECOND + 1},
               "target": {"endpoint": {"host": "192.0.2.10", "port": 443}}}),
    )
}

fn child(id: &str, at: u64, cgroup: u64, pid: u32, parent: u32) -> Value {
    record(
        id,
        "pasu.ebpf",
        at,
        cgroup,
        json!({"kind": "process_start", "process": {"pid": pid, "start_ns": SECOND + 1},
               "parent": {"pid": parent, "start_ns": SECOND + 1},
               "target": {"path": "/usr/bin/tool"}}),
    )
}

fn run(dir: &Path, rules: &[&str], records: &[Value], args: &[&str]) -> (bool, String, String) {
    let mut lines = String::new();
    for record in records {
        // Every record of these tests is one the contract accepts.
        Event::decode(&record.to_string()).unwrap();
        lines.push_str(&record.to_string());
        lines.push('\n');
    }
    let events = dir.join("events.jsonl");
    std::fs::write(&events, lines).unwrap();
    let mut command = Command::new(BIN);
    command.arg("replay").arg("--events").arg(&events);
    for (index, text) in rules.iter().enumerate() {
        let path: PathBuf = dir.join(format!("rules-{index}.yaml"));
        std::fs::write(&path, text).unwrap();
        command.arg("--rules").arg(path);
    }
    let out = command.args(args).output().unwrap();
    (
        out.status.success(),
        String::from_utf8(out.stdout).unwrap(),
        String::from_utf8(out.stderr).unwrap(),
    )
}

fn report(rules: &str, records: &[Value]) -> Value {
    let dir = tempfile::tempdir().unwrap();
    let (ok, out, err) = run(dir.path(), &[rules], records, &["--format", "json"]);
    assert!(ok, "{err}");
    serde_json::from_str(&out).unwrap()
}

fn of_run<'a>(report: &'a Value, run: &str) -> &'a Value {
    report["rule_findings"]["runs"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["run"] == run)
        .unwrap()
}

fn one_run(actions: &[Value]) -> Vec<Value> {
    let mut out = vec![start("run-1", 11), end("run-1", 11)];
    out.extend_from_slice(actions);
    out
}

#[test]
fn a_match_names_its_rule_its_process_and_every_record() {
    let records = one_run(&[
        open("o", 10 * SECOND, 11, 7),
        connect("c", 12 * SECOND, 11, 7),
    ]);
    let report = report(OPEN_THEN_CONNECT, &records);
    assert_eq!(report["rule_findings"]["engine"], "chainette/0.6.0");
    assert_eq!(
        report["rule_findings"]["rules"],
        json!([{"id": "open-then-connect", "version": 3}])
    );
    let run = of_run(&report, "run-1");
    assert_eq!(run["evaluated"], 2);
    assert_eq!(run["left_out"], 0);
    let findings = run["findings"].as_array().unwrap();
    assert_eq!(findings.len(), 1);
    let finding = &findings[0];
    assert_eq!(finding["rule"], "open-then-connect");
    assert_eq!(finding["version"], 3);
    assert_eq!(finding["kind"], "read_and_sent");
    assert_eq!(
        finding["process"],
        json!({"pid": 7, "start_ns": SECOND + 1})
    );
    assert_eq!(finding["level"], "matched");
    assert_eq!(finding["why"], json!([]));
    assert_eq!(
        finding["records"],
        json!({"open": ["pasu.ebpf/o"], "connect": ["pasu.ebpf/c"]})
    );
}

#[test]
fn the_wrong_order_and_too_long_a_wait_match_nothing() {
    for (opened, connected) in [(12, 10), (10, 21)] {
        let records = one_run(&[
            open("o", opened * SECOND, 11, 7),
            connect("c", connected * SECOND, 11, 7),
        ]);
        let report = report(OPEN_THEN_CONNECT, &records);
        assert_eq!(of_run(&report, "run-1")["findings"], json!([]));
    }
}

#[test]
fn two_runs_never_share_a_match() {
    // A rule that relates nothing but time, and one record of each kind in
    // each run. The process identifiers are the same on purpose.
    let any =
        OPEN_THEN_CONNECT.replace("    relate: [{ same: entity, of: [open, connect] }]\n", "");
    let split = [
        start("run-1", 11),
        end("run-1", 11),
        start("run-2", 22),
        end("run-2", 22),
        open("o", 10 * SECOND, 11, 7),
        connect("c", 11 * SECOND, 22, 7),
    ];
    let first = report(&any, &split);
    assert_eq!(of_run(&first, "run-1")["findings"], json!([]));
    assert_eq!(of_run(&first, "run-2")["findings"], json!([]));

    // The positive control: with both kinds in both runs, one match each.
    let mut both = split.to_vec();
    both.push(connect("c1", 11 * SECOND, 11, 7));
    both.push(open("o2", 10 * SECOND, 22, 7));
    let second = report(&any, &both);
    for (run, records) in [
        (
            "run-1",
            json!({"open": ["pasu.ebpf/o"], "connect": ["pasu.ebpf/c1"]}),
        ),
        (
            "run-2",
            json!({"open": ["pasu.ebpf/o2"], "connect": ["pasu.ebpf/c"]}),
        ),
    ] {
        let findings = of_run(&second, run)["findings"].as_array().unwrap();
        assert_eq!(findings.len(), 1, "{run}");
        assert_eq!(findings[0]["records"], records);
    }
}

#[test]
fn a_reused_process_identifier_is_another_process() {
    let mut later = connect("c", 12 * SECOND, 11, 7);
    later["process"]["start_ns"] = json!(11 * SECOND);
    let report = report(
        OPEN_THEN_CONNECT,
        &one_run(&[open("o", 10 * SECOND, 11, 7), later]),
    );
    assert_eq!(of_run(&report, "run-1")["findings"], json!([]));
}

#[test]
fn a_child_process_is_reached_over_the_spawn_link() {
    let rules = "
rules:
  - id: child-connects
    events:
      - { as: open, kind: file_access }
      - { as: connect, kind: connect_attempt }
    relate: [{ linked: spawned, from: open, to: connect, hops: 2 }]
    time: [{ from: open, to: connect, max: 10s }]
    emit: { kind: read_and_sent, entity: connect }
";
    let related = one_run(&[
        child("p1", 2 * SECOND, 11, 8, 7),
        child("p2", 3 * SECOND, 11, 9, 8),
        open("o", 10 * SECOND, 11, 7),
        connect("c", 12 * SECOND, 11, 9),
    ]);
    let found = report(rules, &related);
    assert_eq!(
        of_run(&found, "run-1")["findings"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    // Without the records that link them, the processes are unrelated. A run
    // with no spawn record is evaluated all the same.
    let unrelated: Vec<Value> = related
        .into_iter()
        .filter(|r| r["kind"] != "process_start")
        .collect();
    let found = report(rules, &unrelated);
    assert_eq!(of_run(&found, "run-1")["findings"], json!([]));
}

#[test]
fn a_match_over_a_candidate_record_is_a_candidate() {
    // What `pasu run --watch-path` records of an open: the path is as the
    // command wrote it, so the record is partial and its membership open.
    let mut partial = open("o", 10 * SECOND, 11, 7);
    partial["quality"] = json!("partial");
    let report = report(
        OPEN_THEN_CONNECT,
        &one_run(&[
            partial,
            connect("c", 12 * SECOND, 11, 7),
            open("o2", 30 * SECOND, 11, 7),
            connect("c2", 32 * SECOND, 11, 7),
        ]),
    );
    let run = of_run(&report, "run-1");
    assert_eq!(
        (&run["evaluated"], &run["candidates"]),
        (&json!(4), &json!(1))
    );
    let findings = run["findings"].as_array().unwrap();
    assert_eq!(findings.len(), 2);
    assert_eq!(findings[0]["records"]["open"], json!(["pasu.ebpf/o"]));
    assert_eq!(findings[0]["level"], "candidate");
    assert_eq!(findings[0]["why"], json!(["membership_not_confirmed"]));
    // Its neighbour rests on confirmed records alone.
    assert_eq!(findings[1]["level"], "matched");
}

#[test]
fn lost_and_refused_records_of_the_run_give_candidates() {
    let actions = [
        open("o", 10 * SECOND, 11, 7),
        connect("c", 12 * SECOND, 11, 7),
    ];
    let gap = |at: u64| {
        record(
            "g",
            "pasu.ebpf",
            at,
            11,
            json!({"kind": "gap", "quality": "partial"}),
        )
    };
    let mut other = connect("x", 60 * SECOND, 11, 7);
    let conflict = [other.clone(), {
        other["target"]["endpoint"]["port"] = json!(80);
        other
    }];
    for (more, why) in [
        // Away from both actions: their membership stays confirmed.
        (vec![gap(50 * SECOND)], json!(["records_lost"])),
        (conflict.to_vec(), json!(["records_not_used"])),
        // The control: a gap after the run says nothing about it.
        (vec![gap(200 * SECOND)], json!([])),
    ] {
        let mut records = one_run(&actions);
        records.extend(more);
        let report = report(OPEN_THEN_CONNECT, &records);
        let finding = &of_run(&report, "run-1")["findings"][0];
        assert_eq!(finding["why"], why);
        let level = if why == json!([]) {
            "matched"
        } else {
            "candidate"
        };
        assert_eq!(finding["level"], level);
    }
}

#[test]
fn a_line_that_was_not_read_gives_candidates() {
    let dir = tempfile::tempdir().unwrap();
    let records = one_run(&[
        open("o", 10 * SECOND, 11, 7),
        connect("c", 12 * SECOND, 11, 7),
    ]);
    let broken = dir.path().join("broken.jsonl");
    std::fs::write(&broken, "{\"version\": 99}\n").unwrap();
    let more = ["--format", "json", "--events", broken.to_str().unwrap()];
    let (ok, out, err) = run(dir.path(), &[OPEN_THEN_CONNECT], &records, &more);
    assert!(ok, "{err}");
    let report: Value = serde_json::from_str(&out).unwrap();
    let finding = &of_run(&report, "run-1")["findings"][0];
    assert_eq!(finding["why"], json!(["input_incomplete"]));
}

/// The worker of a call is what confirms the call of an action, so rules can
/// group by it. The call an application merely claims is no value.
#[test]
fn a_confirmed_call_is_a_value_and_a_claimed_one_is_not() {
    let rules = "
rules:
  - id: same-call
    events: [{ as: s, kinds: [connect_attempt, file_access], count: { gte: 1 }, span: 1m }]
    relate: [{ same: call, of: [s] }]
    emit: { kind: call_started, entity: s, keep: [call] }
";
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../SPEC/controls/inputs/positive-dedicated-workers.json");
    let input: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let records = input["records"].as_array().unwrap();
    let dir = tempfile::tempdir().unwrap();
    for (args, expected) in [
        (&["--format", "json", "--broker", "pasu.broker"][..], 2),
        (&["--format", "json"][..], 0),
    ] {
        let (ok, out, err) = run(dir.path(), &[rules], records, args);
        assert!(ok, "{err}");
        let report: Value = serde_json::from_str(&out).unwrap();
        let findings = of_run(&report, "run-1")["findings"].as_array().unwrap();
        assert_eq!(findings.len(), expected, "{args:?}");
    }
}

#[test]
fn an_absence_is_not_confirmed_in_a_run_with_no_end() {
    let rules = "
rules:
  - id: open-without-connect
    events:
      - { as: open, kind: file_access }
      - { as: connect, kind: connect_attempt, count: 0 }
    relate: [{ same: entity, of: [open, connect] }]
    time: [{ from: open, to: connect, max: 10s }]
    emit: { kind: read_only, entity: open }
";
    // Closed: nothing can follow, so the absence is decided.
    let closed = report(rules, &one_run(&[open("o", 95 * SECOND, 11, 7)]));
    let finding = &of_run(&closed, "run-1")["findings"][0];
    assert_eq!(finding["level"], "matched");
    assert_eq!(
        finding["records"],
        json!({"open": ["pasu.ebpf/o"], "connect": []})
    );

    // Open: a connection may still follow.
    let open_run = report(rules, &[start("run-1", 11), open("o", 95 * SECOND, 11, 7)]);
    let run = of_run(&open_run, "run-1");
    assert_eq!(run["findings"], json!([]));
    assert_eq!(run["pending"][0]["records"]["open"], json!(["pasu.ebpf/o"]));
}

#[test]
fn two_records_in_one_millisecond_have_no_established_order() {
    let at = 10 * SECOND;
    // The connection came first. The engine compares milliseconds.
    for (opened, connected) in [(at + 900, at + 100), (at + 100, at + 900)] {
        let report = report(
            OPEN_THEN_CONNECT,
            &one_run(&[open("o", opened, 11, 7), connect("c", connected, 11, 7)]),
        );
        let finding = &of_run(&report, "run-1")["findings"][0];
        assert_eq!(finding["level"], "candidate");
        assert_eq!(finding["why"], json!(["order_not_resolved"]));
    }
    // A coarse time that reaches into the other record's is as open.
    let mut coarse = open("o", at, 11, 7);
    coarse["occurred"]["precision_ns"] = json!(5 * SECOND);
    let report = report(
        OPEN_THEN_CONNECT,
        &one_run(&[coarse, connect("c", at + 3 * SECOND, 11, 7)]),
    );
    let finding = &of_run(&report, "run-1")["findings"][0];
    assert_eq!(finding["why"], json!(["order_not_resolved"]));
}

#[test]
fn a_rule_over_another_rule_keeps_its_records_and_its_doubt() {
    let rules = format!(
        "{OPEN_THEN_CONNECT}
  - id: repeated
    events: [{{ as: sent, kind: read_and_sent, count: {{ gte: 2 }}, span: 1m }}]
    relate: [{{ same: entity, of: [sent] }}]
    emit: {{ kind: repeated_send, entity: sent }}
"
    );
    let at = 40 * SECOND;
    let records = one_run(&[
        open("o1", 10 * SECOND, 11, 7),
        connect("c1", 12 * SECOND, 11, 7),
        open("o2", at + 100, 11, 7),
        connect("c2", at + 900, 11, 7),
    ]);
    let report = report(&rules, &records);
    let findings = of_run(&report, "run-1")["findings"].as_array().unwrap();
    let repeated: Vec<_> = findings
        .iter()
        .filter(|f| f["rule"] == "repeated")
        .collect();
    assert_eq!(repeated.len(), 1);
    assert_eq!(repeated[0]["level"], "candidate");
    assert_eq!(repeated[0]["why"], json!(["order_not_resolved"]));
    assert_eq!(
        repeated[0]["records"],
        json!({"sent": ["pasu.ebpf/c1", "pasu.ebpf/o1", "pasu.ebpf/c2", "pasu.ebpf/o2"]})
    );
    assert_eq!(repeated[0]["used"], false);
    assert!(findings
        .iter()
        .filter(|f| f["rule"] == "open-then-connect")
        .all(|f| f["used"] == true));
}

#[test]
fn a_cause_a_rule_names_is_a_candidate_and_changes_no_relation() {
    let rules = "
rules:
  - id: open-explains-connect
    events:
      - { as: open, kind: file_access }
      - { as: connect, kind: connect_attempt, count: { gte: 1 } }
    relate: [{ same: entity, of: [open, connect] }]
    time: [{ from: open, to: connect, max: 10s }]
    cause: open
";
    let records = one_run(&[
        open("o", 10 * SECOND, 11, 7),
        connect("c", 12 * SECOND, 11, 7),
    ]);
    let with = report(rules, &records);
    let group = &of_run(&with, "run-1")["groups"][0];
    assert_eq!(group["level"], "candidate");
    assert_eq!(group["explained"], json!(["pasu.ebpf/c"]));
    assert_eq!(
        group["named_causes"],
        json!([{"records": ["pasu.ebpf/o"], "kind": "file_access"}])
    );
    assert_eq!(
        group["rules"],
        json!([{"id": "open-explains-connect", "version": 1}])
    );

    // Everything else in the report is what it was without rules.
    let dir = tempfile::tempdir().unwrap();
    let (ok, out, err) = run(dir.path(), &[], &records, &["--format", "json"]);
    assert!(ok, "{err}");
    let without: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(without.get("rule_findings"), None);
    let mut rest = with.clone();
    rest.as_object_mut().unwrap().remove("rule_findings");
    assert_eq!(rest, without);
}

#[test]
fn neither_order_nor_repeats_nor_file_boundaries_change_the_result() {
    let second = "
rules:
  - id: many-connections
    events: [{ as: c, kind: connect_attempt, count: { gte: 2 }, span: 1m }]
    emit: { kind: many, entity: c }
";
    let records = one_run(&[
        open("o", 10 * SECOND, 11, 7),
        connect("c", 12 * SECOND, 11, 7),
        connect("c2", 14 * SECOND, 11, 7),
    ]);
    let dir = tempfile::tempdir().unwrap();
    let read = |rules: &[&str], records: &[Value]| -> Value {
        let (ok, out, err) = run(dir.path(), rules, records, &["--format", "json"]);
        assert!(ok, "{err}");
        serde_json::from_str::<Value>(&out).unwrap()["rule_findings"].clone()
    };
    let first = read(&[OPEN_THEN_CONNECT, second], &records);
    assert_eq!(first["runs"][0]["findings"].as_array().unwrap().len(), 3);
    let mut again = records.clone();
    again.reverse();
    again.push(records[2].clone());
    assert_eq!(read(&[second, OPEN_THEN_CONNECT], &again), first);
}

#[test]
fn a_rule_past_the_comparison_limit_is_skipped_and_not_silent() {
    let mut actions = Vec::new();
    for n in 0..40 {
        actions.push(open(&format!("o{n}"), (10 + n) * SECOND, 11, 7));
        actions.push(connect(
            &format!("c{n}"),
            (10 + n) * SECOND + SECOND / 2,
            11,
            7,
        ));
    }
    let dir = tempfile::tempdir().unwrap();
    let records = one_run(&actions);
    let limited = ["--format", "json", "--rule-comparisons", "10"];
    let (ok, out, err) = run(dir.path(), &[OPEN_THEN_CONNECT], &records, &limited);
    assert!(ok, "{err}");
    let report: Value = serde_json::from_str(&out).unwrap();
    let run_1 = of_run(&report, "run-1");
    assert_eq!(run_1["findings"], json!([]));
    assert_eq!(
        run_1["skipped"],
        json!([{"id": "open-then-connect", "version": 3}])
    );
    let (_, text, _) = run(
        dir.path(),
        &[OPEN_THEN_CONNECT],
        &records,
        &["--rule-comparisons", "10"],
    );
    assert!(text.contains("SKIPPED"), "{text}");
}

#[test]
fn a_faulty_rule_file_stops_the_program_before_any_input() {
    let dir = tempfile::tempdir().unwrap();
    let missing = dir.path().join("no-such-events.jsonl");
    for (text, expected) in [
        ("rules: [{ id: x }]", "rules.yaml"),
        ("rules: 7", "rules.yaml"),
        // A link kind the analysis does not have.
        (
            &OPEN_THEN_CONNECT.replace(
                "{ same: entity, of: [open, connect] }",
                "{ linked: uses, from: open, to: connect }",
            ),
            "uses",
        ),
        (&"# ".repeat(600_000), "larger"),
    ] {
        let path = dir.path().join("rules.yaml");
        std::fs::write(&path, text).unwrap();
        let out = Command::new(BIN)
            .args(["replay", "--events"])
            .arg(&missing)
            .arg("--rules")
            .arg(&path)
            .output()
            .unwrap();
        let err = String::from_utf8(out.stderr).unwrap();
        assert!(!out.status.success());
        assert!(err.contains(expected), "{err}");
        assert!(!err.contains("no-such-events"), "{err}");
    }
}

#[test]
fn application_records_are_not_compared_with_host_times() {
    let request = json!({
        "version": 2, "source": "app.otlp", "id": "t:1", "evidence": "otel:t/1",
        "occurred": {"clock": "unix", "ns": 11 * SECOND, "precision_ns": 1},
        "collected": {"clock": "unix", "ns": 11 * SECOND, "precision_ns": 1},
        "quality": "observed", "kind": "tool_request", "claimed_run": "run-1",
        "target": {"tool": "send"},
        "cause": {"source": "gen_ai.tool.call", "id": "call-1"},
    });
    let rules = "
rules:
  - id: request-seen
    events: [{ as: r, kind: tool_request }]
    emit: { kind: seen, entity: r }
";
    let report = report(rules, &one_run(&[open("o", 10 * SECOND, 11, 7), request]));
    let run = of_run(&report, "run-1");
    assert_eq!(run["findings"], json!([]));
    assert_eq!(
        (&run["evaluated"], &run["left_out"]),
        (&json!(1), &json!(0))
    );
}

#[test]
fn the_text_output_states_the_level_and_the_records() {
    let dir = tempfile::tempdir().unwrap();
    let records = one_run(&[
        open("o", 10 * SECOND, 11, 7),
        connect("c", 12 * SECOND, 11, 7),
    ]);
    let (ok, out, err) = run(dir.path(), &[OPEN_THEN_CONNECT], &records, &[]);
    assert!(ok, "{err}");
    assert!(
        out.contains("rule open-then-connect v3: matched read_and_sent at process 7"),
        "{out}"
    );
    assert!(out.contains("pasu.ebpf/o, pasu.ebpf/c") || out.contains("pasu.ebpf/c, pasu.ebpf/o"));
}

#[test]
fn the_example_rules_match_what_they_describe() {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../SPEC/examples/run-rules.yaml");
    let rules = std::fs::read_to_string(path).unwrap();
    let mut records = one_run(&[
        child("p", 2 * SECOND, 11, 8, 7),
        open("o", 10 * SECOND, 11, 7),
        connect("own", 12 * SECOND, 11, 7),
        connect("child", 13 * SECOND, 11, 8),
    ]);
    for n in 0..20 {
        let mut one = connect(&format!("m{n}"), (50 + n) * SECOND, 11, 8);
        one["target"]["endpoint"]["host"] = json!(format!("192.0.2.{n}"));
        records.push(one);
    }
    let report = report(&rules, &records);
    let found: Vec<&str> = of_run(&report, "run-1")["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["rule"].as_str().unwrap())
        .collect();
    for rule in [
        "open-then-connect",
        "open-then-child-connects",
        "many-destinations",
    ] {
        assert_eq!(
            found.iter().filter(|f| **f == rule).count(),
            1,
            "{rule}: {found:?}"
        );
    }
}

#[test]
fn a_neighbour_lowered_by_a_gap_makes_the_run_incomplete() {
    let gap = record(
        "g",
        "pasu.ebpf",
        50 * SECOND,
        11,
        json!({"kind": "gap", "quality": "partial"}),
    );
    let report = report(
        OPEN_THEN_CONNECT,
        &one_run(&[
            open("o", 10 * SECOND, 11, 7),
            connect("c", 12 * SECOND, 11, 7),
            connect("over", 50 * SECOND, 11, 7),
            gap,
        ]),
    );
    let finding = &of_run(&report, "run-1")["findings"][0];
    assert_eq!(finding["why"], json!(["records_lost", "run_incomplete"]));
}

#[test]
fn a_member_without_a_process_is_left_out_and_lowers_the_match() {
    let mut nobody = connect("n", 14 * SECOND, 11, 7);
    nobody.as_object_mut().unwrap().remove("process");
    let report = report(
        OPEN_THEN_CONNECT,
        &one_run(&[
            open("o", 10 * SECOND, 11, 7),
            connect("c", 12 * SECOND, 11, 7),
            nobody,
        ]),
    );
    let run = of_run(&report, "run-1");
    assert_eq!(
        (&run["evaluated"], &run["left_out"]),
        (&json!(2), &json!(1))
    );
    assert_eq!(run["findings"].as_array().unwrap().len(), 1);
    assert_eq!(run["findings"][0]["why"], json!(["records_left_out"]));
}

#[test]
fn a_call_that_is_only_a_candidate_is_no_value() {
    let request = json!({
        "version": 2, "source": "app.otlp", "id": "t:1", "evidence": "otel:t/1",
        "occurred": {"clock": "unix", "ns": 11 * SECOND, "precision_ns": 1},
        "collected": {"clock": "unix", "ns": 11 * SECOND, "precision_ns": 1},
        "quality": "observed", "kind": "tool_request", "claimed_run": "run-1",
        "target": {"tool": "send"},
        "cause": {"source": "gen_ai.tool.call", "id": "call-1"},
    });
    let rules = "
rules:
  - id: same-call
    events: [{ as: s, kind: connect_attempt, count: { gte: 1 }, span: 1m }]
    relate: [{ same: call, of: [s] }]
    emit: { kind: call_connected, entity: s }
";
    let report = report(
        rules,
        &one_run(&[connect("c", 12 * SECOND, 11, 7), request]),
    );
    // The control: the analysis does name the call as a candidate.
    assert!(report.to_string().contains("call-1"));
    assert_eq!(of_run(&report, "run-1")["findings"], json!([]));
}

#[test]
fn a_separator_inside_a_source_does_not_join_two_records() {
    let mut one = connect("c", 12 * SECOND, 11, 7);
    one["source"] = json!("a/b");
    let mut other = connect("b/c", 13 * SECOND, 11, 7);
    other["source"] = json!("a");
    let report = report(
        OPEN_THEN_CONNECT,
        &one_run(&[open("o", 10 * SECOND, 11, 7), one, other]),
    );
    let run = of_run(&report, "run-1");
    assert_eq!(run["evaluated"], 3);
    assert_eq!(run["findings"].as_array().unwrap().len(), 2);
}

#[test]
fn a_process_that_names_itself_as_its_parent_does_not_stop_the_replay() {
    let report = report(
        OPEN_THEN_CONNECT,
        &one_run(&[
            child("p", 2 * SECOND, 11, 7, 7),
            open("o", 10 * SECOND, 11, 7),
            connect("c", 12 * SECOND, 11, 7),
        ]),
    );
    let findings = of_run(&report, "run-1")["findings"].as_array().unwrap();
    assert_eq!(findings.len(), 1);
}

#[test]
fn an_excluded_and_a_disabled_rule_are_named() {
    let records = one_run(&[
        open("o", 10 * SECOND, 11, 7),
        connect("c", 12 * SECOND, 11, 7),
    ]);
    let matched = "rules:\n  - id: sent\n    events: [{ as: c, kind: connect_attempt }]\n    emit: { kind: sent, entity: c }\n";
    let plain = report(matched, &records);
    assert_eq!(of_run(&plain, "run-1")["findings"][0]["rule"], "sent");
    assert_eq!(of_run(&plain, "run-1")["excluded"], json!([]));
    assert_eq!(plain["rule_findings"]["disabled"], json!([]));

    let exception =
        "exceptions:\n  - { rules: [sent], values: { port: [443] }, reason: known host }\n";
    let left_out = report(&format!("{exception}{matched}"), &records);
    let run = of_run(&left_out, "run-1");
    assert_eq!(run["findings"], json!([]));
    assert_eq!(
        run["excluded"],
        json!([{"rule": "sent", "version": 1, "reason": "known host", "records": ["pasu.ebpf/c"]}])
    );

    let off = matched.replace("- id: sent", "- id: sent\n    enabled: false")
        + "  - id: opened\n    events: [{ as: o, kind: file_access }]\n    emit: { kind: opened, entity: o }\n";
    let off = report(&off, &records);
    assert_eq!(
        off["rule_findings"]["disabled"],
        json!([{"id": "sent", "version": 1}])
    );
    let findings = &of_run(&off, "run-1")["findings"];
    assert_eq!(findings.as_array().unwrap().len(), 1);
    assert_eq!(findings[0]["rule"], "opened");
}

#[test]
fn a_period_of_dates_is_refused() {
    let rule = "rules:\n  - id: sent\n    valid: { from: 2026-01-01T00:00:00Z }\n    events: [{ as: c, kind: connect_attempt }]\n    emit: { kind: sent, entity: c }\n";
    let exception = "exceptions:\n  - { valid: { until: 2027-01-01T00:00:00Z }, reason: r }\nrules:\n  - id: sent\n    events: [{ as: c, kind: connect_attempt }]\n    emit: { kind: sent, entity: c }\n";
    for text in [rule, exception] {
        let dir = tempfile::tempdir().unwrap();
        let (ok, out, err) = run(dir.path(), &[text], &one_run(&[]), &[]);
        assert!(!ok && out.is_empty());
        assert!(err.contains("boot clock"), "{err}");
    }
}

/// Labels for the tests: a tag by path or host, and a value of each type.
const LABELS: &str = r#"
schemas:
  - name: labels
    version: 4
    fields:
      - {name: tag, type: string}
      - {name: area, type: string}
      - {name: weight, type: int}
parser:
  format: json
  fields: {kind: /kind, path: /path, host: /host, port: /port}
mapper:
  schema: {name: labels, version: 4}
  classifiers:
    - from: path
      fields: [tag, area, weight]
      rules:
        - {pattern: '^/srv/', values: {tag: watched, area: data, weight: 3}}
  rules: []
resp:
  schema: {name: labels, version: 4}
"#;

const WATCHED: &str = "
rules:
  - id: watched-then-connect
    events:
      - { as: open, kind: file_access, tag: watched }
      - { as: connect, kind: connect_attempt }
    relate: [{ same: entity, of: [open, connect] }]
    time: [{ from: open, to: connect, max: 10s }]
    emit: { kind: found, entity: connect }
";

fn classified(labels: &str, rules: &str, records: &[Value]) -> (bool, Value, String) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("labels.yaml");
    std::fs::write(&path, labels).unwrap();
    let args = ["--format", "json", "--classify", path.to_str().unwrap()];
    let (ok, out, err) = run(dir.path(), &[rules], records, &args);
    (ok, serde_json::from_str(&out).unwrap_or(Value::Null), err)
}

#[test]
fn a_rule_can_ask_for_a_tag_that_a_configuration_gave() {
    let mut elsewhere = open("other", 11 * SECOND, 11, 7);
    elsewhere["target"]["path"] = json!("/usr/share/srv/data");
    let records = one_run(&[
        open("o", 10 * SECOND, 11, 7),
        elsewhere,
        connect("c", 12 * SECOND, 11, 7),
    ]);
    let (ok, report, err) = classified(LABELS, WATCHED, &records);
    assert!(ok, "{err}");
    assert_eq!(
        report["rule_findings"]["classifier"],
        json!({"engine": "moldette/0.28.0", "schema": "labels", "version": 4})
    );
    let run = of_run(&report, "run-1");
    assert_eq!(run["tags"], json!({"watched": 1}));
    assert_eq!(run["unclassified"], 0);
    let findings = run["findings"].as_array().unwrap();
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0]["records"]["open"], json!(["pasu.ebpf/o"]));
    // A record that no pattern applies to is classified: it has no tag.
    assert_eq!(findings[0]["level"], "matched");
    // The control: without the tag both opens are there to match.
    let (_, report, _) = classified(LABELS, OPEN_THEN_CONNECT, &records);
    let findings = &of_run(&report, "run-1")["findings"];
    assert_eq!(findings.as_array().unwrap().len(), 2);
}

#[test]
fn a_configuration_adds_values_and_hides_nothing() {
    let rules = "
rules:
  - id: by-value
    events: [{ as: o, kind: file_access, count: { gte: 1 }, span: 1m }]
    relate: [{ same: area, of: [o] }]
    emit: { kind: seen, entity: o }
  - id: by-path
    events: [{ as: o, kind: file_access, count: { gte: 1 }, span: 1m }]
    relate: [{ same: path, of: [o] }]
    emit: { kind: seen_path, entity: o }
";
    let records = one_run(&[open("o", 10 * SECOND, 11, 7)]);
    let (ok, report, err) = classified(LABELS, rules, &records);
    assert!(ok, "{err}");
    let findings = of_run(&report, "run-1")["findings"].as_array().unwrap();
    assert_eq!(findings.len(), 2, "{findings:?}");
    // The value is the configuration's: without it only the path is there.
    let without = self::report(rules, &records);
    let findings = of_run(&without, "run-1")["findings"].as_array().unwrap();
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0]["rule"], "by-path");
    assert_eq!(without["rule_findings"]["classifier"], Value::Null);
}

#[test]
fn a_record_the_configuration_cannot_read_is_counted_and_lowers_matches() {
    // The schema requires an area, which a connection has none of.
    let strict = LABELS.replace(
        "{name: area, type: string}",
        "{name: area, type: string, required: true}",
    );
    let (ok, report, err) = classified(
        &strict,
        WATCHED,
        &one_run(&[
            open("o", 10 * SECOND, 11, 7),
            connect("c", 12 * SECOND, 11, 7),
        ]),
    );
    assert!(ok, "{err}");
    let run = of_run(&report, "run-1");
    assert_eq!(run["unclassified"], 1);
    // The record keeps its kind, so the rule still sees it.
    let findings = run["findings"].as_array().unwrap();
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0]["why"], json!(["records_not_classified"]));
}

#[test]
fn a_configuration_that_rules_cannot_use_stops_the_program() {
    let field = |name: &str, ty: &str| {
        LABELS
            .replace(
                "{name: area, type: string}",
                &format!("{{name: {name}, type: {ty}}}"),
            )
            .replace("[tag, area, weight]", "[tag, weight]")
            .replace("area: data, ", "")
            .replace(
                "rules: []",
                &format!("rules: [{{target: {name}, from: path}}]"),
            )
    };
    let records = one_run(&[]);
    // The control: the replacements give a configuration that is accepted.
    let (ok, _, err) = classified(&field("area", "string"), WATCHED, &records);
    assert!(ok, "{err}");
    for (labels, expected) in [
        (field("path", "string"), "reserved"),
        (field("kind", "string"), "reserved"),
        (field("call", "string"), "reserved"),
        (field("when_seen", "timestamp"), "timestamp"),
        (
            LABELS.replace("name: tag, type: string", "name: tag, type: int"),
            "tag",
        ),
        (
            format!("{LABELS}limits: {{backtrack_steps: 1000}}\n"),
            "backtrack_steps",
        ),
        (LABELS.replace("'^/srv/'", "'^/srv/('"), "labels.yaml"),
        ("schemas: []".to_string(), "labels.yaml"),
        ("# ".repeat(600_000), "larger"),
    ] {
        let (ok, _, err) = classified(&labels, WATCHED, &records);
        assert!(!ok, "{labels}");
        assert!(err.contains(expected), "{expected}: {err}");
    }
}

#[test]
fn a_classification_needs_rules() {
    let out = Command::new(BIN)
        .args(["replay", "--events", "x", "--classify", "y"])
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(String::from_utf8(out.stderr).unwrap().contains("--rules"));
}

#[test]
fn the_example_classification_labels_what_it_describes() {
    let example = |name: &str| {
        let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../SPEC/examples");
        std::fs::read_to_string(path.join(name)).unwrap()
    };
    let (labels, rules) = (
        example("run-classification.yaml"),
        example("run-labelled-rules.yaml"),
    );
    for (path, host, expected) in [
        ("/srv/private/key", "192.0.2.10", 1),
        ("/home/app/.env", "192.0.2.10", 1),
        ("/srv/private-notes", "192.0.2.10", 0),
        ("/srv/private/key", "10.0.0.8", 0),
    ] {
        let mut opened = open("o", 10 * SECOND, 11, 7);
        opened["target"]["path"] = json!(path);
        let mut connected = connect("c", 12 * SECOND, 11, 7);
        connected["target"]["endpoint"]["host"] = json!(host);
        let (ok, report, err) = classified(&labels, &rules, &one_run(&[opened, connected]));
        assert!(ok, "{err}");
        let run = of_run(&report, "run-1");
        assert_eq!(run["unclassified"], 0);
        assert_eq!(
            run["findings"].as_array().unwrap().len(),
            expected,
            "{path} {host}"
        );
    }
}

/// The report names the engines. The names are constants, and the lock file
/// says what was built.
#[test]
fn the_engines_of_the_report_are_the_ones_that_were_built() {
    let lock =
        std::fs::read_to_string(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../Cargo.lock"))
            .unwrap();
    for engine in [pasu_analyze::rules::ENGINE, pasu_analyze::classify::ENGINE] {
        let (name, version) = engine.split_once('/').unwrap();
        assert!(
            lock.contains(&format!("name = \"{name}\"\nversion = \"{version}\"\n")),
            "{engine}"
        );
    }
}

#[test]
fn a_list_gives_several_tags_and_an_int_is_a_number() {
    let labels = LABELS
        .replace(
            "{name: tag, type: string}",
            "{name: tag, type: string, list: true}",
        )
        .replace("tag: watched", "tag: 'watched,shared,watched'")
        .replace("[tag, area, weight]", "[labels, area, weight]")
        .replace("{tag: '", "{labels: '")
        .replace(
            "rules: []",
            "rules: [{target: tag, from: labels, via: [{split: {separator: ','}}]}]",
        );
    let rules = "
rules:
  - id: heavy-and-shared
    events: [{ as: o, kind: file_access, tag: shared, value: { weight: { gte: 3 } } }]
    emit: { kind: heavy, entity: o }
  - id: too-heavy
    events: [{ as: o, kind: file_access, value: { weight: { gte: 4 } } }]
    emit: { kind: heavier, entity: o }
";
    let records = one_run(&[open("o", 10 * SECOND, 11, 7)]);
    let (ok, report, err) = classified(&labels, rules, &records);
    assert!(ok, "{err}");
    let run = of_run(&report, "run-1");
    assert_eq!(run["tags"], json!({"shared": 1, "watched": 1}));
    let findings = run["findings"].as_array().unwrap();
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0]["rule"], "heavy-and-shared");

    // Another field cannot be a list: a rule compares one value.
    let list = labels.replace(
        "{name: area, type: string}",
        "{name: area, type: string, list: true}",
    );
    let (ok, _, err) = classified(&list, rules, &records);
    assert!(!ok);
    assert!(err.contains("only tag can be one"), "{err}");
}
