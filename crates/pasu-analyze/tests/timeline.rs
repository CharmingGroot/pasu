//! The state a run timeline shows for each synthetic scene of
//! `SPEC/timeline`, compared with what a replay of the scene gives.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::process::Command;

use serde_json::{json, Value};

const BIN: &str = env!("CARGO_BIN_EXE_pasu-analyze");

fn root() -> &'static Path {
    Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/../.."))
}

fn read(path: &str) -> Value {
    serde_json::from_slice(&std::fs::read(root().join(path)).unwrap()).unwrap()
}

fn replay(scene: &Value, expected: &Value) -> Value {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("records.jsonl");
    let records = read(scene["records"].as_str().unwrap());
    let lines: Vec<String> = records["records"]
        .as_array()
        .unwrap()
        .iter()
        .map(Value::to_string)
        .collect();
    std::fs::write(&file, lines.join("\n")).unwrap();
    let mut command = Command::new(BIN);
    command
        .args(["replay", "--format", "json", "--events"])
        .arg(&file);
    for (flag, key) in [("--launcher", "launchers"), ("--broker", "brokers")] {
        for source in expected[key].as_array().unwrap() {
            command.args([flag, source.as_str().unwrap()]);
        }
    }
    let out = command.output().unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout).unwrap()
}

/// What the screen shows, taken from the report by the rules of the README.
fn shown(report: &Value) -> Value {
    let notes = report["notes"].as_array().unwrap();
    let open: BTreeSet<&str> = notes
        .iter()
        .filter(|note| note["kind"] == "open_run")
        .filter_map(|note| note["run"].as_str())
        .collect();
    let mut runs = BTreeMap::new();
    for incident in report["incidents"].as_array().unwrap() {
        let run = incident["run"].as_str().unwrap();
        let mut actions = BTreeMap::new();
        for cause in incident["causes"].as_array().unwrap() {
            let membership = incident["memberships"]
                .as_array()
                .unwrap()
                .iter()
                .find(|m| m["record"] == cause["action"])
                .map_or(json!("unknown"), |m| m["level"].clone());
            actions.insert(
                cause["action"].as_str().unwrap().to_string(),
                json!({"membership": membership, "cause": cause["level"], "calls": cause["calls"]}),
            );
        }
        let end = if open.contains(run) {
            "no_end_record"
        } else {
            "recorded"
        };
        runs.insert(run.to_string(), json!({"end": end, "actions": actions}));
    }
    let markers: BTreeSet<&str> = notes.iter().filter_map(|n| n["kind"].as_str()).collect();
    let approvals: Vec<Value> = report["approvals"]
        .as_array()
        .unwrap()
        .iter()
        .map(|a| {
            json!({
                "request": format!("{}/{}", a["source"].as_str().unwrap(), a["request_id"].as_str().unwrap()),
                "outcome": a["outcome"],
                "approver": a["actor_id"],
            })
        })
        .collect();
    // A list the report leaves out is an empty one.
    let list = |key: &str| report[key].as_array().cloned().unwrap_or_default();
    let unlinked: Vec<Value> = list("unlinked_tool_requests")
        .iter()
        .map(|u| {
            json!({
                "record": u["record"], "tool": u["tool"], "occurred": u["occurred"],
                "claimed_run": u["claimed_run"], "reason": u["reason"],
            })
        })
        .collect();
    json!({
        "runs": runs, "markers": markers, "approvals": approvals,
        "unlinked": unlinked, "gaps": list("gaps"),
    })
}

#[test]
fn every_scene_is_shown_in_the_state_the_table_gives() {
    let expected = read("SPEC/timeline/expected.json");
    let scenes = expected["scenes"].as_array().unwrap();
    assert!(!scenes.is_empty());
    for scene in scenes {
        let name = scene["name"].as_str().unwrap();
        let report = replay(scene, &expected);
        let want = json!({
            "runs": scene["runs"], "markers": scene["markers"], "approvals": scene["approvals"],
            "unlinked": scene["unlinked"], "gaps": scene["gaps"],
        });
        assert_eq!(shown(&report), want, "{name}");

        // No action is shown under two runs.
        let mut seen = BTreeSet::new();
        for incident in report["incidents"].as_array().unwrap() {
            for cause in incident["causes"].as_array().unwrap() {
                assert!(
                    seen.insert(cause["action"].to_string()),
                    "{name}: {}",
                    cause["action"]
                );
            }
        }
        // A run with no end record, or a gap, is never a complete result.
        let partial = ["open_run", "gap"]
            .iter()
            .any(|kind| scene["markers"].as_array().unwrap().contains(&json!(kind)));
        if partial {
            assert_eq!(report["complete"], false, "{name}");
        }
        // A replay of record lines states no check of the file.
        assert_eq!(report["integrity"], json!([]), "{name}");
        // A request that names no call is shown once, and under no run: no
        // incident names it, whatever run it claims.
        let runs = report["incidents"].to_string();
        for request in scene["unlinked"].as_array().unwrap() {
            let key = request["record"].as_str().unwrap();
            assert!(!runs.contains(key), "{name}: {key}");
            // Once among what is shown. The index of records is apart.
            let mut shown = report.clone();
            shown.as_object_mut().unwrap().remove("record_index");
            assert_eq!(shown.to_string().matches(key).count(), 1, "{name}: {key}");
        }
        // A list with nothing in it is left out of the report.
        for (key, list) in [("unlinked_tool_requests", "unlinked"), ("gaps", "gaps")] {
            let empty = scene[list].as_array().unwrap().is_empty();
            assert_eq!(report.get(key).is_none(), empty, "{name}: {key}");
        }
    }
}

/// The readme's table and `expected.json` name the same scenes.
#[test]
fn the_table_and_the_expected_states_name_the_same_scenes() {
    let readme = std::fs::read_to_string(root().join("SPEC/timeline/README.md")).unwrap();
    let table: BTreeSet<String> = readme
        .split("## Scenes")
        .nth(1)
        .unwrap()
        .split("\n## ")
        .next()
        .unwrap()
        .lines()
        .filter_map(|line| line.strip_prefix("| `"))
        .filter_map(|line| line.split('`').next())
        .map(str::to_string)
        .collect();
    let expected = read("SPEC/timeline/expected.json");
    let scenes: BTreeSet<String> = expected["scenes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|scene| scene["name"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(table, scenes);
}

/// The same request, once as a record line and once as a span of an export:
/// one entry, whichever way it came and however often.
#[test]
fn a_request_without_a_call_is_one_entry_from_a_record_file_and_from_an_export() {
    let dir = tempfile::tempdir().unwrap();
    let text = |key: &str, value: &str| json!({"key": key, "value": {"stringValue": value}});
    let span = |id: &str, start: Option<&str>| {
        let mut span = json!({"traceId": "5b8efff798038103d269b633813fc60c", "spanId": id,
            "attributes": [text("gen_ai.operation.name", "execute_tool"),
                text("gen_ai.tool.name", "read_file"),
                text("gen_ai.tool.call.arguments", "synthetic-secret")]});
        if let Some(start) = start {
            span["startTimeUnixNano"] = start.into();
        }
        span
    };
    let export = |spans: Vec<Value>| {
        json!({"resourceSpans": [{"scopeSpans": [{"spans": spans}]}]}).to_string()
    };
    let write = |name: &str, body: String| {
        let path = dir.path().join(name);
        std::fs::write(&path, body).unwrap();
        path
    };
    let good = "00f067aa0ba902b7";
    let one = write(
        "one.json",
        export(vec![
            span(good, Some("1800000000000000005")),
            span("00f067aa0ba902b1", None),
        ]),
    );
    let again = write(
        "again.json",
        export(vec![span(good, Some("1800000000000000005"))]),
    );
    let replay = |args: &[&str]| -> Value {
        let out = Command::new(BIN)
            .args([
                "replay",
                "--format",
                "json",
                "--otlp-collected-unix-ns",
                "1800000060000000000",
            ])
            .args(args)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        serde_json::from_slice(&out.stdout).unwrap()
    };
    let report = replay(&[
        "--otlp-json",
        one.to_str().unwrap(),
        "--otlp-json",
        again.to_str().unwrap(),
    ]);
    let unlinked = report["unlinked_tool_requests"].as_array().unwrap();
    assert_eq!(unlinked.len(), 1, "{unlinked:?}");
    assert_eq!(
        unlinked[0]["record"],
        format!("app.otlp/5b8efff798038103d269b633813fc60c:{good}")
    );
    assert_eq!(unlinked[0]["reason"], "missing_call_id");
    assert_eq!(
        unlinked[0]["occurred"],
        json!({"clock":"unix","ns":1800000000000000005u64,"precision_ns":1})
    );
    // The rejected span is a loss, counted as one, and is no entry here.
    assert_eq!(report["input"]["otlp"]["rejected"], 1);
    // Nothing the application sent besides names is printed.
    assert!(!report.to_string().contains("synthetic"));

    // The same span and one that differs under its identifier: a conflict,
    // and neither is an entry.
    let mut other = span(good, Some("1800000000000000005"));
    other["attributes"][1] = text("gen_ai.tool.name", "write_file");
    let differs = write("differs.json", export(vec![other]));
    let report = replay(&[
        "--otlp-json",
        one.to_str().unwrap(),
        "--otlp-json",
        differs.to_str().unwrap(),
    ]);
    assert!(report.get("unlinked_tool_requests").is_none(), "{report}");
    assert!(report["notes"].to_string().contains("conflict"));
}

/// Every scene's records in one input, each scene under names of its own:
/// its boot, its runs, its calls and its guard records.
fn all_scenes(expected: &Value) -> (Vec<String>, Vec<(String, String, Value)>) {
    let mut lines = Vec::new();
    let mut runs = Vec::new();
    for (n, scene) in expected["scenes"].as_array().unwrap().iter().enumerate() {
        let name = scene["name"].as_str().unwrap();
        let rename = |text: &str| {
            text.replace("boot-1", &format!("boot-{n}"))
                .replace("run-", &format!("{name}-"))
                .replace("call_", &format!("call_{n}"))
                .replace("request-", &format!("request-{n}-"))
                .replace("5b8efff798038103", &format!("5b8efff79803810{n}"))
        };
        let records = read(scene["records"].as_str().unwrap());
        for record in records["records"].as_array().unwrap() {
            let mut record = record.clone();
            if record["source"] == "pasu-proxy" {
                record["id"] = format!("{n}:{}", record["id"].as_str().unwrap()).into();
            }
            // Each scene has its own stretch of boot time, so a gap of one
            // scene lies over no other scene's run.
            if record["occurred"]["clock"] == "boot" {
                let ns = record["occurred"]["ns"].as_u64().unwrap();
                record["occurred"]["ns"] = (ns + n as u64 * 1_000_000).into();
            }
            lines.push(rename(&record.to_string()));
        }
        for (run, state) in scene["runs"].as_object().unwrap() {
            let state: Value = serde_json::from_str(&rename(&state.to_string())).unwrap();
            runs.push((name.to_string(), rename(run), state));
        }
    }
    (lines, runs)
}

/// The report a screen is shown with: all scenes at once. Each run in it is
/// in the state its scene has alone, so the scenes do not disturb each
/// other, and the file the console's demo reads is this report.
#[test]
fn all_scenes_in_one_replay_keep_their_states_and_match_the_demo_report() {
    let expected = read("SPEC/timeline/expected.json");
    let (lines, runs) = all_scenes(&expected);
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("records.jsonl");
    std::fs::write(&file, lines.join("\n")).unwrap();
    let out = Command::new(BIN)
        .args([
            "replay",
            "--format",
            "json",
            "--launcher",
            "pasu.run",
            "--broker",
            "pasu.broker",
        ])
        .arg("--events")
        .arg(&file)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let report: Value = serde_json::from_slice(&out.stdout).unwrap();
    let shown = shown(&report);
    assert_eq!(shown["runs"].as_object().unwrap().len(), runs.len());
    for (scene, run, state) in &runs {
        assert_eq!(&shown["runs"][run], state, "{scene}: {run}");
    }
    assert_eq!(shown["unlinked"].as_array().unwrap().len(), 1);
    assert_eq!(shown["gaps"].as_array().unwrap().len(), 1);
    assert_eq!(shown["approvals"].as_array().unwrap().len(), 1);

    let fixture = root().join("crates/pasu-ui/examples/timeline-report.json");
    let text = format!("{}\n", serde_json::to_string_pretty(&report).unwrap());
    if std::env::var_os("PASU_WRITE_TIMELINE_REPORT").is_some() {
        std::fs::write(&fixture, &text).unwrap();
    }
    assert_eq!(
        std::fs::read_to_string(&fixture).unwrap_or_default(),
        text,
        "the demo report is out of date: run this test with PASU_WRITE_TIMELINE_REPORT=1"
    );
}

/// Every record the report names is in its index with the time it holds, and
/// a key two differing records share is in neither.
#[test]
fn the_report_gives_the_time_of_every_record_it_names() {
    let report: Value = serde_json::from_slice(
        &std::fs::read(root().join("crates/pasu-ui/examples/timeline-report.json")).unwrap(),
    )
    .unwrap();
    let index = report["record_index"].as_object().unwrap();
    assert_eq!(
        index.len() as u64,
        report["input"]["records"].as_u64().unwrap()
    );
    let mut named = Vec::new();
    for incident in report["incidents"].as_array().unwrap() {
        for edge in incident["observed"].as_array().unwrap() {
            named.push(edge["record"].clone());
        }
        for reference in incident["references"].as_array().unwrap() {
            named.extend(reference["requests"].as_array().unwrap().iter().cloned());
            named.extend(reference["decisions"].as_array().unwrap().iter().cloned());
        }
    }
    assert!(named.len() > 10);
    for key in named {
        let entry = &index[key.as_str().unwrap()];
        assert!(entry["occurred"]["ns"].is_u64(), "{key}");
        assert!(entry["kind"].is_string(), "{key}");
    }
    let gap = &report["gaps"][0];
    assert_eq!(
        index[gap["record"].as_str().unwrap()]["occurred"],
        gap["occurred"]
    );

    // Two records of one key that differ: no entry, since no one time is its.
    let dir = tempfile::tempdir().unwrap();
    let line = |evidence: &str| {
        json!({"version":2,"source":"app.otlp","id":"same","evidence":evidence,
            "occurred":{"clock":"unix","ns":10,"precision_ns":1},
            "collected":{"clock":"unix","ns":20,"precision_ns":1},
            "quality":"observed","kind":"tool_request","target":{"tool":"read_file"}})
        .to_string()
    };
    let file = dir.path().join("records.jsonl");
    std::fs::write(&file, format!("{}\n{}\n", line("a"), line("b"))).unwrap();
    let out = Command::new(BIN)
        .args(["replay", "--format", "json", "--events"])
        .arg(&file)
        .output()
        .unwrap();
    let report: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(report["record_index"], json!({}));
}

/// The index states each record's source and identifier apart, so a reader
/// never cuts them out of a key. Two records whose sources and identifiers
/// differ and whose keys are the same string have no entry: neither may be
/// taken for the other.
#[test]
fn the_index_states_the_source_and_never_joins_two_records_under_one_key() {
    let dir = tempfile::tempdir().unwrap();
    let line = |source: &str, id: &str| {
        json!({"version":2,"source":source,"id":id,"evidence":"e",
            "occurred":{"clock":"unix","ns":10,"precision_ns":1},
            "collected":{"clock":"unix","ns":20,"precision_ns":1},
            "quality":"observed","kind":"tool_request","target":{"tool":"read_file"}})
        .to_string()
    };
    let replay = |lines: &[String]| -> Value {
        let file = dir.path().join("records.jsonl");
        std::fs::write(&file, lines.join("\n")).unwrap();
        let out = Command::new(BIN)
            .args(["replay", "--format", "json", "--events"])
            .arg(&file)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        serde_json::from_slice(&out.stdout).unwrap()
    };
    let one = replay(&[line("lab/sensor", "open:1")]);
    let entry = &one["record_index"]["lab/sensor/open:1"];
    assert_eq!(
        (&entry["source"], &entry["id"]),
        (&json!("lab/sensor"), &json!("open:1"))
    );

    // The same string from two different records.
    let two = replay(&[line("lab/sensor", "open:1"), line("lab", "sensor/open:1")]);
    assert_eq!(two["input"]["records"], 2);
    assert_eq!(two["record_index"], json!({}), "{}", two["record_index"]);
}
