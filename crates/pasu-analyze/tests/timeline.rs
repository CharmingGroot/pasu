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
            assert_eq!(report.to_string().matches(key).count(), 1, "{name}: {key}");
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
