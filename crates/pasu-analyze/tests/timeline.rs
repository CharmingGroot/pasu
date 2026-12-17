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
    json!({"runs": runs, "markers": markers, "approvals": approvals})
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
        // What the table says the report leaves out is in none of its parts.
        for key in scene["not_in_the_report"].as_array().into_iter().flatten() {
            let all = json!([report["incidents"], report["notes"], report["unattributed"]]);
            assert!(
                !all.to_string().contains(key.as_str().unwrap()),
                "{name}: {key}"
            );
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
