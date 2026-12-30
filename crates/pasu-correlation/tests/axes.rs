//! The controls of contract version 4: run evidence and target evidence
//! read apart, under the rules a version 4 record selects.

use std::collections::BTreeMap;
use std::path::PathBuf;

use pasu_correlation::{analyze, Analysis, CauseLevel, Level, Limits, Trust, LEGACY_RULES, RULES};
use pasu_events::Event;
use serde_json::{json, Value};

const TRUST: Trust<'static> = Trust {
    launchers: &["pasu.run"],
    brokers: &["pasu.broker"],
    hosts: &["pasu.ebpf"],
    authorizers: &[],
};

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../SPEC/controls")
}

fn read(path: PathBuf) -> Value {
    serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap()
}

fn records(input: &Value) -> Vec<Event> {
    input["records"]
        .as_array()
        .unwrap()
        .iter()
        .map(|record| Event::decode(&record.to_string()).unwrap())
        .collect()
}

/// Per action: the levels, the number of calls, and whether its axes were
/// read apart.
fn found(analysis: &Analysis) -> BTreeMap<String, Value> {
    let mut out = BTreeMap::new();
    for incident in &analysis.incidents {
        for cause in &incident.causes {
            let membership = incident
                .memberships
                .iter()
                .find(|m| m.record == cause.action)
                .unwrap();
            let run = match membership.level {
                Level::Confirmed => "confirmed",
                Level::Candidate => "candidate",
                Level::Unknown => "unknown",
            };
            let level = match cause.level {
                CauseLevel::Confirmed => "confirmed",
                CauseLevel::Candidate => "candidate",
                CauseLevel::Unknown => "unknown",
                CauseLevel::None => "none",
            };
            let reading = if membership.axes.is_some() {
                "axes"
            } else {
                "quality"
            };
            out.insert(
                cause.action.to_string(),
                json!({"run": run, "cause": level, "calls": cause.calls.len(), "reading": reading}),
            );
        }
    }
    out
}

fn names(dir: &str) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(root().join(dir))
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    names
}

#[test]
fn the_version_four_controls_give_the_levels_fixed_for_their_rules() {
    let fixed = read(root().join("expected-v0.6.json"));
    assert_eq!(fixed["rules"], RULES);
    let names = names("v4/inputs");
    assert_eq!(names.len(), fixed["controls"].as_object().unwrap().len());
    for name in names {
        let input = read(root().join("v4/inputs").join(&name));
        let analysis = analyze(&records(&input), TRUST, Limits::default());
        assert_eq!(analysis.rules, RULES, "{name}");
        let want = &fixed["controls"][name.trim_end_matches(".json")];
        assert_eq!(json!(found(&analysis)), *want, "{name}");
        // The answers of the control say the same of the run and the cause.
        let answers = read(root().join("v4/answers").join(&name));
        for (action, answer) in answers["actions"].as_object().unwrap() {
            assert_eq!(
                answer["run"]["level"], want[action]["run"],
                "{name} {action}"
            );
            assert_eq!(
                answer["cause"]["level"], want[action]["cause"],
                "{name} {action}"
            );
        }
    }
}

/// Records of versions 1 to 3 alone are analyzed under the rules they
/// always were, whoever is named as a host collector, and give the levels
/// fixed for v0.5.
#[test]
fn earlier_records_alone_keep_their_rules_and_their_levels() {
    let fixed = read(root().join("expected-v0.5.json"));
    assert_eq!(fixed["rules"], LEGACY_RULES);
    for name in names("inputs") {
        let input = read(root().join("inputs").join(&name));
        let analysis = analyze(&records(&input), TRUST, Limits::default());
        assert_eq!(analysis.rules, LEGACY_RULES, "{name}");
        let want = &fixed["controls"][name.trim_end_matches(".json")];
        let found = found(&analysis);
        assert_eq!(found.len(), want.as_object().unwrap().len(), "{name}");
        for (action, got) in found {
            assert_eq!(got["reading"], "quality", "{name} {action}");
            for part in ["run", "cause", "calls"] {
                assert_eq!(got[part], want[&action][part], "{name} {action} {part}");
            }
        }
    }
}

/// With no host collector named, a version 4 record is read by its one
/// quality: the levels are those of v0.5, under the rules of version 4.
#[test]
fn with_no_host_collector_named_no_axis_is_read() {
    let trust = Trust {
        hosts: &[],
        ..TRUST
    };
    for name in names("v4/inputs") {
        let input = read(root().join("v4/inputs").join(&name));
        let analysis = analyze(&records(&input), trust, Limits::default());
        assert_eq!(analysis.rules, RULES, "{name}");
        for (action, got) in found(&analysis) {
            assert_eq!(got["reading"], "quality", "{name} {action}");
            // Every action of these controls has a part that is not whole.
            assert_ne!(got["run"], "confirmed", "{name} {action}");
        }
    }
}

/// Records of versions 1 and 3 are earlier records too: alone they select
/// the earlier rules, and beside a record of version 4 they are read as
/// they were.
#[test]
fn versions_one_and_three_keep_their_reading_alone_and_beside_version_four() {
    let old = json!({"version":1,"source":"pasu.ebpf","id":"old-open","evidence":"e:1",
        "occurred":{"clock":"boot","ns":3500,"precision_ns":1},
        "collected":{"clock":"unix","ns":9,"precision_ns":1},
        "quality":"partial","kind":"file_access",
        "scope":{"host":"host-1","boot":"boot-1","cgroup":4101,"generation":1000},
        "process":{"pid":700,"start_ns":1200}});
    let lifetime = |edge: &str, ns: u64| {
        json!({"version":1,"source":"pasu.run","id":format!("run:{edge}"),"evidence":"e:2",
            "occurred":{"clock":"boot","ns":ns,"precision_ns":1},
            "collected":{"clock":"unix","ns":9,"precision_ns":1},
            "quality":"observed","kind":format!("run_{edge}"),"claimed_run":"run-1",
            "scope":{"host":"host-1","boot":"boot-1","cgroup":4101,"generation":1000}})
    };
    let ask = json!({"version":3,"source":"pasu-proxy","id":"ask","evidence":"e:3",
        "occurred":{"clock":"unix","ns":5,"precision_ns":1},
        "collected":{"clock":"unix","ns":9,"precision_ns":1},
        "quality":"observed","kind":"decision","verdict":"ask",
        "approval":{"request_id":"k1"}});
    let mut new = old.clone();
    new["version"] = json!(4);
    new["id"] = json!("new-open");
    new["evidence_quality"] = json!({"run":"observed","target":"partial"});
    let decode = |values: &[&Value]| -> Vec<Event> {
        values
            .iter()
            .map(|value| Event::decode(&value.to_string()).unwrap())
            .collect()
    };
    let (start, end) = (lifetime("start", 1000), lifetime("end", 9000));
    let alone = analyze(
        &decode(&[&start, &end, &old, &ask]),
        TRUST,
        Limits::default(),
    );
    assert_eq!(alone.rules, LEGACY_RULES);
    let beside = analyze(
        &decode(&[&start, &end, &old, &ask, &new]),
        TRUST,
        Limits::default(),
    );
    assert_eq!(beside.rules, RULES);
    let level = |analysis: &Analysis, id: &str| {
        let membership = analysis.incidents[0]
            .memberships
            .iter()
            .find(|m| m.record.id == id)
            .unwrap();
        (membership.level, membership.axes.is_some())
    };
    // The earlier record is a candidate both times: nothing it says is raised.
    assert_eq!(level(&alone, "old-open"), (Level::Candidate, false));
    assert_eq!(level(&beside, "old-open"), (Level::Candidate, false));
    assert_eq!(level(&beside, "new-open"), (Level::Confirmed, true));
    assert_eq!(alone.approvals, beside.approvals);
}
