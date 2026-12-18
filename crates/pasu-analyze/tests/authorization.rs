//! The scope cases of `SPEC/scope-controls`, replayed as records of
//! contract version 4. The records are read as a file is read, so a record
//! the contract refuses is counted and never compared.

use std::path::PathBuf;

use pasu_analyze::{report, Input};
use pasu_correlation::{analyze, Limits, Trust, RULES};
use serde_json::Value;

fn wire() -> Vec<Value> {
    let path =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../SPEC/scope-controls/wire.json");
    let all: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    all["cases"].as_array().unwrap().clone()
}

fn names(list: &Value) -> Vec<&str> {
    list.as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect()
}

fn replay(case: &Value, change: impl Fn(&mut Vec<Value>)) -> (Value, Input) {
    let mut records = case["records"].as_array().unwrap().clone();
    change(&mut records);
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("events.jsonl");
    let lines: String = records.iter().map(|record| format!("{record}\n")).collect();
    std::fs::write(&file, lines).unwrap();
    let mut input = Input::default();
    input.read_events(&file).unwrap();
    let trust = &case["trust"];
    let (launchers, brokers) = (names(&trust["launchers"]), names(&trust["brokers"]));
    let (hosts, authorizers) = (names(&trust["hosts"]), names(&trust["authorizers"]));
    let analysis = analyze(
        &input.records,
        Trust {
            launchers: &launchers,
            brokers: &brokers,
            hosts: &hosts,
            authorizers: &authorizers,
        },
        Limits::default(),
    );
    (report(&input, &analysis), input)
}

fn case(name: &str) -> Value {
    wire()
        .into_iter()
        .find(|case| case["name"] == name)
        .unwrap_or_else(|| panic!("{name}"))
}

/// The one call scope of a report.
fn scope(report: &Value) -> &Value {
    let all = report["authorizations"].as_array().unwrap();
    assert_eq!(all.len(), 1, "{report}");
    &all[0]
}

#[test]
fn every_scope_case_replays_to_its_expected_result() {
    let cases = wire();
    assert_eq!(cases.len(), 87);
    let mut results = std::collections::BTreeSet::new();
    for case in &cases {
        let name = case["name"].as_str().unwrap();
        let (report, input) = replay(case, |_| {});
        assert_eq!(report["rules"], RULES, "{name}");
        assert_eq!(input.rejected, case["rejected"].as_u64().unwrap(), "{name}");
        if case["expected"] == "scope_refused" {
            // The scope record itself was refused: nothing is said of it,
            // and the replay says it is not whole.
            assert!(report.get("authorizations").is_none(), "{name}: {report}");
            assert_eq!(report["complete"], false, "{name}");
            continue;
        }
        let found = scope(&report);
        assert_eq!(found["result"], case["expected"], "{name}: {found}");
        if input.rejected > 0 {
            assert_eq!(report["complete"], false, "{name}");
        }
        results.insert(found["result"].as_str().unwrap().to_string());
    }
    assert_eq!(results.len(), 10, "{results:?}");
}

/// A record that was refused may be the withdrawal, or the run. A scope is
/// then not reported as kept and a request not as one that never ran, and
/// the result says why.
#[test]
fn nothing_is_inside_and_nothing_never_ran_when_a_line_was_refused() {
    for (name, was) in [
        ("approved-and-run-inside-the-period", "inside"),
        ("approved-and-never-run", "not_executed"),
    ] {
        let case = case(name);
        let (whole, _) = replay(&case, |_| {});
        assert_eq!(scope(&whole)["result"], was);
        let (report, input) = replay(&case, |records| {
            records.push(serde_json::json!({"version": 4, "kind": "authorization_revoked"}));
        });
        assert_eq!(input.rejected, 1);
        assert_eq!(scope(&report)["result"], "not_comparable", "{name}");
        assert_eq!(scope(&report)["reason"], "input_incomplete", "{name}");
        assert_eq!(report["complete"], false);
    }
    // A result that ends the scope is not softened by it.
    let case = case("approved-and-run-after-the-period");
    let (report, _) = replay(&case, |records| records.push(Value::Null));
    assert_eq!(scope(&report)["result"], "expired");
}

/// A scope from a source that was not named is listed and compared with
/// nothing, whatever its records say.
#[test]
fn a_scope_of_a_source_that_was_not_named_is_compared_with_nothing() {
    let mut case = case("approved-and-run-inside-the-period");
    case["trust"]["authorizers"] = serde_json::json!([]);
    let (report, _) = replay(&case, |_| {});
    assert_eq!(scope(&report)["result"], "not_comparable");
    assert_eq!(scope(&report)["reason"], "issuer_not_named");
    // With no broker named, nothing ties a run to the decision.
    let mut case = self::case("approved-and-run-inside-the-period");
    case["trust"]["brokers"] = serde_json::json!([]);
    let (report, _) = replay(&case, |_| {});
    assert_ne!(scope(&report)["result"], "inside");
    // With no host collector named, a path is not a resolved path.
    let mut case = self::case("path-under-the-prefix");
    case["trust"]["hosts"] = serde_json::json!([]);
    let (report, _) = replay(&case, |_| {});
    assert_eq!(scope(&report)["result"], "not_comparable");
}

/// What a scope record holds is names, references and times. The report
/// repeats none of the policy and nothing of a call.
#[test]
fn a_report_holds_no_text_of_a_call_and_no_policy() {
    for case in wire() {
        let (report, _) = replay(&case, |_| {});
        let text = report.to_string();
        for word in [
            "prompt",
            "argument",
            "credential",
            "token",
            "body",
            "sha256:policy",
        ] {
            assert!(!text.contains(word), "{}: {word}", case["name"]);
        }
    }
}

/// A report of records of versions 1 to 3 has no list of scopes at all: it
/// is the bytes it was.
#[test]
fn a_replay_with_no_scope_prints_no_list_of_scopes() {
    let mut case = case("rule-allows-with-no-approval");
    let records: Vec<Value> = case["records"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|record| record["version"] != 4)
        .cloned()
        .collect();
    case["records"] = records.into();
    let (report, _) = replay(&case, |_| {});
    assert!(report.get("authorizations").is_none());
    assert_eq!(report["rules"], pasu_correlation::LEGACY_RULES);
}

/// Which check decided, for the cases where another check would give the
/// same result: the reason is part of what is replayed.
#[test]
fn the_reason_names_the_check_that_decided() {
    for (name, reason) in [
        ("rule-allows-with-no-run-reference", "no_run"),
        ("asked-and-no-request-key", "request_not_recorded"),
        ("asked-and-not-answered", "no_answer"),
        ("answer-for-another-request-key", "no_answer"),
        ("answer-for-another-decision", "no_answer"),
        ("answer-from-an-issuer-not-trusted", "no_answer"),
        ("answer-for-another-target", "another_request"),
        ("answer-and-scope-name-another-request", "another_request"),
        (
            "approved-request-and-another-tool-ran-under-an-open-policy",
            "another_request",
        ),
        ("approved-request-and-no-tool-observed", "another_request"),
        ("answer-is-a-refusal", "refused"),
        ("another-run-with-the-same-call", "execution_not_tied"),
        ("run-tied-to-another-decision", "execution_not_tied"),
        ("run-tied-to-no-decision", "execution_not_tied"),
        ("approved-and-never-run", "no_execution"),
        ("policy-at-the-run-not-verified", "policy_not_verified"),
        ("policy-at-the-run-not-recorded", "policy_not_verified"),
        ("policy-changed-before-the-run", "policy_changed"),
        ("clocks-not-comparable", "clock_not_comparable"),
        ("path-not-resolved", "condition_not_compared"),
        ("another-tool", "condition_not_met"),
        ("rule-allows-with-no-approval", "every_condition_held"),
    ] {
        let (report, _) = replay(&case(name), |_| {});
        assert_eq!(
            scope(&report)["reason"],
            reason,
            "{name}: {}",
            scope(&report)
        );
    }
}

fn change(records: &mut [Value], id: &str, with: impl Fn(&mut Value)) {
    let record = records.iter_mut().find(|record| record["id"] == id);
    with(record.unwrap_or_else(|| panic!("{id}")));
}

/// A worker for the same call in another run is not the run the scope was
/// given for, whatever policy that other run was under.
#[test]
fn a_worker_of_another_run_is_not_the_run_of_the_scope() {
    let case = case("another-run-with-the-same-call");
    let scope_run = case["records"]
        .as_array()
        .unwrap()
        .iter()
        .find(|record| record["id"] == "scope-1")
        .unwrap()["authorization"]["run"]
        .clone();
    let (report, _) = replay(&case, |records| {
        change(records, "policy-1", |policy| {
            policy["authorization"]["run"] = scope_run.clone()
        });
    });
    assert_eq!(scope(&report)["result"], "not_comparable");
    assert_eq!(scope(&report)["reason"], "execution_not_tied");
}

/// The policy of a run is the issuer's to state. A record of the run's
/// policy from any other source verifies nothing.
#[test]
fn the_policy_of_a_run_is_stated_by_the_issuer_of_the_scope() {
    let case = case("rule-allows-with-no-approval");
    let (report, _) = replay(&case, |records| {
        change(records, "policy-1", |policy| {
            policy["source"] = "another.guard".into()
        });
    });
    assert_eq!(scope(&report)["reason"], "policy_not_verified");
    // A second statement that cannot be placed before the run, and that
    // names another policy, leaves the policy in force unknown.
    let (report, _) = replay(&case, |records| {
        let mut later = records
            .iter()
            .find(|r| r["id"] == "policy-1")
            .unwrap()
            .clone();
        later["id"] = "policy-2".into();
        later["occurred"]["clock"] = "unix".into();
        later["authorization"]["policy"]["files"][0]["digest"] = "sha256:other".into();
        records.push(later);
    });
    assert_eq!(scope(&report)["reason"], "policy_not_verified");
    // One that came before the run and after the first is the one in force.
    let (report, _) = replay(&case, |records| {
        let mut later = records
            .iter()
            .find(|r| r["id"] == "policy-1")
            .unwrap()
            .clone();
        later["id"] = "policy-2".into();
        later["occurred"]["ns"] = (later["occurred"]["ns"].as_u64().unwrap() + 100).into();
        later["authorization"]["policy"]["files"][0]["digest"] = "sha256:other".into();
        records.push(later);
    });
    assert_eq!(scope(&report)["result"], "policy_changed");
}

/// An address is no name. A scope that names a host is not compared with a
/// connection the collector recorded by its address alone.
#[test]
fn an_address_is_not_compared_with_a_host_name() {
    let case = case("host-is-the-exact-name");
    let (report, _) = replay(&case, |_| {});
    assert_eq!(scope(&report)["result"], "inside");
    for address in ["203.0.113.9", "2001:db8::9"] {
        let (report, _) = replay(&case, |records| {
            change(records, "connect-1", |seen| {
                seen["target"]["endpoint"]["host"] = address.into();
            });
        });
        assert_eq!(scope(&report)["result"], "not_comparable", "{address}");
    }
    // Nor is a name whose target evidence is not observed.
    let (report, _) = replay(&case, |records| {
        change(records, "connect-1", |seen| {
            seen["quality"] = "partial".into();
            seen["evidence_quality"]["target"] = "partial".into();
        });
    });
    assert_eq!(scope(&report)["result"], "not_comparable");
}
