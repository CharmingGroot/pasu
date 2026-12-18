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

// --- Counter-examples of the fourteenth review, through the program itself ---

const BIN: &str = env!("CARGO_BIN_EXE_pasu-analyze");

/// The records replayed by the program as an operator runs it, and by the
/// library as the other tests do. Both must say the same of every scope.
fn cli(records: &[Value], flags: &[&str]) -> Value {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("events.jsonl");
    let lines: String = records.iter().map(|record| format!("{record}\n")).collect();
    std::fs::write(&file, lines).unwrap();
    let out = std::process::Command::new(BIN)
        .args(["replay", "--format", "json", "--events"])
        .arg(&file)
        .args(flags)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout).unwrap()
}

const NAMED: [&str; 6] = [
    "--broker",
    "pasu.broker",
    "--host-source",
    "pasu.ebpf",
    "--authorization-source",
    "pasu-proxy",
];

fn rows(name: &str) -> Vec<Value> {
    case(name)["records"].as_array().unwrap().clone()
}

fn results(report: &Value) -> Vec<String> {
    report
        .get("authorizations")
        .and_then(Value::as_array)
        .map(|all| {
            all.iter()
                .map(|a| a["result"].as_str().unwrap().to_string())
                .collect()
        })
        .unwrap_or_default()
}

/// The results of the program, checked against the library on the way.
fn run(records: &[Value], flags: &[&str]) -> (Vec<String>, Value) {
    let report = cli(records, flags);
    let trust = |flag: &str| -> Vec<&str> {
        flags
            .chunks(2)
            .filter(|pair| pair[0] == flag)
            .map(|pair| pair[1])
            .collect()
    };
    let case = serde_json::json!({"records": records, "trust": {
        "launchers": ["pasu.run"], "brokers": trust("--broker"),
        "hosts": trust("--host-source"), "authorizers": trust("--authorization-source")}});
    let (library, _) = replay(&case, |_| {});
    assert_eq!(report.get("authorizations"), library.get("authorizations"));
    assert_eq!(report["incidents"], library["incidents"]);
    (results(&report), report)
}

fn the(records: &mut [Value], which: impl Fn(&Value) -> bool) -> &mut Value {
    records.iter_mut().find(|record| which(record)).unwrap()
}

fn call_scope(records: &mut [Value]) -> &mut Value {
    the(records, |r| r["authorization"]["level"] == "call")
}

fn run_scope(records: &mut [Value]) -> &mut Value {
    the(records, |r| r["authorization"]["level"] == "run")
}

const BASE: &str = "approved-and-run-inside-the-period";
const RULE: &str = "rule-allows-with-no-approval";

#[test]
fn the_controls_of_the_review_still_hold() {
    for (name, want) in [
        (BASE, "inside"),
        ("withdrawn-before-the-run", "withdrawn"),
        ("policy-changed-before-the-run", "policy_changed"),
        ("another-tool", "outside"),
    ] {
        assert_eq!(run(&rows(name), &NAMED).0, [want], "{name}");
    }
}

/// A decision that denies allows nothing, whatever a scope record beside
/// it says.
#[test]
fn a_decision_that_denies_is_never_inside() {
    let mut records = rows(RULE);
    the(&mut records, |r| r["kind"] == "decision")["verdict"] = "deny".into();
    let (found, report) = run(&records, &NAMED);
    assert_eq!(found, ["outside"], "{report}");
    assert_eq!(report["authorizations"][0]["reason"], "decision_denied");
}

/// The scope and the decision it names say the same of whether anyone was
/// asked, and an answer states its own target.
#[test]
fn the_scope_agrees_with_its_decision_and_the_answer_names_its_target() {
    // The decision asked, and the scope says nobody was asked.
    let mut records = rows(BASE);
    let scope = call_scope(&mut records)["authorization"]
        .as_object_mut()
        .unwrap();
    scope.insert("asked".into(), false.into());
    scope.remove("requested");
    scope.remove("request_id");
    records.retain(|r| r["id"] != "answer-1");
    let (found, report) = run(&records, &NAMED);
    assert_eq!(found, ["not_comparable"], "{report}");
    assert_eq!(
        report["authorizations"][0]["reason"],
        "decision_and_scope_disagree"
    );
    // The scope says somebody was asked, and the decision allowed alone.
    let mut records = rows(RULE);
    let scope = call_scope(&mut records)["authorization"]
        .as_object_mut()
        .unwrap();
    scope.insert("asked".into(), true.into());
    scope.insert("request_id".into(), "k1".into());
    scope.insert("requested".into(), serde_json::json!({"tool": "read_file"}));
    assert_eq!(run(&records, &NAMED).0, ["not_comparable"]);
    // An answer with no target of its own.
    let mut records = rows(BASE);
    the(&mut records, |r| r["id"] == "answer-1")
        .as_object_mut()
        .unwrap()
        .remove("target");
    let (found, report) = run(&records, &NAMED);
    assert_eq!(found, ["not_comparable"], "{report}");
    assert_eq!(report["authorizations"][0]["reason"], "another_request");
    // And a request with none.
    let mut records = rows(BASE);
    the(&mut records, |r| r["verdict"] == "ask")
        .as_object_mut()
        .unwrap()
        .remove("target");
    assert_eq!(run(&records, &NAMED).0, ["not_comparable"]);
}

/// One worker is the run of one decision. Two decisions that carry its call
/// are each tied to it by nothing but the identifier.
#[test]
fn a_worker_is_not_the_run_of_two_decisions() {
    let mut records = rows(RULE);
    let mut decision = the(&mut records, |r| r["kind"] == "decision").clone();
    decision["id"] = "decision-2".into();
    let mut scope = call_scope(&mut records).clone();
    scope["id"] = "scope-2".into();
    scope["authorization"]["decision"]["id"] = "decision-2".into();
    records.push(decision.clone());
    // A second decision alone is enough: which of the two ran is not known.
    assert_eq!(run(&records, &NAMED).0, ["not_comparable"]);
    records.push(scope);
    let (found, report) = run(&records, &NAMED);
    assert_eq!(found, ["not_comparable", "not_comparable"], "{report}");
    assert_eq!(
        report["authorizations"][0]["reason"],
        "call_judged_more_than_once"
    );
    // A request and its answer are one exchange, not two decisions.
    assert_eq!(run(&rows(BASE), &NAMED).0, ["inside"]);
}

/// A call scope never widens the scope of its run: what the run forbids,
/// when the run's scope ended and whether it was withdrawn all count.
#[test]
fn the_scope_of_the_run_is_compared_with_the_scope_of_the_call() {
    let mut records = rows(RULE);
    run_scope(&mut records)["authorization"]["conditions"]["tool"] =
        serde_json::json!({"state": "forbidden"});
    assert_eq!(run(&records, &NAMED).0, ["outside"]);
    let mut records = rows(RULE);
    run_scope(&mut records)["authorization"]["valid"] =
        serde_json::json!({"clock": "boot", "from_ns": 99_000, "until_ns": 99_999});
    assert_eq!(run(&records, &NAMED).0, ["expired"]);
    let mut records = rows(RULE);
    run_scope(&mut records)["authorization"]["valid"] =
        serde_json::json!({"clock": "boot", "from_ns": 99_000, "until_ns": 200_000});
    assert_eq!(run(&records, &NAMED).0, ["inside"]);
    let mut records = rows("withdrawn-before-the-run");
    let policy = run_scope(&mut records)["id"].clone();
    the(&mut records, |r| r["kind"] == "authorization_revoked")["revokes"]["id"] = policy;
    assert_eq!(run(&records, &NAMED).0, ["withdrawn"]);
    // What the run's scope cannot compare is not passed over either.
    let mut records = rows(RULE);
    run_scope(&mut records)["authorization"]["conditions"]["path"] =
        serde_json::json!({"state": "not_supported"});
    assert_eq!(run(&records, &NAMED).0, ["not_comparable"]);
}

/// Two records of one identity that say different things are neither used.
/// When one of them may be a withdrawal of the issuer, the scope is not
/// reported as kept.
#[test]
fn a_withdrawal_in_conflict_leaves_the_scope_not_comparable() {
    let mut records = rows("withdrawn-before-the-run");
    let mut other = the(&mut records, |r| r["kind"] == "authorization_revoked").clone();
    other["revokes"]["id"] = "another".into();
    records.push(other);
    let (found, report) = run(&records, &NAMED);
    assert_eq!(found, ["not_comparable"], "{report}");
    assert_eq!(report["authorizations"][0]["reason"], "record_in_conflict");
    assert_eq!(report["complete"], false);
    // A conflict of records that have nothing to do with the scope does not
    // take what is known of it away.
    let mut records = rows(BASE);
    let mut one = records[0].clone();
    one["source"] = "elsewhere".into();
    one["id"] = "x".into();
    one["kind"] = "gap".into();
    one["quality"] = "partial".into();
    for name in ["scope", "claimed_run"] {
        one.as_object_mut().unwrap().remove(name);
    }
    let mut two = one.clone();
    two["evidence"] = "other".into();
    one["source"] = "elsewhere".into();
    records.extend([one, two]);
    let (found, report) = run(&records, &NAMED);
    assert_eq!(report["complete"], false);
    assert_eq!(found, ["inside"], "{report}");
}

/// That a request never ran is said only of a closed run that a named
/// broker recorded whole. Otherwise its absence shows nothing.
#[test]
fn what_was_not_recorded_whole_is_neither_inside_nor_never_run() {
    let without_broker: Vec<&str> = NAMED[2..].to_vec();
    let (found, report) = run(&rows(BASE), &without_broker);
    assert_eq!(found, ["not_comparable"], "{report}");
    assert_eq!(report["authorizations"][0]["reason"], "no_broker_named");
    for missing in ["worker-1:start", "worker-1:end", "run-1:end"] {
        let mut records = rows(BASE);
        records.retain(|r| r["id"] != missing);
        assert_eq!(run(&records, &NAMED).0, ["not_comparable"], "{missing}");
    }
    // The same for a request that did not run: its run has no end.
    let mut records = rows("approved-and-never-run");
    assert_eq!(run(&records, &NAMED).0, ["not_executed"]);
    records.retain(|r| r["id"] != "run-1:end");
    assert_eq!(run(&records, &NAMED).0, ["not_comparable"]);
    assert_eq!(
        run(&rows("approved-and-never-run"), &without_broker).0,
        ["not_comparable"]
    );
    // A loss of records over the worker.
    let mut records = rows(BASE);
    let start = the(&mut records, |r| r["id"] == "worker-1:start").clone();
    let mut gap = start.clone();
    gap["source"] = "pasu.ebpf".into();
    gap["id"] = "gap-1".into();
    gap["kind"] = "gap".into();
    gap["quality"] = "partial".into();
    for name in ["claimed_run", "cause", "target"] {
        gap.as_object_mut().unwrap().remove(name);
    }
    gap["occurred"]["precision_ns"] = 300.into();
    records.push(gap);
    let (found, report) = run(&records, &NAMED);
    assert_eq!(found, ["not_comparable"], "{report}");
}

/// Which policy was in force is not decided by how two record identifiers
/// sort. Two statements that cannot be told apart in time and name
/// different policies leave it unknown.
#[test]
fn two_policies_at_one_time_are_not_ordered_by_their_identifiers() {
    for id in ["a", "z"] {
        for precision in [1, 10] {
            let mut records = rows(RULE);
            let policy = run_scope(&mut records);
            policy["occurred"]["ns"] = 99_999.into();
            policy["occurred"]["precision_ns"] = precision.into();
            let mut other = policy.clone();
            other["id"] = id.into();
            other["authorization"]["policy"]["files"][0]["digest"] = "sha256:policy-b".into();
            records.push(other);
            let (found, report) = run(&records, &NAMED);
            assert_eq!(found, ["not_comparable"], "{id} {precision}: {report}");
            assert_eq!(report["authorizations"][0]["reason"], "policy_not_verified");
        }
    }
    // The same statement twice, under two identifiers, is one policy.
    let mut records = rows(RULE);
    let mut again = run_scope(&mut records).clone();
    again["id"] = "a".into();
    records.push(again);
    assert_eq!(run(&records, &NAMED).0, ["inside"]);
}

/// A condition with no value has no other field. A record that adds one is
/// refused whole and counted once.
#[test]
fn a_condition_with_a_field_it_does_not_have_is_refused() {
    for state in [
        "not_specified",
        "not_supported",
        "forbidden",
        "unrestricted",
    ] {
        let mut records = rows(RULE);
        call_scope(&mut records)["authorization"]["conditions"]["tool"] =
            serde_json::json!({"state": state, "unwanted": "unexpected-value"});
        let (found, report) = run(&records, &NAMED);
        assert!(found.is_empty(), "{state}: {found:?}");
        assert_eq!(report["input"]["rejected"], 1, "{state}");
        assert_eq!(report["complete"], false, "{state}");
        assert!(!report.to_string().contains("unexpected-value"));
    }
}

/// A record of version 4 from a source that was not named as a host
/// collector confirms nothing: no membership, no cause, and nothing a scope
/// is compared with.
#[test]
fn an_observation_of_a_source_not_named_confirms_nothing() {
    for flags in [
        &NAMED[..],
        &NAMED[..2],
        &[
            "--broker",
            "pasu.broker",
            "--authorization-source",
            "pasu-proxy",
        ],
    ] {
        let mut records = rows("path-under-the-prefix");
        the(&mut records, |r| r["kind"] == "file_access")["source"] = "app.net".into();
        let report = cli(&records, flags);
        let text = report.to_string();
        for incident in report["incidents"].as_array().unwrap() {
            for part in ["memberships", "causes"] {
                for entry in incident[part].as_array().unwrap() {
                    let key = entry.get("record").or(entry.get("action")).unwrap();
                    if key.as_str().unwrap().starts_with("app.net/") {
                        assert_ne!(entry["level"], "confirmed", "{text}");
                    }
                }
            }
        }
        for state in ["forbidden", "unrestricted"] {
            call_scope(&mut records)["authorization"]["conditions"]["path"] =
                serde_json::json!({"state": state});
            let found = results(&cli(&records, flags));
            assert!(
                found.iter().all(|result| result == "not_comparable"),
                "{state} {found:?}"
            );
        }
    }
    // Both axes and the whole observed, from a source not named: the same.
    let mut records = rows("path-under-the-prefix");
    let open = the(&mut records, |r| r["kind"] == "file_access");
    open["source"] = "app.net".into();
    assert_eq!(open["quality"], "observed");
    assert_eq!(run(&records, &NAMED).0, ["not_comparable"]);
    // The same name as a named collector does not help a record the
    // operator did not name: with no collector named, nothing is confirmed.
    let report = cli(&rows("path-under-the-prefix"), &NAMED[..2]);
    assert!(!report["incidents"]
        .to_string()
        .contains("\"level\":\"confirmed\",\"reason\":{\"record\":\"pasu.broker/worker-1:start\""));
}

/// The source of OTLP/JSON input is an application's. It is named as
/// trusted for nothing, whatever kind of input is read.
#[test]
fn the_application_source_is_named_as_trusted_for_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("events.jsonl");
    let lines: String = rows(RULE).iter().map(|r| format!("{r}\n")).collect();
    std::fs::write(&file, lines).unwrap();
    let export = dir.path().join("trace.json");
    std::fs::write(&export, r#"{"resourceSpans":[]}"#).unwrap();
    for flag in [
        "--launcher",
        "--broker",
        "--host-source",
        "--authorization-source",
    ] {
        for mixed in [false, true] {
            let mut command = std::process::Command::new(BIN);
            command
                .args(["replay", "--format", "json", "--events"])
                .arg(&file);
            command.args([flag, "app.otlp"]);
            if mixed {
                command.arg("--otlp-json").arg(&export);
                command.args(["--otlp-collected-unix-ns", "10000"]);
            }
            let out = command.output().unwrap();
            assert!(!out.status.success(), "{flag} {mixed}");
            assert!(out.stdout.is_empty(), "{flag} {mixed}");
            assert!(String::from_utf8_lossy(&out.stderr).contains("app.otlp"));
        }
    }
}

/// The result is of the set of records: read backwards, every case says
/// what it said.
#[test]
fn the_order_of_the_records_changes_nothing() {
    for case in wire() {
        let (forward, _) = replay(&case, |_| {});
        let (backward, _) = replay(&case, |records| records.reverse());
        assert_eq!(
            forward.get("authorizations"),
            backward.get("authorizations"),
            "{}",
            case["name"]
        );
        assert_eq!(
            forward["incidents"], backward["incidents"],
            "{}",
            case["name"]
        );
    }
}

/// Two scopes that name one decision: which of them the run was under is
/// not known, and neither is compared.
#[test]
fn a_decision_is_the_decision_of_one_scope() {
    let mut records = rows(RULE);
    let mut again = call_scope(&mut records).clone();
    again["id"] = "scope-2".into();
    records.push(again);
    let (found, report) = run(&records, &NAMED);
    assert_eq!(found, ["not_comparable", "not_comparable"], "{report}");
    assert_eq!(
        report["authorizations"][0]["reason"],
        "decision_scoped_more_than_once"
    );
}

/// A path the collector did not resolve is not compared, even when the
/// string it recorded is absolute and under the prefix.
#[test]
fn a_path_that_was_not_resolved_is_not_compared_whatever_it_looks_like() {
    let mut records = rows("path-under-the-prefix");
    let open = the(&mut records, |r| r["kind"] == "file_access");
    open["quality"] = "partial".into();
    open["evidence_quality"]["target"] = "partial".into();
    let (found, report) = run(&records, &NAMED);
    assert_eq!(found, ["not_comparable"], "{report}");
    assert_eq!(
        report["authorizations"][0]["reason"],
        "condition_not_compared"
    );
}

/// The library says of unread input what the program prints.
#[test]
fn the_analysis_itself_says_what_unread_input_leaves_open() {
    use pasu_correlation::ScopeResult;
    for (name, was) in [
        (BASE, ScopeResult::Inside),
        ("approved-and-never-run", ScopeResult::NotExecuted),
        ("approved-and-run-after-the-period", ScopeResult::Expired),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("events.jsonl");
        let lines: String = rows(name).iter().map(|r| format!("{r}\n")).collect();
        std::fs::write(&file, lines).unwrap();
        let mut input = Input::default();
        input.read_events(&file).unwrap();
        let trust = Trust {
            launchers: &["pasu.run"],
            brokers: &["pasu.broker"],
            hosts: &["pasu.ebpf"],
            authorizers: &["pasu-proxy"],
        };
        let analysis = analyze(&input.records, trust, Limits::default());
        assert_eq!(analysis.authorizations[0].result, was, "{name}");
        let unread = analysis.with_unread_input();
        let kept = was == ScopeResult::Expired;
        assert_eq!(unread.authorizations[0].result == was, kept, "{name}");
        if !kept {
            assert_eq!(unread.authorizations[0].result, ScopeResult::NotComparable);
            assert_eq!(unread.authorizations[0].reason, "input_incomplete");
        }
    }
}
