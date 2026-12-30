use pasu_events::*;
use serde_json::{json, Value};

fn sample() -> Value {
    json!({"version":1,"source":"kernel","id":"e-9","evidence":"log:9",
        "occurred":{"clock":"boot","ns":104,"precision_ns":1},
        "collected":{"clock":"unix","ns":230,"precision_ns":1},
        "quality":"observed","scope":{"host":"local","boot":"b1","cgroup":3,"generation":43},
        "process":{"pid":9,"start_ns":101},"kind":"connect_attempt"})
}

fn read(v: Value) -> Event {
    Event::decode(&v.to_string()).unwrap()
}

fn run() -> Run {
    Run {
        id: "a".into(),
        scope: read(sample()).scope.unwrap(),
        start_ns: 100,
        end_ns: Some(110),
    }
}

#[test]
fn strict_roundtrip() {
    let e = read(sample());
    assert_eq!(serde_json::to_value(&e).unwrap(), sample());
    for (k, v) in [
        ("version", json!(5)),
        ("approval", json!({"request_id":"r-1"})),
        ("version", json!(0)),
        ("target", json!({"tool":"read"})),
        ("cause", json!({"source":"a","id":"1"})),
        ("parent", json!({"pid":1,"start_ns":1})),
        ("source", json!("  ")),
        ("input", json!("secret")),
        ("id", Value::Null),
        ("quality", json!("good")),
        ("process", json!({"pid":0,"start_ns":101})),
    ] {
        let mut bad = sample();
        bad[k] = v;
        assert!(Event::decode(&bad.to_string()).is_err(), "{k}");
    }
    let mut bad = sample();
    bad["occurred"]["precision_ns"] = json!(0);
    assert!(Event::decode(&bad.to_string()).is_err());
}

#[test]
fn separate_overlapping_runs_with_reused_pid() {
    let a = run();
    let mut b = run();
    b.id = "b".into();
    b.scope.generation += 1;
    let mut second = sample();
    second["scope"]["generation"] = json!(44);
    second["process"]["start_ns"] = json!(102);
    let first = read(sample());
    let next = read(second);
    assert_ne!(first.process_key(), next.process_key());
    for (e, matched, other) in [(&first, &a, &b), (&next, &b, &a)] {
        assert_eq!(
            attribute(e, &[matched.clone(), other.clone()]),
            Attribution::Confirmed(&matched.id)
        );
        assert_eq!(
            attribute(e, std::slice::from_ref(other)),
            Attribution::Unknown
        );
    }
}

#[test]
fn claim_does_not_establish_identity() {
    let mut v = sample();
    v["claimed_run"] = json!("unrelated");
    assert_eq!(attribute(&read(v.clone()), &[run()]), Attribution::Unknown);
    v["claimed_run"] = json!("a");
    v["scope"] = Value::Null;
    v["process"] = Value::Null;
    assert_eq!(attribute(&read(v), &[run()]), Attribution::Unknown);
}

#[test]
fn delayed_coarse_and_incomplete_evidence() {
    let mut a = run();
    let e = read(sample());
    assert_eq!(attribute(&e, &[a.clone(), a.clone()]), Attribution::Unknown);
    a.end_ns = Some(104);
    assert_eq!(attribute(&e, &[a.clone()]), Attribution::Unknown);
    a.end_ns = None;
    assert_eq!(attribute(&e, &[a]), Attribution::Candidate("a"));
    let mut v = sample();
    v["occurred"]["precision_ns"] = json!(10);
    assert_eq!(
        attribute(&read(v.clone()), &[run()]),
        Attribution::Candidate("a")
    );
    v["occurred"]["clock"] = json!("unix");
    assert_eq!(attribute(&read(v), &[run()]), Attribution::Unknown);
}

#[test]
fn gaps_and_decisions_are_not_host_activity() {
    for kind in ["gap", "decision", "tool_request"] {
        let mut v = sample();
        v["kind"] = json!(kind);
        if kind == "decision" {
            v["verdict"] = json!("deny");
        }
        if kind == "gap" {
            v["quality"] = json!("unknown");
        }
        assert_eq!(attribute(&read(v), &[run()]), Attribution::Unknown);
    }
}

#[test]
fn launcher_lifecycle_matches_host_boot_and_generation() {
    let mut start = sample();
    start["kind"] = json!("run_start");
    start["claimed_run"] = json!("a");
    start["process"] = Value::Null;
    start["occurred"]["ns"] = json!(100);
    let mut end = start.clone();
    end["kind"] = json!("run_end");
    end["id"] = json!("end");
    end["occurred"]["ns"] = json!(110);
    let first = read(start);
    let a = Run::from_launcher(&first, Some(&read(end.clone()))).unwrap();
    assert_eq!(
        attribute(&read(sample()), &[a]),
        Attribution::Confirmed("a")
    );
    end["scope"]["boot"] = json!("another");
    assert!(Run::from_launcher(&first, Some(&read(end))).is_err());
    assert!(Run::from_launcher(&read(sample()), None).is_err());
    assert!(Run::from_launcher(&first, None).unwrap().end_ns.is_none());
}

#[test]
fn untrusted_scope_never_confirms_an_application_claim() {
    let mut v = sample();
    v["claimed_run"] = json!("a");
    let event = Event::from_application(&v.to_string()).unwrap();
    assert_eq!(attribute(&event, &[run()]), Attribution::Unknown);
    assert_eq!(event.process_key(), None);
    assert!(matches!(
        Event::decode(&"x".repeat(MAX_BYTES + 1)),
        Err(Error::TooLarge)
    ));
}

fn v2() -> Value {
    let mut v = sample();
    v["version"] = json!(2);
    v["kind"] = json!("process_start");
    v["parent"] = json!({"pid":4,"start_ns":90});
    v["target"] = json!({"path":"/usr/bin/curl"});
    v["cause"] = json!({"source":"agent","id":"request-8"});
    v
}

#[test]
fn version_two_carries_parent_target_and_cause() {
    let event = read(v2());
    assert_eq!(serde_json::to_value(&event).unwrap(), v2());
    assert_eq!(
        event.parent,
        Some(Process {
            pid: 4,
            start_ns: 90
        })
    );
    assert_eq!(event.target, Some(Target::Path("/usr/bin/curl".into())));
    for target in [
        json!({"tool":"read_file"}),
        json!({"endpoint":{"host":"203.0.113.9","port":443}}),
    ] {
        let mut v = v2();
        v["target"] = target;
        read(v);
    }
}

#[test]
fn version_two_rejects_implausible_or_oversized_fields() {
    let long = "x".repeat(MAX_PATH_BYTES + 1);
    for (k, bad) in [
        ("target", json!({"path":""})),
        ("target", json!({"path":long})),
        ("target", json!({"path":"a\nb"})),
        ("target", json!({"tool":"x".repeat(257)})),
        ("target", json!({"endpoint":{"host":" ","port":443}})),
        ("target", json!({"endpoint":{"host":"h","port":70000}})),
        (
            "target",
            json!({"endpoint":{"host":"h","port":443,"path":"/"}}),
        ),
        ("target", json!({"arguments":"secret"})),
        ("target", json!({"tool":"a","path":"b"})),
        ("cause", json!({"source":"","id":"1"})),
        ("cause", json!({"source":"a","id":"1","input":"x"})),
        ("parent", json!({"pid":0,"start_ns":90})),
        ("parent", json!({"pid":4,"start_ns":102})),
    ] {
        let mut v = v2();
        v[k] = bad.clone();
        assert!(Event::decode(&v.to_string()).is_err(), "{k} {bad}");
    }
    let mut v = v2();
    v.as_object_mut().unwrap().remove("process");
    assert!(
        Event::decode(&v.to_string()).is_err(),
        "a parent needs its child"
    );
}

#[test]
fn version_one_records_still_decode_and_keep_their_meaning() {
    let event = read(sample());
    assert_eq!(event.version, 1);
    assert_eq!(
        (event.parent, &event.target, &event.cause),
        (None, &None, &None)
    );
    assert_eq!(serde_json::to_value(&event).unwrap(), sample());
}

#[test]
fn an_application_keeps_its_target_but_not_host_identity() {
    let mut v = v2();
    v["kind"] = json!("tool_request");
    v["target"] = json!({"tool":"read_file"});
    let event = Event::from_application(&v.to_string()).unwrap();
    assert!(event.scope.is_none() && event.process.is_none() && event.parent.is_none());
    assert_eq!(event.target, Some(Target::Tool("read_file".into())));
    assert!(event.cause.is_some());
}

fn decision(verdict: &str, approval: Value) -> Value {
    json!({"version":3,"source":"pasu-proxy","id":"d-1","evidence":"sha256:00",
        "occurred":{"clock":"unix","ns":104,"precision_ns":1000},
        "collected":{"clock":"unix","ns":104,"precision_ns":1000},
        "quality":"observed","kind":"decision","verdict":verdict,
        "target":{"tool":"transfer_funds"},
        "cause":{"source":"gen_ai.tool.call","id":"call_1"},
        "approval":approval})
}

#[test]
fn version_three_carries_the_approval_of_a_decision() {
    let ask = decision("ask", json!({"request_id":"r-1"}));
    let allow = decision(
        "allow",
        json!({"request_id":"r-1","response_kind":"approved","actor_id":"alice"}),
    );
    let refused = decision(
        "deny",
        json!({"request_id":"r-1","response_kind":"approved","refusal":"actor_unidentified"}),
    );
    for value in [ask, allow.clone(), refused] {
        let event = read(value.clone());
        // Written again, the record is the same JSON value.
        assert_eq!(serde_json::to_value(&event).unwrap(), value);
    }
    for kind in [
        "denied",
        "expired",
        "cancelled",
        "disconnected",
        "error",
        "unclassified",
    ] {
        read(decision(
            "deny",
            json!({"request_id":"r-1","response_kind":kind}),
        ));
        // A named approver on a refusal is kept.
        read(decision(
            "deny",
            json!({"request_id":"r-1","response_kind":kind,"actor_id":"alice"}),
        ));
    }
    let approval = read(allow).approval.unwrap();
    assert_eq!(approval.response_kind, Some(ResponseKind::Approved));
    assert_eq!(approval.actor_id.as_deref(), Some("alice"));
    // The call reference stays where it was: the request key is another thing.
    assert_eq!(approval.request_id, "r-1");
}

#[test]
fn an_approval_must_agree_with_its_verdict() {
    let bad = [
        // An ask has no answer yet.
        (
            "ask",
            json!({"request_id":"r-1","response_kind":"approved"}),
        ),
        ("ask", json!({"request_id":"r-1","actor_id":"alice"})),
        // Only an approval allows, and an allow was not refused.
        ("allow", json!({"request_id":"r-1"})),
        (
            "allow",
            json!({"request_id":"r-1","response_kind":"denied","actor_id":"alice"}),
        ),
        (
            "allow",
            json!({"request_id":"r-1","response_kind":"expired"}),
        ),
        (
            "allow",
            json!({"request_id":"r-1","response_kind":"approved","refusal":"actor_unidentified"}),
        ),
        // A denial states its answer, and an approval that was denied states why.
        ("deny", json!({"request_id":"r-1"})),
        (
            "deny",
            json!({"request_id":"r-1","response_kind":"approved"}),
        ),
        (
            "deny",
            json!({"request_id":"r-1","response_kind":"denied","refusal":"actor_unidentified"}),
        ),
        // Refused for naming nobody, and a name: one of the two is false.
        (
            "deny",
            json!({"request_id":"r-1","response_kind":"approved","actor_id":"alice",
                "refusal":"actor_unidentified"}),
        ),
        // Field rules.
        ("ask", json!({"request_id":" "})),
        ("ask", json!({})),
        (
            "deny",
            json!({"request_id":"r-1","response_kind":"refused"}),
        ),
        (
            "deny",
            json!({"request_id":"r-1","response_kind":"denied","actor_id":"a\nb"}),
        ),
        (
            "deny",
            json!({"request_id":"r-1","response_kind":"denied","reason":"policy text"}),
        ),
        (
            "deny",
            json!({"request_id":"r-1","response_kind":"denied","refusal":"other"}),
        ),
    ];
    for (verdict, approval) in bad {
        let value = decision(verdict, approval);
        assert!(Event::decode(&value.to_string()).is_err(), "{value}");
    }
}

#[test]
fn an_approval_belongs_to_a_version_three_decision_only() {
    let approval = json!({"request_id":"r-1"});
    for version in [1, 2] {
        let mut value = decision("ask", approval.clone());
        value["version"] = json!(version);
        if version == 1 {
            value.as_object_mut().unwrap().remove("target");
            value.as_object_mut().unwrap().remove("cause");
        }
        assert_eq!(
            Event::decode(&value.to_string()),
            Err(Error::InvalidFields),
            "version {version}"
        );
    }
    // Not on a record that is no decision.
    let mut request = decision("ask", approval);
    request["kind"] = json!("tool_request");
    request.as_object_mut().unwrap().remove("verdict");
    assert!(Event::decode(&request.to_string()).is_err());
    // Version 3 without the object is a version 2 record in a newer envelope.
    let mut plain = decision("deny", Value::Null);
    plain.as_object_mut().unwrap().remove("approval");
    assert_eq!(read(plain).approval, None);
    let mut future = decision("ask", json!({"request_id":"r-1"}));
    future["version"] = json!(5);
    assert_eq!(
        Event::decode(&future.to_string()),
        Err(Error::UnsupportedVersion(5))
    );
}

#[test]
fn earlier_versions_are_written_back_without_version_three_fields() {
    for value in [sample(), v2()] {
        let again = serde_json::to_value(read(value.clone())).unwrap();
        assert_eq!(again, value);
        assert!(again.get("approval").is_none());
    }
    assert_eq!((VERSION, APPROVAL_VERSION), (2, 3));
}

#[test]
fn an_application_cannot_assert_who_approved() {
    let claimed = decision(
        "allow",
        json!({"request_id":"r-1","response_kind":"approved","actor_id":"alice"}),
    );
    let event = Event::from_application(&claimed.to_string()).unwrap();
    assert_eq!(event.approval, None);
    assert_eq!(event.verdict, Some(Verdict::Allow));
}

// --- Version 4: authorization scopes, their withdrawal, evidence axes ---

fn view() -> Value {
    json!({"host":"host-1","boot":"boot-1",
        "mount_namespace":{"id":4026531841u64,"start_ns":900},"root":"/"})
}

fn scope_record() -> Value {
    let unstated = json!({"state":"not_specified"});
    json!({"version":4,"source":"pasu-proxy","id":"scope-1","evidence":"scope:1",
        "occurred":{"clock":"boot","ns":1500,"precision_ns":1},
        "collected":{"clock":"unix","ns":230,"precision_ns":1},
        "quality":"observed","kind":"authorization_scope",
        "authorization":{
            "level":"call",
            "run":{"host":"host-1","boot":"boot-1","cgroup":4101,"generation":1000},
            "decision":{"source":"pasu-proxy","id":"1-0"},
            "asked":true,"request_id":"k1","requested":{"tool":"read_file"},
            "policy":{"semantics_version":1,
                "files":[{"layer":"default","digest":"sha256:aa"},{"layer":"user","digest":"sha256:bb"}],
                "rule":{"file":1,"index":0,"name":"allow-read"}},
            "conditions":{"tool":{"state":"exact","value":"read_file"},"host":unstated,
                "path":{"state":"prefix","value":"/srv/data","view":view()},
                "period":unstated,"program":unstated},
            "valid":{"clock":"boot","from_ns":1000,"until_ns":2000}}})
}

fn revoked() -> Value {
    json!({"version":4,"source":"pasu-proxy","id":"revoke-1","evidence":"revoke:1",
        "occurred":{"clock":"boot","ns":1600,"precision_ns":1},
        "collected":{"clock":"unix","ns":230,"precision_ns":1},
        "quality":"observed","kind":"authorization_revoked",
        "revokes":{"source":"pasu-proxy","id":"scope-1"}})
}

fn observed_open() -> Value {
    json!({"version":4,"source":"pasu.ebpf","id":"open-1","evidence":"open:1",
        "occurred":{"clock":"boot","ns":1700,"precision_ns":1},
        "collected":{"clock":"unix","ns":230,"precision_ns":1},
        "quality":"partial","kind":"file_access",
        "scope":{"host":"host-1","boot":"boot-1","cgroup":4101,"generation":1000},
        "process":{"pid":9,"start_ns":1100},
        "target":{"path":"report.txt"},
        "evidence_quality":{"run":"observed","target":"partial"},
        "view":{"mount_namespace":{"id":4026531841u64,"start_ns":900},"root":"/"}})
}

fn put(mut value: Value, path: &str, new: Value) -> Value {
    let mut at = &mut value;
    let keys: Vec<&str> = path.split('.').collect();
    for key in &keys[..keys.len() - 1] {
        at = &mut at[*key];
    }
    at[keys[keys.len() - 1]] = new;
    value
}

fn without(mut value: Value, path: &str) -> Value {
    let mut at = &mut value;
    let keys: Vec<&str> = path.split('.').collect();
    for key in &keys[..keys.len() - 1] {
        at = &mut at[*key];
    }
    at.as_object_mut().unwrap().remove(keys[keys.len() - 1]);
    value
}

fn refused(value: &Value) -> bool {
    Event::decode(&value.to_string()).is_err()
}

#[test]
fn version_four_carries_a_scope_its_withdrawal_and_the_axes() {
    assert_eq!((AUTHORIZATION_VERSION, MAX_VERSION), (4, 4));
    for sample in [scope_record(), revoked(), observed_open()] {
        let event = read(sample.clone());
        // Read and written again it is the same JSON value.
        assert_eq!(serde_json::to_value(&event).unwrap(), sample);
    }
    let event = read(scope_record());
    let scope = event.authorization.unwrap();
    assert_eq!(scope.level, ScopeLevel::Call);
    assert_eq!(scope.policy.files.len(), 2);
    assert!(matches!(scope.conditions.path, Condition::Prefix { .. }));
    let open = read(observed_open());
    assert_eq!(
        open.evidence_quality,
        Some(EvidenceQuality {
            run: Quality::Observed,
            target: Quality::Partial
        })
    );
}

/// The eleven inputs that the reference comparison of the scope controls
/// once read as inside. Each is refused where it is read, before anything is
/// compared: a part that is missing or of the wrong type on both sides is
/// not a part that agrees.
#[test]
fn a_scope_whose_identifiers_or_structure_are_not_whole_is_refused() {
    let v = "authorization.conditions.path.view";
    let bad_views = [
        ("mount_namespace.id", json!(true)),
        ("mount_namespace.id", json!(-1)),
        ("mount_namespace.start_ns", json!(false)),
        ("host", json!("")),
        ("root", json!("")),
    ];
    for (field, value) in bad_views {
        let bad = put(scope_record(), &format!("{v}.{field}"), value.clone());
        assert!(refused(&bad), "condition view {field} {value}");
    }
    // The same parts on the side of the observation.
    for (field, value) in [
        ("view.mount_namespace.id", json!(true)),
        ("view.mount_namespace.id", json!(-1)),
        ("view.mount_namespace.start_ns", json!(false)),
        ("view.root", json!("")),
        ("scope.host", json!("")),
    ] {
        assert!(
            refused(&put(observed_open(), field, value.clone())),
            "observation {field} {value}"
        );
    }
    for part in ["generation", "host", "cgroup", "boot"] {
        let bad = without(scope_record(), &format!("authorization.run.{part}"));
        assert!(refused(&bad), "run without {part}");
    }
    // The reference a withdrawal names, and the scope's own identity.
    for part in ["source", "id"] {
        assert!(
            refused(&put(scope_record(), part, json!(""))),
            "scope {part}"
        );
        assert!(refused(&put(
            revoked(),
            &format!("revokes.{part}"),
            json!("")
        )));
        assert!(refused(&without(revoked(), &format!("revokes.{part}"))));
    }
    assert!(refused(&without(revoked(), "revokes")));
    assert!(refused(&put(revoked(), "revokes", Value::Null)));
    assert!(refused(&put(revoked(), "revokes", json!({}))));
    // Parts of a view that are missing are refused like parts that are wrong.
    for part in ["id", "start_ns"] {
        assert!(refused(&without(
            scope_record(),
            &format!("{v}.mount_namespace.{part}")
        )));
        assert!(refused(&without(
            observed_open(),
            &format!("view.mount_namespace.{part}")
        )));
    }
}

/// What a valid record may leave out stays out, and is for the comparison
/// to report as not comparable: it is not refused.
#[test]
fn what_a_scope_may_leave_out_is_read_as_absent() {
    for path in [
        "authorization.run",
        "authorization.request_id",
        "authorization.requested",
        "authorization.valid",
        "authorization.policy.rule",
        "authorization.conditions.path.view",
    ] {
        let event = read(without(scope_record(), path));
        assert_eq!(
            serde_json::to_value(&event).unwrap(),
            without(scope_record(), path),
            "{path}"
        );
    }
    read(without(observed_open(), "view"));
}

#[test]
fn a_scope_states_conditions_this_version_reads() {
    let refuse = |path: &str, value: Value| {
        assert!(
            refused(&put(scope_record(), path, value.clone())),
            "{path} {value}"
        );
    };
    let c = "authorization.conditions";
    refuse(
        &format!("{c}.tool"),
        json!({"state":"prefix","value":"read"}),
    );
    refuse(&format!("{c}.tool"), json!({"state":"exact","value":""}));
    refuse(&format!("{c}.tool"), json!({"state":"allowed"}));
    refuse(
        &format!("{c}.host"),
        json!({"state":"suffix","value":"example.test"}),
    );
    refuse(&format!("{c}.host"), json!({"state":"suffix","value":"."}));
    refuse(&format!("{c}.host"), json!({"state":"prefix","value":"/x"}));
    refuse(
        &format!("{c}.path"),
        json!({"state":"prefix","value":"srv/data"}),
    );
    refuse(
        &format!("{c}.path"),
        json!({"state":"prefix","value":"/srv/../etc"}),
    );
    refuse(&format!("{c}.path"), json!({"state":"suffix","value":".x"}));
    refuse(
        &format!("{c}.program"),
        json!({"state":"exact","value":"git"}),
    );
    refuse(&format!("{c}.period"), json!({"state":"exact","value":"x"}));
    assert!(refused(&without(scope_record(), &format!("{c}.program"))));
    refuse("authorization.policy.semantics_version", json!(2));
    refuse("authorization.policy.files", json!([]));
    refuse(
        "authorization.policy.files",
        json!([{"layer":"site","digest":"sha256:aa"}]),
    );
    refuse("authorization.policy.rule.file", json!(2));
    refuse(
        "authorization.valid",
        json!({"clock":"boot","from_ns":2000,"until_ns":2000}),
    );
    refuse("authorization.level", json!("tool"));
    refuse("authorization.decision.id", json!(""));
    refuse("authorization.request_id", json!(" "));
    refuse("authorization.argument", json!("secret"));
    // A call scope names its decision. A run scope names none, and asks no one.
    assert!(refused(&without(scope_record(), "authorization.decision")));
    let run = |change: fn(Value) -> Value| {
        let mut value = without(scope_record(), "authorization.decision");
        value = without(
            without(value, "authorization.request_id"),
            "authorization.requested",
        );
        value = put(value, "authorization.asked", json!(false));
        change(put(value, "authorization.level", json!("run")))
    };
    read(run(|v| v));
    assert!(refused(&run(|v| put(
        v,
        "authorization.asked",
        json!(true)
    ))));
    assert!(refused(&run(|v| without(v, "authorization.run"))));
    // A request key and a requested target belong to a scope that was asked for.
    assert!(refused(&put(
        scope_record(),
        "authorization.asked",
        json!(false)
    )));
}

#[test]
fn the_fields_of_version_four_belong_to_their_kinds_and_to_version_four() {
    for sample in [scope_record(), revoked(), observed_open()] {
        assert!(refused(&put(sample, "version", json!(3))));
    }
    // A scope with no body, a body on another kind, and the same for a
    // withdrawal.
    assert!(refused(&without(scope_record(), "authorization")));
    assert!(refused(&put(
        revoked(),
        "authorization",
        scope_record()["authorization"].clone()
    )));
    assert!(refused(&put(
        scope_record(),
        "revokes",
        revoked()["revokes"].clone()
    )));
    // Axes and a view are a host observation's.
    let axes = json!({"run":"observed","target":"observed"});
    assert!(refused(&put(
        scope_record(),
        "evidence_quality",
        axes.clone()
    )));
    assert!(refused(&put(
        decision("allow", Value::Null),
        "evidence_quality",
        axes.clone()
    )));
    assert!(refused(&put(
        without(observed_open(), "scope"),
        "process",
        Value::Null
    )));
    assert!(refused(&put(
        scope_record(),
        "view",
        observed_open()["view"].clone()
    )));
    // A scope is not a host record and not a decision.
    assert!(refused(&put(scope_record(), "verdict", json!("allow"))));
    assert!(refused(&put(
        scope_record(),
        "scope",
        observed_open()["scope"].clone()
    )));
    assert!(refused(&put(scope_record(), "quality", json!("partial"))));
}

/// The overall quality is the weaker axis or lower. A record that claims
/// more as a whole than its parts is refused.
#[test]
fn the_overall_quality_is_never_above_an_axis() {
    let with = |run: &str, target: &str, overall: &str| {
        let value = put(
            observed_open(),
            "evidence_quality",
            json!({"run":run,"target":target}),
        );
        put(value, "quality", json!(overall))
    };
    for (run, target, overall) in [
        ("observed", "partial", "partial"),
        ("partial", "observed", "partial"),
        ("observed", "observed", "observed"),
        ("observed", "observed", "partial"),
        ("observed", "partial", "unknown"),
    ] {
        read(with(run, target, overall));
    }
    for (run, target, overall) in [
        ("observed", "partial", "observed"),
        ("partial", "unknown", "partial"),
        ("unknown", "observed", "observed"),
    ] {
        assert!(
            refused(&with(run, target, overall)),
            "{run} {target} {overall}"
        );
    }
    // One axis alone is no pair of axes.
    assert!(refused(&without(
        observed_open(),
        "evidence_quality.target"
    )));
    assert!(refused(&put(
        observed_open(),
        "evidence_quality.run",
        json!("good")
    )));
}

#[test]
fn an_application_states_no_scope_no_withdrawal_and_no_axes() {
    for sample in [scope_record(), revoked()] {
        assert!(Event::from_application(&sample.to_string()).is_err());
    }
    let open = Event::from_application(&observed_open().to_string()).unwrap();
    assert!(open.evidence_quality.is_none() && open.view.is_none() && open.scope.is_none());
}

#[test]
fn earlier_versions_read_as_they_did_beside_version_four() {
    for old in [sample(), v2()] {
        let event = read(old.clone());
        assert_eq!(serde_json::to_value(&event).unwrap(), old);
        assert!(refused(&put(
            old.clone(),
            "evidence_quality",
            json!({"run":"observed","target":"observed"})
        )));
    }
    let mut future = sample();
    future["version"] = json!(5);
    assert_eq!(
        Event::decode(&future.to_string()),
        Err(Error::UnsupportedVersion(5))
    );
}

/// A state with no value is that state and nothing more. A field it does
/// not have is refused for every state, and what is read is written back
/// as it was.
#[test]
fn a_condition_holds_only_the_fields_of_its_state() {
    let c = "authorization.conditions";
    for state in [
        "not_specified",
        "not_supported",
        "forbidden",
        "unrestricted",
    ] {
        let plain = put(
            scope_record(),
            &format!("{c}.tool"),
            json!({"state": state}),
        );
        assert_eq!(
            serde_json::to_value(read(plain.clone())).unwrap(),
            plain,
            "{state}"
        );
        for (field, value) in [
            ("unwanted", json!("unexpected-value")),
            ("value", json!("read_file")),
            ("view", view()),
        ] {
            let mut stated = json!({"state": state});
            stated[field] = value;
            let bad = put(scope_record(), &format!("{c}.tool"), stated);
            assert_eq!(
                Event::decode(&bad.to_string()),
                Err(Error::Malformed),
                "{state} {field}"
            );
        }
    }
    // A state with a value needs it, and takes no field beside its own.
    for stated in [
        json!({"state":"exact"}),
        json!({"state":"exact","value":"read_file","unwanted":1}),
        json!({"state":"exact","value":7}),
    ] {
        assert!(
            refused(&put(scope_record(), &format!("{c}.tool"), stated.clone())),
            "{stated}"
        );
    }
    assert!(refused(&put(
        scope_record(),
        &format!("{c}.host"),
        json!({"state":"suffix","value":".example.test","view":view()})
    )));
    assert!(refused(&put(
        scope_record(),
        &format!("{c}.path"),
        json!({"state":"prefix"})
    )));
    read(put(
        scope_record(),
        &format!("{c}.host"),
        json!({"state":"suffix","value":".example.test"}),
    ));
}
