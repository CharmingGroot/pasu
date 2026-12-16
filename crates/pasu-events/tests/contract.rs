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
        ("version", json!(2)),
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
