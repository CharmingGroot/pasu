//! Tool requests that name no call, and the gaps of collection: listed with
//! the time the records give, and linked to nothing.

use pasu_correlation::{analyze, Analysis, Key, Limits, Note, Trust, Unlinked};
use pasu_events::Event;
use serde_json::{json, Value};

fn time(clock: &str, ns: u64) -> Value {
    json!({"clock": clock, "ns": ns, "precision_ns": 7})
}

fn record(value: Value) -> Event {
    Event::decode(&value.to_string()).unwrap()
}

fn span(id: &str, call: Option<&str>) -> Event {
    let mut value = json!({"version":2,"source":"app.otlp","id":id,"evidence":format!("otel:{id}"),
        "occurred":time("unix", 500),"collected":time("unix", 900),
        "quality":"observed","kind":"tool_request","claimed_run":"run-1",
        "target":{"tool":"read_file"}});
    if let Some(call) = call {
        value["cause"] = json!({"source":"gen_ai.tool.call","id":call});
    }
    record(value)
}

fn decision() -> Event {
    record(
        json!({"version":2,"source":"pasu-proxy","id":"d","evidence":"pasu-proxy:d",
        "occurred":time("unix", 500),"collected":time("unix", 900),
        "quality":"observed","kind":"decision","verdict":"allow","claimed_run":"run-1",
        "target":{"tool":"read_file"},
        "cause":{"source":"gen_ai.tool.call","id":"call_a"}}),
    )
}

fn lifetime(kind: &str, ns: u64) -> Event {
    record(
        json!({"version":2,"source":"pasu.run","id":kind,"evidence":kind,
        "occurred":time("boot", ns),"collected":time("unix", 900),
        "quality":"observed","kind":kind,"claimed_run":"run-1",
        "scope":{"host":"h","boot":"b","cgroup":7,"generation":1}}),
    )
}

fn run(records: &[Event]) -> Analysis {
    let trust = Trust {
        launchers: &["pasu.run"],
        brokers: &[],
        ..Trust::default()
    };
    analyze(records, trust, Limits { records: 1000 })
}

fn key(id: &str) -> Key {
    Key {
        source: "app.otlp".into(),
        id: id.into(),
    }
}

#[test]
fn a_request_without_a_call_is_listed_once_and_linked_to_nothing() {
    let records = [
        lifetime("run_start", 100),
        span("s1", None),
        span("s1", None),
        span("s2", Some("call_a")),
        decision(),
        lifetime("run_end", 900),
    ];
    let analysis = run(&records);
    let unlinked = &analysis.unlinked;
    assert_eq!(unlinked.len(), 1, "{unlinked:?}");
    let one: &Unlinked = &unlinked[0];
    assert_eq!(one.record, key("s1"));
    assert_eq!(one.evidence, "otel:s1");
    assert_eq!(one.tool.as_deref(), Some("read_file"));
    assert_eq!((one.occurred.ns, one.occurred.precision_ns), (500, 7));
    assert_eq!(one.claimed_run.as_deref(), Some("run-1"));
    // The run it claims, the tool and the time it shares with a decision
    // attach it to nothing: no reference and no cause names it.
    let all = format!("{:?}", analysis.incidents);
    assert!(!all.contains("\"s1\""), "{all}");
    let reference = &analysis.incidents[0].references;
    assert_eq!(reference.len(), 1);
    assert_eq!(reference[0].requests, [key("s2")]);
    // Naming no call loses nothing.
    assert!(analysis.complete(), "{:?}", analysis.notes);
    // The order of the records changes nothing.
    let mut reversed = records.to_vec();
    reversed.reverse();
    assert_eq!(run(&reversed), analysis);
}

#[test]
fn a_request_in_conflict_is_a_conflict_and_not_an_unlinked_request() {
    let mut other = span("s1", None);
    other.evidence = "otel:other".into();
    let analysis = run(&[span("s1", None), other]);
    assert_eq!(analysis.unlinked, []);
    assert_eq!(analysis.notes, [Note::Conflict(key("s1"))]);
}

#[test]
fn a_gap_is_given_with_the_time_its_record_holds() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../SPEC/controls/inputs/gap-over-the-action.json"
    );
    let input: Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    let records: Vec<Event> = input["records"]
        .as_array()
        .unwrap()
        .iter()
        .map(|value| record(value.clone()))
        .collect();
    let lost = records
        .iter()
        .find(|event| event.kind == pasu_events::Kind::Gap)
        .unwrap();
    let analysis = run(&records);
    let gaps = &analysis.gaps;
    assert_eq!(gaps.len(), 1, "{:?}", analysis.notes);
    assert_eq!(gaps[0].record, Key::of(lost));
    assert_eq!(gaps[0].evidence, lost.evidence);
    assert_eq!(gaps[0].occurred, lost.occurred);
    assert_eq!(analysis.notes, [Note::Gap(Key::of(lost))]);
    assert!(!analysis.complete());
    // A run with no gap has none.
    let without: Vec<Event> = records
        .iter()
        .filter(|event| event.kind != pasu_events::Kind::Gap)
        .cloned()
        .collect();
    assert_eq!(run(&without).gaps, []);
}
