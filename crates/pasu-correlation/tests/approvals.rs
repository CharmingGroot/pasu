//! Requests for approval are joined to their answers by the guard's request
//! key, whatever else the records share.

use pasu_correlation::{analyze, Analysis, Disagreement, Key, Limits, Note, Outcome, Trust};
use pasu_events::{Event, ResponseKind};
use serde_json::{json, Value};

fn decision(id: &str, ns: u64, verdict: &str, call: &str, approval: Value) -> Event {
    let mut value = json!({"version":3,"source":"pasu-proxy","id":id,"evidence":"sha256:00",
        "occurred":{"clock":"unix","ns":ns,"precision_ns":1000},
        "collected":{"clock":"unix","ns":ns,"precision_ns":1000},
        "quality":"observed","kind":"decision","verdict":verdict,
        "target":{"tool":"transfer_funds"},
        "cause":{"source":"gen_ai.tool.call","id":call},
        "approval":approval});
    if value["approval"].is_null() {
        value.as_object_mut().unwrap().remove("approval");
        value["version"] = json!(2);
    }
    Event::decode(&value.to_string()).unwrap()
}

fn ask(id: &str, ns: u64, call: &str, request: &str) -> Event {
    decision(id, ns, "ask", call, json!({"request_id":request}))
}

fn key(id: &str) -> Key {
    Key {
        source: "pasu-proxy".into(),
        id: id.into(),
    }
}

/// `record` as JSON with `change` applied, decoded again.
fn changed(record: &Event, change: impl FnOnce(&mut Value)) -> Event {
    let mut value = serde_json::to_value(record).unwrap();
    change(&mut value);
    Event::decode(&value.to_string()).unwrap()
}

fn approved(id: &str, request: &str) -> Event {
    decision(
        id,
        20,
        "allow",
        "call_1",
        json!({"request_id":request,"response_kind":"approved","actor_id":"alice"}),
    )
}

fn run(records: &[Event]) -> Analysis {
    analyze(records, Trust::default(), Limits::default())
}

#[test]
fn the_response_the_approver_and_the_verdict_are_reported_apart() {
    let records = [
        ask("d-1", 10, "call_1", "r-1"),
        decision(
            "d-2",
            20,
            "allow",
            "call_1",
            json!({"request_id":"r-1","response_kind":"approved","actor_id":"alice"}),
        ),
        ask("d-3", 30, "call_2", "r-2"),
        decision(
            "d-4",
            40,
            "deny",
            "call_2",
            json!({"request_id":"r-2","response_kind":"approved","refusal":"actor_unidentified"}),
        ),
        ask("d-5", 50, "call_3", "r-3"),
        decision(
            "d-6",
            60,
            "deny",
            "call_3",
            json!({"request_id":"r-3","response_kind":"expired"}),
        ),
        // A decision the rules made alone is no approval.
        decision("d-7", 70, "deny", "call_4", Value::Null),
    ];
    let found = run(&records);
    assert_eq!(found.approvals.len(), 3);
    let [approved, unidentified, expired] = &found.approvals[..] else {
        panic!("three requests");
    };
    assert_eq!(approved.outcome, Outcome::Allowed);
    assert_eq!(approved.actor.as_deref(), Some("alice"));
    assert_eq!(approved.ask.as_ref().unwrap().id, "d-1");
    assert_eq!(approved.answer.as_ref().unwrap().id, "d-2");
    assert_eq!(approved.call.as_deref(), Some("call_1"));

    // Approved by nobody: the response says approved and the verdict denies.
    assert_eq!(unidentified.response, Some(ResponseKind::Approved));
    assert_eq!(unidentified.outcome, Outcome::Denied);
    assert_eq!(unidentified.actor, None);
    assert!(unidentified.refusal.is_some());

    assert_eq!(expired.response, Some(ResponseKind::Expired));
    assert_eq!((expired.outcome, expired.refusal), (Outcome::Denied, None));
    assert!(found.notes.is_empty());
}

#[test]
fn an_ask_without_an_answer_is_unanswered_and_given_no_reason() {
    let found = run(&[ask("d-1", 10, "call_1", "r-1")]);
    let only = &found.approvals[0];
    assert_eq!(only.outcome, Outcome::Unanswered);
    assert_eq!(
        (only.response, only.actor.clone(), only.refusal),
        (None, None, None)
    );
    assert_eq!(only.answer, None);
}

/// Two requests for the same provider call, answered in the opposite order.
/// Pairing by call identifier or by nearest time would exchange the answers.
#[test]
fn requests_that_share_a_call_identifier_are_joined_by_key() {
    let records = [
        ask("d-1", 10, "call_1", "r-1"),
        ask("d-2", 11, "call_1", "r-2"),
        decision(
            "d-3",
            20,
            "allow",
            "call_1",
            json!({"request_id":"r-2","response_kind":"approved","actor_id":"bob"}),
        ),
        decision(
            "d-4",
            30,
            "deny",
            "call_1",
            json!({"request_id":"r-1","response_kind":"denied","actor_id":"alice"}),
        ),
    ];
    let found = run(&records);
    let by_request = |request: &str| {
        found
            .approvals
            .iter()
            .find(|a| a.request == request)
            .unwrap()
    };
    assert_eq!(by_request("r-1").outcome, Outcome::Denied);
    assert_eq!(by_request("r-1").actor.as_deref(), Some("alice"));
    assert_eq!(by_request("r-1").answer.as_ref().unwrap().id, "d-4");
    assert_eq!(by_request("r-2").outcome, Outcome::Allowed);
    assert_eq!(by_request("r-2").actor.as_deref(), Some("bob"));
}

#[test]
fn a_key_answered_twice_is_reported_and_neither_answer_is_used() {
    let records = [
        ask("d-1", 10, "call_1", "r-1"),
        decision(
            "d-2",
            20,
            "deny",
            "call_1",
            json!({"request_id":"r-1","response_kind":"denied","actor_id":"alice"}),
        ),
        decision(
            "d-3",
            30,
            "allow",
            "call_1",
            json!({"request_id":"r-1","response_kind":"approved","actor_id":"bob"}),
        ),
        ask("d-4", 40, "call_2", "r-2"),
    ];
    let found = run(&records);
    assert_eq!(found.approvals.len(), 1);
    assert_eq!(found.approvals[0].request, "r-2");
    assert_eq!(
        found.notes,
        [Note::ApprovalConflict {
            source: "pasu-proxy".into(),
            request: "r-1".into(),
            why: Disagreement::Repeated,
            records: ["d-1", "d-2", "d-3"].map(key).to_vec(),
        }]
    );
    assert!(!found.complete());
}

#[test]
fn the_same_key_from_two_guards_is_two_requests() {
    let mut other = ask("d-1", 10, "call_1", "r-1");
    other.source = "pasu-proxy-2".into();
    let found = run(&[ask("d-1", 10, "call_1", "r-1"), other]);
    assert_eq!(found.approvals.len(), 2);
    assert!(found.notes.is_empty());
}

#[test]
fn an_answer_whose_request_is_gone_is_kept_without_one() {
    let found = run(&[decision(
        "d-2",
        20,
        "allow",
        "call_1",
        json!({"request_id":"r-1","response_kind":"approved","actor_id":"alice"}),
    )]);
    let only = &found.approvals[0];
    assert_eq!((only.ask.clone(), only.outcome), (None, Outcome::Allowed));
}

/// Records of every wire version together, in any order and with repeats.
#[test]
fn the_result_does_not_depend_on_order_duplicates_or_older_versions() {
    let v1 = Event::decode(
        &json!({"version":1,"source":"audit","id":"old-1","evidence":"ref:1",
            "occurred":{"clock":"unix","ns":5,"precision_ns":1},
            "collected":{"clock":"unix","ns":5,"precision_ns":1},
            "quality":"observed","kind":"decision","verdict":"allow"})
        .to_string(),
    )
    .unwrap();
    let records = vec![
        v1,
        decision("d-0", 7, "deny", "call_0", Value::Null),
        ask("d-1", 10, "call_1", "r-1"),
        decision(
            "d-2",
            20,
            "allow",
            "call_1",
            json!({"request_id":"r-1","response_kind":"approved","actor_id":"alice"}),
        ),
        ask("d-3", 30, "call_2", "r-2"),
    ];
    let expected = run(&records);
    assert_eq!(expected.approvals.len(), 2);
    let mut reversed: Vec<_> = records.iter().rev().cloned().collect();
    assert_eq!(run(&reversed), expected);
    reversed.extend(records.iter().cloned());
    assert_eq!(run(&reversed), expected);
}

/// The key joins a request and an answer. It does not make an answer about
/// another tool or another call the answer to that request.
#[test]
fn an_answer_about_another_target_or_call_is_a_conflict_and_approves_nothing() {
    let request = ask("d-1", 10, "call_1", "r-1");
    let cases = [
        (
            changed(&approved("d-2", "r-1"), |v| {
                v["target"] = json!({"tool":"delete_account"})
            }),
            Disagreement::Target,
        ),
        (
            changed(&approved("d-2", "r-1"), |v| {
                v["target"] = json!({"endpoint":{"host":"transfer_funds","port":443}});
            }),
            Disagreement::Target,
        ),
        (
            changed(&approved("d-2", "r-1"), |v| {
                v["cause"]["id"] = json!("call_2")
            }),
            Disagreement::Call,
        ),
        (
            // The same identifier under another namespace is another reference.
            changed(&approved("d-2", "r-1"), |v| {
                v["cause"]["source"] = json!("other.call")
            }),
            Disagreement::Call,
        ),
    ];
    for (answer, why) in cases {
        for records in [
            [request.clone(), answer.clone()],
            [answer.clone(), request.clone()],
        ] {
            let found = run(&records);
            assert_eq!(found.approvals, [], "{why:?}");
            assert_eq!(
                found.notes,
                [Note::ApprovalConflict {
                    source: "pasu-proxy".into(),
                    request: "r-1".into(),
                    why,
                    records: vec![key("d-1"), key("d-2")],
                }]
            );
            assert!(!found.complete());
        }
    }
    // Another request beside it is unaffected.
    let found = run(&[
        request.clone(),
        changed(&approved("d-2", "r-1"), |v| {
            v["cause"]["id"] = json!("call_2")
        }),
        ask("d-3", 30, "call_3", "r-2"),
        changed(&approved("d-4", "r-2"), |v| {
            v["cause"]["id"] = json!("call_3")
        }),
    ]);
    assert_eq!(found.approvals.len(), 1);
    assert_eq!(found.approvals[0].request, "r-2");
}

#[test]
fn a_value_only_one_record_has_is_kept_with_the_record_it_came_from() {
    let strip = |record: &Event, fields: &[&str]| {
        changed(record, |v| {
            for field in fields {
                v.as_object_mut().unwrap().remove(*field);
            }
        })
    };
    let request = ask("d-1", 10, "call_1", "r-1");
    let answer = approved("d-2", "r-1");

    // Both have both: read from the request.
    let found = run(&[request.clone(), answer.clone()]);
    let only = &found.approvals[0];
    assert_eq!(
        (only.target_from.clone(), only.call_from.clone()),
        (Some(key("d-1")), Some(key("d-1")))
    );

    // The answer has neither: nothing is lost, and nothing conflicts.
    let found = run(&[request.clone(), strip(&answer, &["target", "cause"])]);
    let only = &found.approvals[0];
    assert!(found.notes.is_empty());
    assert_eq!(only.outcome, Outcome::Allowed);
    assert_eq!(only.call.as_deref(), Some("call_1"));
    assert!(only.target.is_some());
    assert_eq!(
        (only.target_from.clone(), only.call_from.clone()),
        (Some(key("d-1")), Some(key("d-1")))
    );

    // The request has neither: the answer's are used and say where from.
    let found = run(&[strip(&request, &["target", "cause"]), answer.clone()]);
    let only = &found.approvals[0];
    assert!(found.notes.is_empty());
    assert_eq!(only.call.as_deref(), Some("call_1"));
    assert_eq!(
        (only.target_from.clone(), only.call_from.clone()),
        (Some(key("d-2")), Some(key("d-2")))
    );

    // Neither has either.
    let found = run(&[
        strip(&request, &["target", "cause"]),
        strip(&answer, &["target", "cause"]),
    ]);
    let only = &found.approvals[0];
    assert_eq!((only.target.clone(), only.call.clone()), (None, None));
    assert_eq!(
        (only.target_from.clone(), only.call_from.clone()),
        (None, None)
    );
}

/// The same record sent twice is one record, also when it is the answer.
#[test]
fn a_record_sent_again_unchanged_is_not_a_second_answer() {
    let (request, answer) = (ask("d-1", 10, "call_1", "r-1"), approved("d-2", "r-1"));
    let once = run(&[request.clone(), answer.clone()]);
    let twice = run(&[request.clone(), answer.clone(), answer, request]);
    assert_eq!(once, twice);
    assert_eq!(once.approvals.len(), 1);
    assert!(once.notes.is_empty());
}

/// An allow recorded with no approver is what the guard decided, and is not
/// an identified approval.
#[test]
fn an_allow_that_names_nobody_is_reported_as_unidentified() {
    let found = run(&[
        ask("d-1", 10, "call_1", "r-1"),
        decision(
            "d-2",
            20,
            "allow",
            "call_1",
            json!({"request_id":"r-1","response_kind":"approved"}),
        ),
    ]);
    let only = &found.approvals[0];
    assert_eq!(only.outcome, Outcome::Allowed);
    assert_eq!((only.actor.clone(), only.refusal), (None, None));
}

/// A decision stored without its approval says so in its quality. The
/// analysis repeats that and is not complete.
#[test]
fn a_decision_stored_in_part_limits_the_result() {
    let partial = changed(&decision("d-2", 20, "allow", "call_1", Value::Null), |v| {
        v["quality"] = json!("partial");
    });
    let found = run(&[ask("d-1", 10, "call_1", "r-1"), partial]);
    assert_eq!(found.notes, [Note::PartialDecision(key("d-2"))]);
    assert!(!found.complete());
    // The request it may have answered stays unanswered: nothing joins them.
    assert_eq!(found.approvals[0].outcome, Outcome::Unanswered);
    // A decision the rules made alone, stored whole, is no such note.
    assert!(run(&[decision("d-3", 30, "deny", "call_2", Value::Null)])
        .notes
        .is_empty());
}
