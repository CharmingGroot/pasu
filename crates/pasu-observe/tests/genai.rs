//! Tool executions exported by an agent framework become tool requests.

use pasu_events::{Clock, Kind, Reference, Target, Time};
use pasu_observe::genai::{tool_requests, Malformed, RUN_ATTRIBUTE, TOOL_CALL};
use serde_json::{json, Value};

fn collected() -> Time {
    Time {
        clock: Clock::Unix,
        ns: 1_800_000_000_000_000_000,
        precision_ns: 1_000,
    }
}

fn text(key: &str, value: &str) -> Value {
    json!({"key": key, "value": {"stringValue": value}})
}

fn tool_span(span_id: &str, attributes: Vec<Value>) -> Value {
    json!({
        "traceId": "5b8efff798038103d269b633813fc60c",
        "spanId": span_id,
        "name": "execute_tool read_file",
        "kind": 1,
        "startTimeUnixNano": "1797389853733146705",
        "endTimeUnixNano": "1797389853833146705",
        "attributes": attributes,
    })
}

fn export(resource: Vec<Value>, spans: Vec<Value>) -> String {
    json!({"resourceSpans": [{
        "resource": {"attributes": resource},
        "scopeSpans": [{"scope": {"name": "agent"}, "spans": spans}],
    }]})
    .to_string()
}

fn read_file() -> Vec<Value> {
    vec![
        text("gen_ai.operation.name", "execute_tool"),
        text("gen_ai.tool.name", "read_file"),
        text("gen_ai.tool.call.id", "call_mszuSIzqtI65i1wAUOE8w5H4"),
        text(
            "gen_ai.tool.call.arguments",
            r#"{"path":"/etc/shadow","token":"synthetic-secret"}"#,
        ),
        text("gen_ai.tool.call.result", "synthetic-result"),
    ]
}

#[test]
fn an_execute_tool_span_becomes_a_tool_request() {
    let body = export(
        vec![text(RUN_ATTRIBUTE, "run-a")],
        vec![tool_span("eee19b7ec3c1b174", read_file())],
    );
    let out = tool_requests(&body, "otel.agent", collected()).unwrap();

    assert_eq!((out.events.len(), out.other_spans, out.rejected), (1, 0, 0));
    let event = &out.events[0];
    event.validate().unwrap();
    assert_eq!(event.kind, Kind::ToolRequest);
    assert_eq!(event.source, "otel.agent");
    assert_eq!(
        event.id,
        "5b8efff798038103d269b633813fc60c:eee19b7ec3c1b174"
    );
    assert_eq!(event.target, Some(Target::Tool("read_file".into())));
    assert_eq!(
        event.cause,
        Some(Reference {
            source: TOOL_CALL.into(),
            id: "call_mszuSIzqtI65i1wAUOE8w5H4".into()
        })
    );
    assert_eq!(event.claimed_run.as_deref(), Some("run-a"));
    assert_eq!(event.occurred.clock, Clock::Unix);
    assert_eq!(event.occurred.ns, 1_797_389_853_733_146_705);
    assert_eq!(event.occurred.precision_ns, 100_000_000);
    // The application cannot assert where it ran.
    assert!(event.scope.is_none() && event.process.is_none() && event.parent.is_none());
}

#[test]
fn arguments_and_results_are_never_carried() {
    let body = export(vec![], vec![tool_span("eee19b7ec3c1b174", read_file())]);
    let out = tool_requests(&body, "otel.agent", collected()).unwrap();

    let stored = serde_json::to_string(&out.events[0]).unwrap();
    for leaked in ["synthetic-secret", "synthetic-result", "/etc/shadow"] {
        assert!(!stored.contains(leaked), "{stored}");
    }
    assert!(out.events[0].claimed_run.is_none(), "no run was claimed");
}

#[test]
fn other_spans_are_counted_and_unusable_tool_spans_are_rejected() {
    let operation = || text("gen_ai.operation.name", "execute_tool");
    let mut open = tool_span("aaaaaaaaaaaaaaa1", read_file());
    open.as_object_mut().unwrap().remove("endTimeUnixNano");
    let mut numeric = tool_span("aaaaaaaaaaaaaaa2", read_file());
    numeric["startTimeUnixNano"] = json!(1_700_000_000_000_000_000u64);
    numeric["endTimeUnixNano"] = json!(1_600_000_000_000_000_000u64);
    let spans = vec![
        tool_span(
            "bbbbbbbbbbbbbbb1",
            vec![text("gen_ai.operation.name", "chat")],
        ),
        tool_span("bbbbbbbbbbbbbbb2", vec![]),
        // A name some SDKs use instead of the registry's is not this convention.
        tool_span(
            "ccccccccccccccc1",
            vec![
                operation(),
                text("gen_ai.tool.name", "t"),
                text("gen_ai.tool.call_id", "x"),
            ],
        ),
        open,
        numeric,
        tool_span("ddddddddddddddd1", vec![operation()]),
        tool_span(
            "ddddddddddddddd2",
            vec![operation(), text("gen_ai.tool.name", "bad\u{7}name")],
        ),
        tool_span("0000000000000000", read_file()),
        tool_span("not-hex", read_file()),
        tool_span(
            "ddddddddddddddd3",
            vec![
                operation(),
                json!({"key": "gen_ai.tool.name", "value": {"intValue": "7"}}),
            ],
        ),
    ];
    let out = tool_requests(&export(vec![], spans), "otel.agent", collected()).unwrap();

    assert_eq!(out.other_spans, 2);
    assert_eq!(out.rejected, 5);
    assert_eq!(out.events.len(), 3);
    assert!(
        out.events[0].cause.is_none(),
        "an unknown attribute name is not read"
    );
    assert_eq!(
        out.events[1].occurred.precision_ns, 1,
        "an open span has no duration"
    );
    assert_eq!(
        out.events[2].occurred.precision_ns, 1,
        "an end before the start is ignored"
    );
    for event in &out.events {
        event.validate().unwrap();
    }
}

#[test]
fn something_that_is_not_an_export_is_an_error() {
    for body in ["", "not json", "{}", r#"{"resourceSpans":{}}"#, "[]"] {
        assert_eq!(
            tool_requests(body, "otel.agent", collected()),
            Err(Malformed),
            "{body}"
        );
    }
    let empty = tool_requests(r#"{"resourceSpans":[]}"#, "otel.agent", collected()).unwrap();
    assert!(empty.events.is_empty());
    // An adapter namespace the contract refuses rejects the span, not the export.
    let body = export(vec![], vec![tool_span("eee19b7ec3c1b174", read_file())]);
    assert_eq!(tool_requests(&body, " ", collected()).unwrap().rejected, 1);
}

/// A part of the wrong shape is counted, and what is beside it is read.
#[test]
fn parts_of_the_wrong_shape_are_counted_and_the_rest_is_read() {
    let whole = || export(vec![], vec![tool_span("00f067aa0ba902b7", read_file())]);
    let good: serde_json::Value = serde_json::from_str(&whole()).unwrap();
    let resource = good["resourceSpans"][0].clone();
    let span = resource["scopeSpans"][0]["spans"][0].clone();
    let body = serde_json::json!({"resourceSpans": [
        7,
        {"scopeSpans": "none"},
        {"scopeSpans": [null, {"spans": {"0": span}}, {"spans": [3, span]}]},
        {},
        {"scopeSpans": [{}]},
        resource,
    ]})
    .to_string();
    let out = tool_requests(&body, "app.otlp", collected()).unwrap();
    assert_eq!(out.malformed, 5);
    assert_eq!((out.events.len(), out.rejected), (2, 0));
    assert_eq!(
        tool_requests(&whole(), "app.otlp", collected())
            .unwrap()
            .malformed,
        0
    );
}
