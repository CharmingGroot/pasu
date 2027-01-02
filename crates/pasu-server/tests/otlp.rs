//! OTLP requests against the router, as an exporter sends them.

use std::io::Write;
use std::path::Path;
use std::sync::{Arc, Mutex};

use axum::body::{to_bytes, Body};
use axum::http::{header, Request, StatusCode};
use flate2::{write::GzEncoder, Compression};
use opentelemetry_proto::tonic::collector::logs::v1::{
    ExportLogsServiceRequest, ExportLogsServiceResponse,
};
use opentelemetry_proto::tonic::collector::trace::v1::{
    ExportTraceServiceRequest, ExportTraceServiceResponse,
};
use opentelemetry_proto::tonic::common::v1::{any_value::Value as Any, AnyValue, KeyValue};
use opentelemetry_proto::tonic::logs::v1::{LogRecord, ResourceLogs, ScopeLogs};
use pasu_server::account::Gate;
use pasu_server::api::{router, App};
use pasu_server::bus::Bus;
use pasu_server::ingest::Source;
use pasu_server::log;
use pasu_server::normalize::Connector;
use pasu_server::otlp::{self, Encoding, Signal};
use pasu_server::setup::{Current, Setup};
use pasu_server::store::{Filter, Page, Store};
use pasu_server::token::Token;
use pasu_server::worker::step;
use prost::Message;
use serde_json::{json, Value};
use tower::ServiceExt;

const TOKEN: &str = "sender-token-sender-token-sender-token";
const TRACES: &str = "/v1/connectors/pasu-decisions/otlp/v1/traces";
const LOGS: &str = "/v1/connectors/pasu-decisions/otlp/v1/logs";
const PROTOBUF: &str = "application/x-protobuf";
const JSON: &str = "application/json";

struct Server(Arc<App>, #[allow(dead_code)] tempfile::TempDir);

struct Answer {
    status: StatusCode,
    media: String,
    retry: bool,
    body: Vec<u8>,
}

impl Server {
    fn new(max_pending: u32) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(Mutex::new(Store::open(&dir.path().join("db")).unwrap()));
        let sources = ["pasu-decisions", "generic-alert"]
            .map(|name| {
                let bundle = Path::new(env!("CARGO_MANIFEST_DIR"))
                    .join("connectors")
                    .join(name);
                let source = Source {
                    connector: Arc::new(Connector::load(&bundle).unwrap()),
                    token: Token::new(TOKEN).unwrap(),
                    silent_after: None,
                    actions: None,
                    added: false,
                };
                (name.to_owned(), source)
            })
            .into();
        let setup = Setup::new(sources, 60).ok().unwrap();
        let app = App {
            current: Arc::new(Current::new(setup)),
            correlate: Arc::default(),
            respond: Arc::default(),
            bus: Bus::new(Arc::clone(&store), max_pending),
            store,
            token: Token::new("api-token-api-token-api-token-api-token").unwrap(),
            gate: Gate::default(),
            health: Arc::default(),
            lines: Arc::default(),
            backups: Arc::default(),
            started_at: log::now(),
        };
        Self(Arc::new(app), dir)
    }

    async fn send(&self, path: &str, headers: &[(&str, &str)], body: Vec<u8>) -> Answer {
        let mut request =
            Request::post(path).header(header::AUTHORIZATION, format!("Bearer {TOKEN}"));
        for (name, value) in headers {
            request = request.header(*name, *value);
        }
        self.answer(request.body(Body::from(body)).unwrap()).await
    }

    async fn answer(&self, request: Request<Body>) -> Answer {
        let response = router(Arc::clone(&self.0)).oneshot(request).await.unwrap();
        let media = &response.headers()[header::CONTENT_TYPE];
        Answer {
            status: response.status(),
            media: media.to_str().unwrap().to_owned(),
            retry: response.headers().contains_key(header::RETRY_AFTER),
            body: to_bytes(response.into_body(), usize::MAX)
                .await
                .unwrap()
                .into(),
        }
    }

    fn pending(&self) -> i64 {
        self.0.store.lock().unwrap().pending("normalize").unwrap()
    }
}

fn traces() -> Value {
    let span = |id: &str, verdict: &str| {
        json!({"traceId": "5B8EFFF798038103D269B633813FC60C", "spanId": id, "name": "proxy-tool",
            "kind": 1, "startTimeUnixNano": "1767607200250000000", "endTimeUnixNano": 1_767_607_200_251_000_000_u64,
            "status": {"code": 2, "message": "denied"}, "futureField": {"a": 1},
            "attributes": [
                {"key": "pasu.verdict", "value": {"stringValue": verdict}},
                {"key": "pasu.verdict", "value": {"stringValue": "second"}},
                {"key": "pasu.subject", "value": {"stringValue": "transfer_funds"}},
                {"key": "count", "value": {"intValue": "9007199254740993"}}]})
    };
    json!({"resourceSpans": [{
        "resource": {"attributes": [{"key": "host.name", "value": {"stringValue": "build-01"}}]},
        "scopeSpans": [{"scope": {"name": "pasu-audit"},
            "spans": [span("00f067aa0ba902b7", "deny"), span("00f067aa0ba902b8", "allow")]}]}]})
}

fn protobuf(json: Value) -> Vec<u8> {
    serde_json::from_value::<ExportTraceServiceRequest>(json)
        .unwrap()
        .encode_to_vec()
}

fn gzip(body: &[u8]) -> Vec<u8> {
    let mut encoder = GzEncoder::new(Vec::new(), Compression::fast());
    encoder.write_all(body).unwrap();
    encoder.finish().unwrap()
}

fn logs(records: Vec<LogRecord>) -> Vec<u8> {
    let scope_logs = vec![ScopeLogs {
        log_records: records,
        ..ScopeLogs::default()
    }];
    ExportLogsServiceRequest {
        resource_logs: vec![ResourceLogs {
            scope_logs,
            ..ResourceLogs::default()
        }],
    }
    .encode_to_vec()
}

fn text(text: impl Into<String>) -> Option<AnyValue> {
    Some(AnyValue {
        value: Some(Any::StringValue(text.into())),
    })
}

fn attribute(key: &str, value: Any) -> KeyValue {
    KeyValue {
        key: key.to_owned(),
        value: Some(AnyValue { value: Some(value) }),
        ..KeyValue::default()
    }
}

fn read(signal: Signal, body: &[u8]) -> Vec<Value> {
    otlp::records(signal, Encoding::Protobuf, body)
        .unwrap()
        .records
        .iter()
        .map(|(_, record)| serde_json::from_str(record).unwrap())
        .collect()
}

#[tokio::test]
async fn spans_become_events_in_every_form_and_only_once() {
    let server = Server::new(100);
    let json = traces().to_string().into_bytes();
    let binary = protobuf(traces());
    for (headers, body) in [
        (vec![("content-type", PROTOBUF)], binary.clone()),
        (
            vec![("content-type", PROTOBUF), ("content-encoding", "gzip")],
            gzip(&binary),
        ),
        (
            vec![("content-type", "Application/JSON; charset=utf-8")],
            json.clone(),
        ),
        (
            vec![("content-type", JSON), ("content-encoding", "gzip")],
            gzip(&json),
        ),
    ] {
        let answer = server.send(TRACES, &headers, body).await;
        assert_eq!(answer.status, StatusCode::OK);
        if headers[0].1 == PROTOBUF {
            assert_eq!(answer.media, PROTOBUF);
            let answer = ExportTraceServiceResponse::decode(answer.body.as_slice()).unwrap();
            assert_eq!(answer.partial_success, None);
        } else {
            assert_eq!(
                (answer.media.as_str(), answer.body.as_slice()),
                (JSON, b"{}".as_slice())
            );
        }
        assert_eq!(server.pending(), 2);
    }
    step(&server.0.bus, &server.0.current.get().sources).unwrap();
    let events = server
        .0
        .store
        .lock()
        .unwrap()
        .events(Page::After(0, 10), &Filter::default())
        .unwrap();
    let kinds: Vec<_> = events
        .iter()
        .map(|(_, event)| event.class.as_ref().unwrap().kind.as_str())
        .collect();
    assert_eq!(kinds, ["action_denied", "action_allowed"]);
    let event = &events[0].1;
    assert_eq!(
        event.id,
        "pasu-decisions:id:span:5b8efff798038103d269b633813fc60c/00f067aa0ba902b7"
    );
    assert_eq!(event.occurred_at, 1_767_607_200_250);
    assert_eq!(event.subject.host.as_deref(), Some("build-01"));
}

#[test]
fn a_span_keeps_what_was_sent() {
    let spans = read(Signal::Traces, &protobuf(traces()));
    assert_eq!(
        spans[0],
        json!({"signal": "span",
            "id": "span:5b8efff798038103d269b633813fc60c/00f067aa0ba902b7",
            "trace_id": "5b8efff798038103d269b633813fc60c", "span_id": "00f067aa0ba902b7",
            "name": "proxy-tool", "kind": "internal",
            "time": "2026-01-05T10:00:00.250000000Z", "end_time": "2026-01-05T10:00:00.251000000Z",
            "status": "error", "status_message": "denied",
            "resource": {"host.name": "build-01"}, "scope": {"name": "pasu-audit"},
            "attributes": {"pasu.verdict": "deny", "pasu.subject": "transfer_funds",
                "count": 9_007_199_254_740_993_i64}})
    );
}

#[test]
fn a_log_keeps_what_was_sent() {
    let sent = LogRecord {
        observed_time_unix_nano: 1_767_607_200_000_000_000,
        severity_number: 17,
        severity_text: "ERROR".to_owned(),
        body: text("disk full"),
        attributes: vec![
            attribute("log.record.uid", Any::StringValue("01J".to_owned())),
            attribute("ratio", Any::DoubleValue(f64::NAN)),
            attribute("raw", Any::BytesValue(vec![0, 255])),
        ],
        trace_id: vec![0; 16],
        ..LogRecord::default()
    };
    let read = read(Signal::Logs, &logs(vec![sent, LogRecord::default()]));
    assert_eq!(
        read,
        [
            json!({"signal": "log", "id": "log:01J", "time": "2026-01-05T10:00:00.000000000Z",
                "observed_time": "2026-01-05T10:00:00.000000000Z", "severity_number": 17,
                "severity": "ERROR", "body": "disk full",
                "attributes": {"log.record.uid": "01J", "ratio": "NaN", "raw": "00ff"}}),
            json!({"signal": "log"}),
        ]
    );
}

#[tokio::test]
async fn equal_logs_of_one_request_stay_apart_and_a_repeat_adds_nothing() {
    let server = Server::new(100);
    let log = LogRecord {
        body: text("same"),
        ..LogRecord::default()
    };
    let body = logs(vec![log.clone(), log]);
    for _ in 0..2 {
        let answer = server
            .send(LOGS, &[("content-type", PROTOBUF)], body.clone())
            .await;
        assert_eq!(answer.status, StatusCode::OK);
        assert!(answer.body.is_empty());
        assert_eq!(server.pending(), 2);
    }
}

#[tokio::test]
async fn a_record_that_is_too_long_is_reported_and_the_others_are_stored() {
    let server = Server::new(100);
    let log = |body: String| LogRecord {
        body: text(body),
        ..LogRecord::default()
    };
    let body = logs(vec![log("x".repeat(1 << 20)), log("short".to_owned())]);
    let answer = server
        .send(LOGS, &[("content-type", PROTOBUF)], body.clone())
        .await;
    assert_eq!(answer.status, StatusCode::OK);
    let partial = ExportLogsServiceResponse::decode(answer.body.as_slice())
        .unwrap()
        .partial_success
        .unwrap();
    assert_eq!(partial.rejected_log_records, 1);
    assert!(!partial.error_message.is_empty());
    assert_eq!(server.pending(), 1);

    // The first content of an id is kept.
    let mut spans = traces();
    server
        .send(TRACES, &[("content-type", JSON)], spans.to_string().into())
        .await;
    spans["resourceSpans"][0]["scopeSpans"][0]["spans"][1]["name"] = json!("other");
    let answer = server
        .send(TRACES, &[("content-type", JSON)], spans.to_string().into())
        .await;
    let answer: Value = serde_json::from_slice(&answer.body).unwrap();
    assert_eq!(answer["partialSuccess"]["rejectedSpans"], "1");

    let (bus, setup) = (&server.0.bus, server.0.current.get());
    let connectors = setup.sources.keys().map(String::as_str);
    let text = bus.metrics().text(connectors, None, bus.space().room(), 0);
    for (result, records) in [
        ("stored", 3),
        ("rejected", 1),
        ("duplicate", 1),
        ("conflict", 1),
    ] {
        let end = format!(",result=\"{result}\"}} {records}");
        let mut lines = text.lines();
        let name = "pasu_server_records_total{";
        let found = lines.any(|line| line.starts_with(name) && line.ends_with(&end));
        assert!(found, "{result}\n{text}");
    }
}

#[tokio::test]
async fn an_unusable_request_is_refused_for_good() {
    let server = Server::new(100);
    let binary = protobuf(traces());
    let long = vec![b' '; otlp::MAX_BODY + 1];
    let many = logs(vec![LogRecord::default(); 10_001]);
    let many_in_json =
        json!({"resourceLogs": [{"scopeLogs": [{"logRecords": vec![json!({}); 10_001]}]}]});
    let many_resources = json!({"resourceLogs": vec![json!({}); 10_001]});
    // 10,000 small records that would each repeat a large resource.
    let mut wide = traces();
    let span = wide["resourceSpans"][0]["scopeSpans"][0]["spans"][0].clone();
    wide["resourceSpans"][0]["scopeSpans"][0]["spans"] = json!(vec![span; 1000]);
    wide["resourceSpans"][0]["resource"]["attributes"][0]["value"]["stringValue"] =
        json!("x".repeat(500_000));
    for (path, headers, body, status) in [
        (
            TRACES,
            vec![("content-type", PROTOBUF)],
            b"\xff\xff".to_vec(),
            400,
        ),
        (TRACES, vec![("content-type", JSON)], b"{".to_vec(), 400),
        (TRACES, vec![("content-type", JSON)], b"[]x".to_vec(), 400),
        (
            TRACES,
            vec![("content-type", PROTOBUF), ("content-encoding", "gzip")],
            binary.clone(),
            400,
        ),
        (
            TRACES,
            vec![("content-type", PROTOBUF), ("content-encoding", "zstd")],
            binary.clone(),
            415,
        ),
        (
            TRACES,
            vec![("content-type", "text/plain")],
            binary.clone(),
            415,
        ),
        (TRACES, vec![], binary.clone(), 415),
        (TRACES, vec![("content-type", PROTOBUF)], long.clone(), 413),
        (
            TRACES,
            vec![("content-type", PROTOBUF), ("content-encoding", "gzip")],
            gzip(&long),
            413,
        ),
        (
            TRACES,
            vec![("content-type", PROTOBUF)],
            protobuf(wide),
            413,
        ),
        (LOGS, vec![("content-type", PROTOBUF)], many, 413),
        (
            LOGS,
            vec![("content-type", JSON)],
            many_in_json.to_string().into(),
            413,
        ),
        (
            LOGS,
            vec![("content-type", JSON)],
            many_resources.to_string().into(),
            413,
        ),
        (
            "/v1/connectors/generic-alert/otlp/v1/traces",
            vec![("content-type", PROTOBUF)],
            binary.clone(),
            404,
        ),
    ] {
        let answer = server.send(path, &headers, body).await;
        assert_eq!(answer.status.as_u16(), status, "{headers:?}");
        assert!(!answer.retry);
        if headers.first().is_some_and(|(_, media)| *media == JSON) {
            let status: Value = serde_json::from_slice(&answer.body).unwrap();
            assert!(status["message"].is_string());
        } else {
            // google.rpc.Status: field 2 is the message.
            assert_eq!((answer.media.as_str(), answer.body[0]), (PROTOBUF, 0x12));
        }
    }
    assert_eq!(server.pending(), 0);

    let records = "/v1/connectors/pasu-decisions/records";
    let answer = server.send(records, &[], b"{}".to_vec()).await;
    assert_eq!(answer.status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn a_full_bus_asks_to_try_again() {
    let server = Server::new(1);
    let answer = server
        .send(TRACES, &[("content-type", PROTOBUF)], protobuf(traces()))
        .await;
    assert_eq!(answer.status, StatusCode::SERVICE_UNAVAILABLE);
    assert!(answer.retry);
    assert_eq!(server.pending(), 0);
}

#[tokio::test]
async fn a_wrong_token_is_refused_before_the_body_is_read() {
    let server = Server::new(100);
    for (path, token) in [
        (TRACES, "wrong"),
        ("/v1/connectors/unknown/otlp/v1/traces", TOKEN),
    ] {
        let body = Body::from_stream(unread());
        let request = Request::post(path)
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .header(header::CONTENT_TYPE, PROTOBUF)
            .body(body)
            .unwrap();
        assert_eq!(
            server.answer(request).await.status,
            StatusCode::UNAUTHORIZED
        );
    }
}

/// A body that fails the test when something reads it.
fn unread() -> impl futures_core::Stream<Item = Result<Vec<u8>, std::io::Error>> {
    struct Unread;
    impl futures_core::Stream for Unread {
        type Item = Result<Vec<u8>, std::io::Error>;
        fn poll_next(
            self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Option<Self::Item>> {
            panic!("the body was read")
        }
    }
    Unread
}
