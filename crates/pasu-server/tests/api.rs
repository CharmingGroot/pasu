//! Requests against the router with a shipped connector.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::{Arc, Mutex};

use axum::body::{to_bytes, Body};
use axum::http::{header, Request, StatusCode};
use pasu_server::account::Gate;
use pasu_server::api::{router, App};
use pasu_server::bus::Bus;
use pasu_server::event::Raw;
use pasu_server::ingest::Source;
use pasu_server::log;
use pasu_server::normalize::Connector;
use pasu_server::overview::{Overview, Period};
use pasu_server::retain::{Disk, Retention, DAY};
use pasu_server::setup::{Current, Setup};
use pasu_server::store::{Store, Totals};
use pasu_server::token::Token;
use pasu_server::worker::step;
use serde_json::{json, Value};
use tower::ServiceExt;

const API: &str = "api-token-api-token-api-token-api-token";
const SENDER: &str = "sender-token-sender-token-sender-token";
const ALERT: &str = "/v1/connectors/generic-alert/records";

struct Server {
    app: Arc<App>,
    _dir: tempfile::TempDir,
}

impl Server {
    fn new(max_pending: u32) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(Mutex::new(Store::open(&dir.path().join("db")).unwrap()));
        let bundle = Path::new(env!("CARGO_MANIFEST_DIR")).join("connectors/generic-alert");
        let source = Source {
            connector: Arc::new(Connector::load(&bundle).unwrap()),
            token: Token::new(SENDER).unwrap(),
            silent_after: Some(60_000),
            actions: None,
            added: false,
        };
        let sources = [("generic-alert".to_owned(), source)].into();
        let setup = Setup::new(sources, 60).ok().unwrap();
        Self {
            app: Arc::new(App {
                bus: Bus::new(Arc::clone(&store), max_pending),
                store,
                current: Arc::new(Current::new(setup)),
                respond: Arc::default(),
                correlate: Arc::default(),
                token: Token::new(API).unwrap(),
                gate: Gate::default(),
                health: Arc::default(),
                lines: Arc::default(),
                backups: Arc::default(),
                started_at: log::now(),
            }),
            _dir: dir,
        }
    }

    async fn send(&self, path: &str, token: &str, body: Option<&str>) -> (StatusCode, Value) {
        let method = match body {
            None => "GET",
            Some(_) if path.starts_with("/v1/incidents") => "PATCH",
            Some(_) => "POST",
        };
        let request = Request::builder()
            .method(method)
            .uri(path)
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .body(Body::from(body.unwrap_or_default().to_owned()))
            .unwrap();
        let response = router(Arc::clone(&self.app))
            .oneshot(request)
            .await
            .unwrap();
        let status = response.status();
        assert_eq!(
            response.headers().contains_key(header::RETRY_AFTER),
            status == StatusCode::SERVICE_UNAVAILABLE
        );
        let bytes = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        (
            status,
            serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        )
    }

    /// The value of each series.
    async fn metrics(&self) -> BTreeMap<String, f64> {
        let request = Request::builder()
            .uri("/metrics")
            .header(header::AUTHORIZATION, format!("Bearer {API}"))
            .body(Body::empty())
            .unwrap();
        let response = router(Arc::clone(&self.app)).oneshot(request).await;
        let bytes = to_bytes(response.unwrap().into_body(), usize::MAX).await;
        let text = String::from_utf8(bytes.unwrap().into()).unwrap();
        let lines = text.lines().filter(|line| !line.starts_with('#'));
        let lines = lines.map(|line| line.rsplit_once(' ').unwrap());
        lines
            .map(|(series, value)| (series.to_owned(), value.parse().unwrap()))
            .collect()
    }

    fn evaluate(&self, at: i64) {
        let correlation = &self.app.current.get().correlation;
        correlation.step(&self.app.store, at).unwrap();
    }

    fn normalize(&self) -> usize {
        step(&self.app.bus, &self.app.current.get().sources).unwrap()
    }
}

fn alert_from(id: &str, address: &str) -> String {
    json!({"id": id, "time": "2026-01-05T10:00:00Z", "message": "Failed login", "source_ip": address})
        .to_string()
}

fn alert(id: &str, message: &str) -> String {
    json!({"id": id, "time": "2026-01-05T10:00:00Z", "message": message, "host": "web-01"})
        .to_string()
}

#[tokio::test]
async fn an_alert_becomes_one_event_however_often_it_is_sent() {
    let server = Server::new(100);
    let body = alert("1", "Failed login for a");
    let (status, answer) = server.send(ALERT, SENDER, Some(&body)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        answer,
        json!({"stored": 1, "duplicates": 0, "conflicts": 0})
    );
    server.normalize();
    let (_, answer) = server.send(ALERT, SENDER, Some(&body)).await;
    assert_eq!(
        answer,
        json!({"stored": 0, "duplicates": 1, "conflicts": 0})
    );
    assert_eq!(server.normalize(), 0);

    let (_, events) = server.send("/v1/events", API, None).await;
    assert_eq!(events.as_array().unwrap().len(), 1);
    assert_eq!(events[0]["event"]["class"]["kind"], "login_failed");
    let (_, next) = server.send("/v1/events?after=1", API, None).await;
    assert_eq!(next, json!([]));
}

#[tokio::test]
async fn repeated_failures_and_a_login_are_found() {
    let server = Server::new(100);
    let now = 1_767_607_200_000; // 2026-01-05T10:00:00Z
    let send = |id: u32, minute: u32, message: &'static str| {
        let body = json!({"id": id, "time": format!("2026-01-05T09:5{minute}:00Z"),
            "message": message, "source_ip": "192.0.2.1", "user": "a"});
        let server = &server;
        async move { server.send(ALERT, SENDER, Some(&body.to_string())).await }
    };
    for id in 0..5 {
        send(id, id, "Failed login").await;
    }
    send(5, 6, "Accepted password").await;
    server.normalize();
    let app = &server.app;
    assert_eq!(
        app.current.get().correlation.step(&app.store, now).unwrap(),
        2
    );
    let (_, findings) = server.send("/v1/findings", API, None).await;
    let findings = findings.as_array().unwrap();
    let rules: Vec<_> = findings.iter().map(|one| &one["rule"]).collect();
    assert!(rules.contains(&&json!("generic-alert-repeated-login-failures")));
    assert!(rules.contains(&&json!("generic-alert-login-after-failures")));
    let (_, status) = server.send("/v1/status", API, None).await;
    assert_eq!(status["counts"]["findings"], 2);
    assert_eq!(status["correlation"]["as_of"], now - 60_000);
}

#[tokio::test]
async fn the_overview_joins_what_arrived_with_what_is_configured() {
    let server = Server::new(100);
    for (id, message) in [("1", "Failed login"), ("2", "Failed login"), ("3", "hello")] {
        server.send(ALERT, SENDER, Some(&alert(id, message))).await;
    }
    server.send(ALERT, SENDER, Some("no JSON")).await;
    let removed = Raw {
        id: "old:1".into(),
        connector: "old".into(),
        received_at: log::now(),
        body: "x".into(),
    };
    server.app.bus.publish(&[removed]).unwrap();
    server.normalize();
    let at = 1_767_607_200_000; // 2026-01-05T10:00:00Z, the time of the alerts
    server.evaluate(at);

    let (status, overview) = server.send("/v1/overview?period=hour", API, None).await;
    assert_eq!(status, StatusCode::OK);
    let last = |events: i64| [vec![0; 12], vec![events]].concat();
    assert_eq!(overview["bar_width"], 5 * 60 * 1000);
    assert_eq!(
        overview["flows"],
        json!([
            {"connector": "generic-alert", "kind": null, "events": 1, "bars": last(1)},
            {"connector": "generic-alert", "kind": "login_failed", "events": 2, "bars": last(2)},
        ])
    );
    let connector = &overview["connectors"][0];
    assert_eq!(connector["name"], "generic-alert");
    assert_eq!(connector["group"], "external");
    assert_eq!(connector["quarantined"], 1);
    assert_eq!(connector["silent"], false);
    assert!(connector["last_received_at"].is_i64());
    assert_eq!(
        connector["kinds"],
        json!(["login_failed", "login_succeeded", "network_alert"])
    );
    let removed = &overview["connectors"][1];
    assert_eq!(
        (
            &removed["name"],
            &removed["version"],
            &removed["quarantined"]
        ),
        (&json!("old"), &Value::Null, &json!(1))
    );
    assert_eq!(
        overview["rules"][1],
        json!({
            "name": "generic-alert-repeated-login-failures",
            "reads": ["login_failed"],
            "creates": "repeated_login_failures",
            "findings": 0,
            "incidents": {"waiting": 0, "running": 0, "resolved": 0},
            "bars": vec![0; 13],
            "waiting": 1,
            "candidates": 0,
            "skipped": null,
        })
    );
    let names = &overview["names"];
    assert_eq!(
        names["connectors"],
        json!({"generic-alert": {"name": "외부 경고", "icon": "wall"}})
    );
    assert_eq!(names["kinds"]["login_failed"]["icon"], "user");
    assert_eq!(
        names["rules"]["generic-alert-repeated-login-failures"],
        json!({"name": "반복된 로그인 실패"})
    );
}

#[tokio::test]
async fn a_finding_is_read_with_its_events() {
    let server = Server::new(100);
    for id in ["1", "2", "3", "4", "5"] {
        server
            .send(ALERT, SENDER, Some(&alert_from(id, "10.0.0.9")))
            .await;
    }
    server.normalize();
    let at = 1_767_607_200_000 + 120_000; // two minutes after the alerts
    server.evaluate(at);

    let (_, findings) = server.send("/v1/findings?order=newest", API, None).await;
    let number = findings[0]["number"].as_i64().unwrap();
    let path = format!("/v1/findings/{number}");
    let (status, answer) = server.send(&path, API, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(answer["finding"], findings[0]);
    let events = answer["events"].as_array().unwrap();
    assert_eq!(events.len(), 5);
    assert_eq!(events[0]["event"]["subject"]["src_ip"], "10.0.0.9");

    let (status, answer) = server.send("/v1/findings/999", API, None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(answer["error"], "no such finding");
}

#[tokio::test]
async fn an_incident_is_read_and_changed() {
    let server = Server::new(100);
    for id in ["1", "2", "3", "4", "5"] {
        server
            .send(ALERT, SENDER, Some(&alert_from(id, "10.0.0.9")))
            .await;
    }
    server.normalize();
    let at = 1_767_607_200_000 + 120_000; // two minutes after the alerts
    server.evaluate(at);

    let (_, waiting) = server.send("/v1/incidents?state=waiting", API, None).await;
    assert_eq!(waiting[0]["state"], "waiting");
    assert_eq!(waiting[0]["event_count"], 5);
    let path = format!("/v1/incidents/{}", waiting[0]["number"]);
    let (status, answer) = server.send(&path, API, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(answer["incident"], waiting[0]);
    assert_eq!(answer["events"].as_array().unwrap().len(), 5);
    assert_eq!(
        answer["changes"],
        json!([{"at": at, "actor": "rule", "name": null, "note": null, "state": "waiting",
            "verdict": null}])
    );

    let run = r#"{"from":"waiting","state":"running"}"#;
    for (path, token, body, expected) in [
        (path.as_str(), SENDER, run, StatusCode::UNAUTHORIZED),
        ("/v1/incidents/999", API, run, StatusCode::NOT_FOUND),
        (&path, API, "{}", StatusCode::BAD_REQUEST),
        (
            &path,
            API,
            r#"{"from":"waiting","state":"resolved"}"#,
            StatusCode::BAD_REQUEST,
        ),
        (&path, API, run, StatusCode::OK),
        (&path, API, run, StatusCode::CONFLICT),
    ] {
        let (status, answer) = server.send(path, token, Some(body)).await;
        assert_eq!(status, expected, "{body}: {answer}");
    }
    let resolve = r#"{"from":"running","state":"resolved","verdict":"false_positive"}"#;
    let (_, resolved) = server.send(&path, API, Some(resolve)).await;
    assert_eq!(resolved["verdict"], "false_positive");
    let (_, waiting) = server.send("/v1/incidents?state=waiting", API, None).await;
    assert_eq!(waiting, json!([]));

    let (_, overview) = server.send("/v1/overview?period=hour", API, None).await;
    let incidents = &overview["incidents"];
    assert_eq!(
        (
            &incidents["waiting"],
            &incidents["running"],
            &incidents["resolved"]
        ),
        (&json!(0), &json!(0), &json!(1))
    );
    let counts: Vec<_> = overview["rules"]
        .as_array()
        .unwrap()
        .iter()
        .map(|rule| (rule["name"].as_str().unwrap(), &rule["incidents"]))
        .collect();
    let none = json!({"waiting": 0, "running": 0, "resolved": 0});
    let one = json!({"waiting": 0, "running": 0, "resolved": 1});
    assert_eq!(
        counts,
        [
            ("generic-alert-login-after-failures", &none),
            ("generic-alert-repeated-login-failures", &one)
        ]
    );
}

#[tokio::test]
async fn a_search_finds_values_and_the_names_on_the_screen() {
    let server = Server::new(100);
    for (id, address) in [("1", "10.0.0.9"), ("2", "10.0.0.9"), ("3", "10.0.0.7")] {
        let record = alert_from(id, address);
        server.send(ALERT, SENDER, Some(&record)).await;
    }
    let odd = alert("4", r#"100% of "C:\temp""#);
    server.send(ALERT, SENDER, Some(&odd)).await;
    server.normalize();

    // 로그인, a part of the name of the kind.
    let login = "%EB%A1%9C%EA%B7%B8%EC%9D%B8";
    for (query, expected) in [
        (String::new(), 4),
        ("&q=10.0.0.9".to_owned(), 2),
        (format!("&q={login}+0.7"), 1),
        ("&q=generic-ALERT+10.0.0".to_owned(), 3),
        ("&q=0%25+OF".to_owned(), 1),
        ("&q=%22c%3A%5Ctemp%22".to_owned(), 1),
        // A name of a field, and signs that a pattern has.
        ("&q=subject".to_owned(), 0),
        ("&q=10_0".to_owned(), 0),
    ] {
        // The records are of a time long ago.
        let path = format!("/v1/events?order=newest{query}");
        let (status, found) = server.send(&path, API, None).await;
        assert_eq!(status, StatusCode::OK, "{query}: {found}");
        assert_eq!(found.as_array().unwrap().len(), expected, "{query}");
    }
    let path = "/v1/events?order=newest&q=10.0.0&limit=2";
    let (_, first) = server.send(path, API, None).await;
    let path = format!("{path}&before={}", first[1]["seq"]);
    let (_, rest) = server.send(&path, API, None).await;
    assert_eq!(rest.as_array().unwrap().len(), 1);

    let (_, recent) = server
        .send("/v1/events?order=newest&period=week", API, None)
        .await;
    assert_eq!(recent, json!([]));
    for path in [
        "/v1/events?q=a",
        "/v1/events?severity=high",
        "/v1/events?order=newest&severity=worst",
        "/v1/flows?severity=worst",
        "/v1/events?order=newest&q=a+b+c+d+e+f+g+h+i",
    ] {
        let (status, _) = server.send(path, API, None).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{path}");
    }
}

#[tokio::test]
async fn a_search_counts_what_it_finds() {
    let server = Server::new(100);
    for (id, address) in [("1", "10.0.0.9"), ("2", "10.0.0.9"), ("3", "10.0.0.7")] {
        // A time in the future becomes that of the receipt.
        let record = alert_from(id, address).replace("2026", "2999");
        server.send(ALERT, SENDER, Some(&record)).await;
    }
    server.normalize();
    let (_, all) = server.send("/v1/flows?period=hour", API, None).await;
    assert_eq!(all[0]["events"], 3, "{all}");
    let (_, found) = server.send("/v1/flows?period=hour&q=0.9", API, None).await;
    assert_eq!(found[0]["events"], 2, "{found}");
    assert_eq!(found[0]["connector"], "generic-alert");
    let bars = found[0]["bars"].as_array().unwrap();
    assert_eq!(bars.iter().filter_map(Value::as_i64).sum::<i64>(), 2);
    for (filter, expected) in [
        ("severity=medium", Some(3)),
        ("severity=medium,low&q=0.9", Some(2)),
        ("severity=high", None),
    ] {
        let path = format!("/v1/flows?period=hour&{filter}");
        let (_, found) = server.send(&path, API, None).await;
        assert_eq!(found[0]["events"].as_i64(), expected, "{filter}: {found}");
        let path = format!("/v1/events?order=newest&period=hour&{filter}");
        let (_, found) = server.send(&path, API, None).await;
        let count = i64::try_from(found.as_array().unwrap().len()).unwrap();
        assert_eq!(count, expected.unwrap_or(0), "{filter}");
    }
    let (status, _) = server.send("/v1/flows?q=a", SENDER, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn an_incident_is_found_by_its_entity_rule_and_events() {
    let server = Server::new(100);
    for id in ["1", "2", "3", "4", "5"] {
        let record = alert_from(id, "10.0.0.9");
        server.send(ALERT, SENDER, Some(&record)).await;
    }
    server.normalize();
    let at = 1_767_607_200_000 + 120_000;
    server.evaluate(at);
    for (words, expected) in [
        ("10.0.0.9", 1),
        ("repeated-login", 1),
        // 반복된, from the name of the rule.
        ("%EB%B0%98%EB%B3%B5%EB%90%9C+0.9", 1),
        ("10.0.0.7", 0),
        ("repeated-login+nobody", 0),
    ] {
        let path = format!("/v1/incidents?order=newest&state=waiting&q={words}");
        let (status, found) = server.send(&path, API, None).await;
        assert_eq!(status, StatusCode::OK, "{words}: {found}");
        assert_eq!(found.as_array().unwrap().len(), expected, "{words}");
    }
    for (filter, expected) in [
        ("severity=medium", 1),
        ("severity=high,medium", 1),
        ("severity=high", 0),
        ("kind=login_succeeded,login_failed", 1),
        ("kind=login_succeeded", 0),
        ("run=none", 1),
        ("run=finished,running", 0),
        // Not resolved, so nobody judged it.
        ("verdict=true_positive", 0),
        ("severity=medium&kind=login_failed&run=none&q=10.0.0.9", 1),
        ("severity=medium&kind=login_failed&run=none&q=10.0.0.7", 0),
        ("severity=&kind=", 1),
    ] {
        let path = format!("/v1/incidents?order=newest&{filter}");
        let (status, found) = server.send(&path, API, None).await;
        assert_eq!(status, StatusCode::OK, "{filter}: {found}");
        assert_eq!(found.as_array().unwrap().len(), expected, "{filter}");
    }
    for filter in ["severity=worst", "run=done", "verdict=maybe"] {
        let path = format!("/v1/incidents?order=newest&{filter}");
        let (status, _) = server.send(&path, API, None).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{filter}");
    }
}

#[tokio::test]
async fn the_most_severe_incidents_can_be_the_first() {
    let server = Server::new(100);
    let severities = ["low", "critical", "medium", "critical"];
    for (at, severity) in severities.iter().enumerate() {
        for id in 0..5 {
            let record = alert_from(&format!("{at}-{id}"), &format!("10.0.0.{at}"));
            let mut record: Value = serde_json::from_str(&record).unwrap();
            record["severity"] = json!(severity);
            server.send(ALERT, SENDER, Some(&record.to_string())).await;
        }
    }
    server.normalize();
    server.evaluate(1_767_607_200_000 + 120_000);
    let order = async |path: &str| {
        let (status, found) = server.send(path, API, None).await;
        assert_eq!(status, StatusCode::OK, "{path}: {found}");
        let found = found.as_array().unwrap().iter();
        let found = found.map(|one| one["entity"].as_str().unwrap().to_owned());
        found.collect::<Vec<_>>()
    };
    let from = |last: [u8; 4]| last.map(|last| format!("ip:10.0.0.{last}"));
    let worst = "/v1/incidents?order=severity&state=waiting";
    assert_eq!(order(worst).await, from([3, 1, 2, 0]));
    let first = from([3, 1, 2, 0])[..2].to_vec();
    assert_eq!(order(&format!("{worst}&limit=2")).await, first);
    let found = order(&format!("{worst}&severity=low,medium&q=10.0.0")).await;
    assert_eq!(found, from([3, 1, 2, 0])[2..]);
    for path in [
        "/v1/incidents?order=severity&before=3",
        "/v1/events?order=severity",
    ] {
        let (status, _) = server.send(path, API, None).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{path}");
    }
}

#[tokio::test]
async fn incidents_of_one_rule_are_a_group() {
    let server = Server::new(100);
    let groups = async |filter: &str| {
        let path = format!("/v1/incidents/groups?{filter}");
        let (status, found) = server.send(&path, API, None).await;
        assert_eq!(status, StatusCode::OK, "{filter}: {found}");
        found
    };
    assert_eq!(groups("").await, json!([]));
    let severities = ["low", "critical", "medium", "critical", "low", "low"];
    for (at, severity) in severities.iter().enumerate() {
        for id in 0..5 {
            let record = alert_from(&format!("{at}-{id}"), &format!("10.0.0.{at}"));
            let mut record: Value = serde_json::from_str(&record).unwrap();
            record["severity"] = json!(severity);
            server.send(ALERT, SENDER, Some(&record.to_string())).await;
        }
    }
    server.normalize();
    server.evaluate(1_767_607_200_000 + 120_000);

    let all = groups("").await;
    let [one] = &all.as_array().unwrap()[..] else {
        panic!("{all}");
    };
    let rule = one["rule"].as_str().unwrap();
    assert_eq!(rule, "generic-alert-repeated-login-failures");
    assert_eq!(
        (&one["state"], &one["count"], &one["newest"]),
        (&json!("waiting"), &json!(6), &json!(6))
    );
    assert_eq!(
        one["severities"],
        json!({"low": 3, "medium": 1, "critical": 2})
    );
    assert_eq!(one["runs"], json!({}));
    assert_eq!(one["targets"]["src_ip"]["count"], 6);
    let values = one["targets"]["src_ip"]["values"].as_array().unwrap();
    assert_eq!(values.len(), 3);
    assert!(one["targets"].get("kind").is_none());
    assert_eq!(one["incidents"], json!([]));

    // A few come with their group, and say themselves what they are about.
    let few = groups("severity=critical,medium&q=10.0.0").await;
    assert_eq!(
        (&few[0]["count"], &few[0]["targets"]),
        (&json!(3), &json!({}))
    );
    assert_eq!(few[0]["incidents"].as_array().unwrap().len(), 3);

    let (_, listed) = server.send("/v1/incidents?order=newest", API, None).await;
    let count = async |filter: String| {
        let path = format!("/v1/incidents?order=severity&{filter}");
        let (status, found) = server.send(&path, API, None).await;
        assert_eq!(status, StatusCode::OK, "{path}: {found}");
        found.as_array().unwrap().len()
    };
    assert_eq!(count(format!("rule={rule}")).await, 6);
    assert_eq!(count(format!("rule={rule}&severity=low&limit=2")).await, 2);
    assert_eq!(count("rule=another".to_owned()).await, 0);

    // A resolved one is a group of its own, of the period that it was resolved in.
    let path = format!("/v1/incidents/{}", listed[0]["number"]);
    let step = json!({"from": "waiting", "state": "resolved", "verdict": "undecided"});
    let (status, _) = server.send(&path, API, Some(&step.to_string())).await;
    assert_eq!(status, StatusCode::OK);
    let both = groups("period=hour").await;
    let counts = both.as_array().unwrap().iter();
    let counts: Vec<_> = counts.map(|one| (&one["state"], &one["count"])).collect();
    assert_eq!(
        counts,
        [
            (&json!("resolved"), &json!(1)),
            (&json!("waiting"), &json!(5))
        ]
    );
    assert_eq!(count("period=hour".to_owned()).await, 6);
    // Their events are older than a week, which is no matter for the resolved one.
    assert_eq!(count("active=week".to_owned()).await, 1);
    assert_eq!(groups("active=week").await[0]["state"], "resolved");
    assert_eq!(groups("state=resolved").await[0]["count"], 1);

    let (status, _) = server.send("/v1/incidents/groups", "", None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, _) = server
        .send("/v1/incidents/groups?severity=worst", API, None)
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn a_connector_is_silent_after_its_limit_and_not_right_after_a_start() {
    let server = Server::new(100);
    let app = &server.app;
    let silent = |started_at, last: Option<i64>, now| {
        let totals = Totals {
            last_received: last
                .map(|at| ("generic-alert".to_owned(), at))
                .into_iter()
                .collect(),
            ..Totals::default()
        };
        let overview = Overview::new(
            &app.current.get().sources,
            &app.current.get().correlation,
            &app.lines,
            totals,
            Period::Hour.bars(now),
            now,
            started_at,
        );
        overview.connectors[0].silent
    };
    assert!(!silent(0, None, 60_000));
    assert!(silent(0, None, 60_001));
    assert!(!silent(0, Some(1_000), 61_000));
    assert!(silent(0, Some(1_000), 61_001));
    // The server itself was off for longer than the limit.
    assert!(!silent(500_000, Some(1_000), 560_000));
}

#[tokio::test]
async fn a_time_in_the_future_is_replaced_by_the_receipt() {
    let server = Server::new(100);
    let body = json!({"id": 1, "time": "2999-01-01T00:00:00Z", "message": "x"}).to_string();
    server.send(ALERT, SENDER, Some(&body)).await;
    server.normalize();
    let (_, events) = server.send("/v1/events", API, None).await;
    let event = &events[0]["event"];
    assert_eq!(event["occurred_at"], event["received_at"]);
    assert_eq!(event["has_own_time"], false);
    assert_eq!(event["unread_fields"], json!(["occurred_at"]));
}

#[tokio::test]
async fn an_unreadable_record_is_kept_in_quarantine() {
    let server = Server::new(100);
    let (status, _) = server.send(ALERT, SENDER, Some("secret text")).await;
    assert_eq!(status, StatusCode::OK);
    server.normalize();
    let (_, list) = server.send("/v1/quarantine", API, None).await;
    assert_eq!(list[0]["connector"], "generic-alert");
    assert!(!list.to_string().contains("secret"));
    let (_, status) = server.send("/v1/status", API, None).await;
    assert_eq!(status["counts"]["quarantined"], 1);
    assert_eq!(status["counts"]["pending"], 0);
    assert_eq!(status["connectors"]["generic-alert"], "1");
}

#[tokio::test]
async fn a_token_opens_its_own_part_only() {
    let server = Server::new(100);
    let body = alert("1", "x");
    for (path, token, body) in [
        (ALERT, API, Some(body.as_str())),
        (ALERT, "", Some(&body)),
        ("/v1/connectors/other/records", SENDER, Some(&body)),
        ("/v1/events", SENDER, None),
        ("/v1/status", SENDER, None),
        ("/v1/overview", SENDER, None),
        ("/v1/findings/1", SENDER, None),
        ("/v1/quarantine", SENDER, None),
        ("/v1/findings", "", None),
        ("/v1/candidates", SENDER, None),
        ("/metrics", SENDER, None),
        ("/metrics", "", None),
    ] {
        let (status, answer) = server.send(path, token, body).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{path}");
        assert_eq!(answer, json!({"error": "missing or wrong token"}));
    }
    assert_eq!(server.normalize(), 0);
}

#[tokio::test]
async fn a_full_bus_and_a_bad_body_are_told_apart() {
    let server = Server::new(1);
    let (status, _) = server.send(ALERT, SENDER, Some("")).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    server.send(ALERT, SENDER, Some(&alert("1", "x"))).await;
    let (status, _) = server.send(ALERT, SENDER, Some(&alert("2", "x"))).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    server.normalize();
    let (status, _) = server.send(ALERT, SENDER, Some(&alert("2", "x"))).await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn the_metrics_count_what_is_stored() {
    let server = Server::new(4);
    // Has the id of the first one.
    let other = alert("1", "another text");
    let large = "x".repeat(4 * 1024 * 1024 + 1);
    for (token, body, expected) in [
        (SENDER, alert("1", "Failed login").as_str(), 200),
        (SENDER, &alert("1", "Failed login"), 200),
        (SENDER, &other, 200),
        (SENDER, &alert("2", "x"), 200),
        (SENDER, &alert("3", "x"), 200),
        // Not an event, and the last one of the batch.
        (SENDER, "no JSON", 200),
        (SENDER, "", 400),
        (SENDER, &large, 413),
        (API, &alert("4", "x"), 401),
    ] {
        assert_eq!(server.send(ALERT, token, Some(body)).await.0, expected);
    }
    let fifth = alert("5", "x");
    assert_eq!(server.send(ALERT, SENDER, Some(&fifth)).await.0, 503);
    let unknown = "/v1/connectors/other/records";
    server.send(unknown, SENDER, Some(&other)).await;
    assert_eq!(server.metrics().await["pasu_server_pending_records"], 4.0);
    server.normalize();
    server.evaluate(log::now());

    let metrics = server.metrics().await;
    let count = |name: &str, result: &str| {
        let labels = format!("connector=\"generic-alert\",result=\"{result}\"");
        metrics[&format!("pasu_server_{name}_total{{{labels}}}")]
    };
    for (result, expected) in [
        ("accepted", 6.0),
        ("unreadable", 2.0),
        ("unauthorized", 1.0),
        ("full", 1.0),
        ("no_room", 0.0),
        ("not_stored", 0.0),
    ] {
        assert_eq!(count("requests", result), expected, "{result}");
    }
    assert_eq!(count("records", "duplicate"), 1.0);
    assert_eq!(count("records", "conflict"), 1.0);
    let (_, status) = server.send("/v1/status", API, None).await;
    let stored = |name: &str| status["counts"][name].as_f64().unwrap();
    assert_eq!(stored("received"), 4.0);
    assert_eq!(count("records", "stored"), stored("received"));
    assert_eq!(count("normalized_records", "event"), stored("events"));
    assert_eq!(
        count("normalized_records", "quarantined"),
        stored("quarantined")
    );
    for delay in ["classification", "correlation"] {
        let name = format!("pasu_server_{delay}_delay_seconds_count");
        assert_eq!(metrics[&name], stored("events"), "{delay}");
    }
    assert_eq!(metrics["pasu_server_pending_records"], 0.0);
    assert!(metrics["pasu_server_database_bytes"] > 0.0);
    assert!(metrics["pasu_server_store_lock_wait_seconds_count"] > 0.0);
    assert!(!metrics.keys().any(|series| series.contains("other")));
}

#[tokio::test]
async fn the_number_of_series_does_not_grow_with_the_events() {
    let server = Server::new(1000);
    let before: Vec<_> = server.metrics().await.into_keys().collect();
    for id in 0..300 {
        let address = format!("192.0.2.{}", id % 250);
        let body = alert_from(&id.to_string(), &address);
        server.send(ALERT, SENDER, Some(&body)).await;
    }
    while server.normalize() > 0 {}
    server.evaluate(log::now());
    let after: Vec<_> = server.metrics().await.into_keys().collect();
    assert_eq!(before, after);
}

#[tokio::test]
async fn health_and_version_need_no_token() {
    let server = Server::new(1);
    for path in ["/healthz", "/readyz", "/v1/version"] {
        assert_eq!(server.send(path, "", None).await.0, StatusCode::OK);
    }
}

#[tokio::test]
async fn every_error_has_the_same_form() {
    let server = Server::new(1);
    for (path, body, expected) in [
        ("/v1/overview?period=year", None, StatusCode::BAD_REQUEST),
        ("/v1/incidents?active=year", None, StatusCode::BAD_REQUEST),
        ("/v1/events?before=9", None, StatusCode::BAD_REQUEST),
        (
            "/v1/events?order=newest&after=1",
            None,
            StatusCode::BAD_REQUEST,
        ),
        ("/v1/findings/x", None, StatusCode::NOT_FOUND),
        ("/v1/events?after=x", None, StatusCode::BAD_REQUEST),
        ("/v1/nothing", None, StatusCode::NOT_FOUND),
        ("/v1/events", Some("x"), StatusCode::METHOD_NOT_ALLOWED),
    ] {
        let (status, answer) = server.send(path, API, body).await;
        assert_eq!(status, expected, "{path}");
        assert!(answer["error"].is_string(), "{path}");
    }
}

#[tokio::test]
async fn a_full_disk_is_told_to_senders_and_clients() {
    const GIB: u64 = 1024 * 1024 * 1024;
    let server = Server::new(100);
    let space = Arc::clone(server.app.bus.space());
    let mut retention = Retention::new(Arc::clone(&server.app.store), space, 90 * DAY);
    let mut look = |free| {
        let disk = Disk {
            free,
            total: 500 * GIB,
        };
        retention.step(Some(disk), DAY, log::now()).unwrap();
    };
    let body = alert("1", "Failed login for a");
    for (free, level, expected) in [
        (20 * GIB, "enough", StatusCode::OK),
        (5 * GIB, "low", StatusCode::OK),
        (GIB / 2, "refusing", StatusCode::SERVICE_UNAVAILABLE),
        (20 * GIB, "enough", StatusCode::OK),
    ] {
        look(free);
        let (status, _) = server.send(ALERT, SENDER, Some(&body)).await;
        assert_eq!(status, expected, "{level}");
        let (_, overview) = server.send("/v1/overview", API, None).await;
        assert_eq!(overview["storage"]["level"], level);
        assert_eq!(overview["storage"]["disk_bytes"], 500 * GIB);
    }
    let (status, alerts) = server.send("/v1/alerts?order=newest", API, None).await;
    assert_eq!((status, alerts), (StatusCode::OK, json!([])));
    let (status, _) = server.send("/v1/alerts", SENDER, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (_, storage) = server.send("/v1/storage", API, None).await;
    assert_eq!(storage["losses"][0]["cause"], "refused");
    assert_eq!(storage["losses"][0]["connector"], "generic-alert");
    assert_eq!(storage["losses"][0]["records"], 1);
    assert!(storage["database"]["bytes"].as_u64().unwrap() > 0);
    assert!(storage["oldest_received_at"].is_i64());
    let (status, _) = server.send("/v1/storage", SENDER, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}
