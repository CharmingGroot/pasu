//! Requests against the router with a shipped connector.

use std::path::Path;
use std::sync::{Arc, Mutex};

use axum::body::{to_bytes, Body};
use axum::http::{header, Request, StatusCode};
use pasu_server::api::{router, App};
use pasu_server::bus::Bus;
use pasu_server::ingest::Source;
use pasu_server::normalize::Connector;
use pasu_server::store::Store;
use pasu_server::token::Token;
use pasu_server::worker::step;
use serde_json::{json, Value};
use tower::ServiceExt;

const API: &str = "api-token-api-token-api-token-api-token";
const SENDER: &str = "sender-token-sender-token-sender-token";
const ALERT: &str = "/v1/ingest/generic-alert";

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
            connector: Connector::load(&bundle).unwrap(),
            token: Token::new(SENDER).unwrap(),
        };
        Self {
            app: Arc::new(App {
                bus: Bus::new(Arc::clone(&store), max_pending),
                store,
                sources: Arc::new([("generic-alert".to_owned(), source)].into()),
                token: Token::new(API).unwrap(),
            }),
            _dir: dir,
        }
    }

    async fn send(&self, path: &str, token: &str, body: Option<&str>) -> (StatusCode, Value) {
        let method = if body.is_some() { "POST" } else { "GET" };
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

    fn normalize(&self) -> usize {
        step(&self.app.bus, &self.app.sources).unwrap()
    }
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
        ("/v1/ingest/other", SENDER, Some(&body)),
        ("/v1/events", SENDER, None),
        ("/v1/status", SENDER, None),
        ("/v1/quarantine", SENDER, None),
        ("/v1/findings", "", None),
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
async fn health_and_version_need_no_token() {
    let server = Server::new(1);
    for path in ["/healthz", "/readyz", "/v1/version"] {
        assert_eq!(server.send(path, "", None).await.0, StatusCode::OK);
    }
}
