//! Signing in, and what it takes to make an account.

use std::sync::{Arc, Mutex};

use axum::body::{to_bytes, Body};
use axum::http::{header, HeaderMap, Request, StatusCode};
use axum::Router;
use pasu_server::account::{add_first, Gate, FIRST};
use pasu_server::api::{router, App};
use pasu_server::bus::Bus;
use pasu_server::log;
use pasu_server::setup::{Current, Setup};
use pasu_server::store::Store;
use pasu_server::token::Token;
use serde_json::{json, Value};
use tower::ServiceExt;

const API: &str = "api-token-api-token-api-token-api-token";
const PASSWORD: &str = "correct horse battery";

struct Server {
    router: Router,
    store: Arc<Mutex<Store>>,
    _dir: tempfile::TempDir,
}

impl Server {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(Mutex::new(Store::open(&dir.path().join("db")).unwrap()));
        let setup = Setup::new([].into(), 60).ok().unwrap();
        let app = App {
            bus: Bus::new(Arc::clone(&store), 1),
            store: Arc::clone(&store),
            current: Arc::new(Current::new(setup)),
            respond: Arc::default(),
            correlate: Arc::default(),
            token: Token::new(API).unwrap(),
            gate: Gate::default(),
            health: Arc::default(),
            lines: Arc::default(),
            backups: Arc::default(),
            started_at: log::now(),
        };
        Self {
            router: router(Arc::new(app)),
            store,
            _dir: dir,
        }
    }

    async fn ask(
        &self,
        method: &str,
        path: &str,
        token: &str,
        body: Value,
    ) -> (StatusCode, HeaderMap, Value) {
        let request = Request::builder()
            .method(method)
            .uri(path)
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .body(Body::from(body.to_string()))
            .unwrap();
        let response = self.router.clone().oneshot(request).await.unwrap();
        let (status, headers) = (response.status(), response.headers().clone());
        let bytes = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let answer = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        (status, headers, answer)
    }

    async fn status(&self, method: &str, path: &str, token: &str, body: Value) -> u16 {
        self.ask(method, path, token, body).await.0.as_u16()
    }

    async fn sign_in(&self, name: &str, password: &str) -> Result<String, u16> {
        let body = json!({"name": name, "password": password});
        let (status, _, answer) = self.ask("POST", "/v1/sessions", "", body).await;
        match answer["token"].as_str() {
            Some(token) if status == StatusCode::CREATED => Ok(token.to_owned()),
            _ => Err(status.as_u16()),
        }
    }

    async fn add(&self, name: &str) -> u16 {
        let body = json!({"name": name, "password": PASSWORD});
        self.status("POST", "/v1/accounts", API, body).await
    }
}

#[tokio::test]
async fn an_account_opens_a_session_that_can_do_what_the_token_can() {
    let server = Server::new();
    assert_eq!(server.sign_in("김 a", PASSWORD).await, Err(409));
    assert_eq!(server.add(" 김 a ").await, 201);
    assert_eq!(server.add("김 A").await, 409);

    let token = server.sign_in("김 a", PASSWORD).await.unwrap();
    let (status, _, who) = server.ask("GET", "/v1/session", &token, json!(0)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(who["account"]["name"], "김 a");
    assert!(who["account"].get("password").is_none());
    let overview = "/v1/overview?period=day";
    assert_eq!(server.status("GET", overview, &token, json!(0)).await, 200);
    let stop = json!({"stopped": true});
    let changed = server.status("PATCH", "/v1/automation", &token, stop);
    assert_eq!(changed.await, 200);
    let (_, _, switch) = server.ask("GET", "/v1/automation", API, json!(0)).await;
    assert_eq!(
        (&switch["actor"], &switch["name"]),
        (&json!("person"), &json!("김 a"))
    );

    let other = server.sign_in("김 a", PASSWORD).await.unwrap();
    let left = server.status("DELETE", "/v1/session", &token, json!(0));
    assert_eq!(left.await, 204);
    assert_eq!(server.status("GET", overview, &token, json!(0)).await, 401);
    assert_eq!(server.status("GET", overview, &other, json!(0)).await, 200);
    assert_eq!(server.status("GET", "/v1/session", "", json!(0)).await, 401);
    assert_eq!(
        server.status("GET", "/v1/session", API, json!(0)).await,
        404
    );
}

#[tokio::test]
async fn only_the_api_token_makes_accounts_and_replaces_a_forgotten_password() {
    let server = Server::new();
    server.add("a").await;
    server.add("b").await;
    let token = server.sign_in("a", PASSWORD).await.unwrap();
    let new = json!({"name": "c", "password": PASSWORD});
    let path = "/v1/accounts";
    assert_eq!(server.status("POST", path, "", new.clone()).await, 401);
    assert_eq!(server.status("POST", path, &token, new).await, 403);
    for wrong in [
        json!({"name": "", "password": PASSWORD}),
        json!({"name": "c", "password": "too short"}),
        json!({"name": "c", "password": PASSWORD, "role": "x"}),
    ] {
        assert_eq!(server.status("POST", path, API, wrong).await, 400);
    }

    let next = json!({"current": PASSWORD, "password": "another long password"});
    let of = |name: &str| format!("/v1/accounts/{name}/password");
    let foreign = of("b");
    let foreign = server.status("PUT", &foreign, &token, next.clone());
    assert_eq!(foreign.await, 403);
    assert_eq!(server.status("PUT", &of("c"), API, next).await, 404);
    let reset = json!({"password": "another long password"});
    assert_eq!(server.status("PUT", &of("a"), API, reset).await, 200);
    assert_eq!(
        server.status("GET", "/v1/session", &token, json!(0)).await,
        401
    );
    assert_eq!(server.sign_in("a", PASSWORD).await, Err(401));
    assert!(server.sign_in("a", "another long password").await.is_ok());
}

#[tokio::test]
async fn a_person_needs_the_password_to_replace_it() {
    let server = Server::new();
    server.add("a").await;
    let token = server.sign_in("a", PASSWORD).await.unwrap();
    let other = server.sign_in("a", PASSWORD).await.unwrap();
    let path = "/v1/accounts/a/password";
    for (body, expected) in [
        (json!({"password": "another long password"}), 403),
        (
            json!({"current": "not the password", "password": "another long password"}),
            403,
        ),
        (json!({"current": PASSWORD, "password": "short"}), 400),
        (
            json!({"current": PASSWORD, "password": "another long password"}),
            200,
        ),
    ] {
        assert_eq!(server.status("PUT", path, &token, body).await, expected);
    }
    assert_eq!(
        server.status("GET", "/v1/session", &token, json!(0)).await,
        200
    );
    assert_eq!(
        server.status("GET", "/v1/session", &other, json!(0)).await,
        401
    );
}

#[tokio::test]
async fn guessing_has_to_wait() {
    let server = Server::new();
    server.add("a").await;
    for name in ["a", "nobody"] {
        for _ in 0..5 {
            assert_eq!(server.sign_in(name, "not the password").await, Err(401));
        }
        let body = json!({"name": name, "password": PASSWORD});
        let (status, headers, _) = server.ask("POST", "/v1/sessions", "", body).await;
        assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(headers[header::RETRY_AFTER], "30");
    }
}

#[tokio::test]
async fn a_new_server_has_an_account_until_its_password_is_replaced() {
    let server = Server::new();
    let (name, password) = FIRST;
    assert_eq!(server.sign_in(name, password).await, Err(409));
    let add = || add_first(&mut server.store.lock().unwrap(), 0).unwrap();
    assert!(add().is_some());
    let token = server.sign_in(name, password).await.unwrap();
    // A person cannot choose one that is as short.
    let path = format!("/v1/accounts/{name}/password");
    let change = |to: &str| json!({"current": password, "password": to});
    assert_eq!(
        server
            .status("PUT", &path, &token, change("admin4321"))
            .await,
        400
    );
    assert_eq!(
        server.status("PUT", &path, &token, change(PASSWORD)).await,
        200
    );
    // The next start does not bring the known password back.
    assert!(add().is_none());
    assert_eq!(server.sign_in(name, password).await, Err(401));
    assert!(server.sign_in(name, PASSWORD).await.is_ok());
}
