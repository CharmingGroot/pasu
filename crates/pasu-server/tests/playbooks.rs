//! A playbook from the approval of a person to the end, with a connector that
//! answers as a test wants it.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::net::SocketAddr;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::body::Body;
use axum::extract::State;
use axum::http::{header, HeaderMap, Request, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::Router;
use pasu_server::account::Gate;
use pasu_server::alert::Kind;
use pasu_server::api::{router, App};
use pasu_server::bus::Bus;
use pasu_server::incident::Actor;
use pasu_server::ingest::{Actions, Source};
use pasu_server::normalize::Connector;
use pasu_server::respond::{self, Responder};
use pasu_server::retry::{Lines, Turn};
use pasu_server::run::Order;
use pasu_server::setup::{Current, Setup};
use pasu_server::store::{restore, Reader, Store};
use pasu_server::token::Token;
use pasu_server::webhook::{self, Endpoint};
use pasu_server::worker::step;
use pasu_server::{ingest, log};
use serde_json::{json, Value};
use tokio::sync::watch;
use tower::ServiceExt;

const API: &str = "api-token-api-token-api-token-api-token";
const SECRET: &str = "whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw";
const MINUTE: i64 = 60_000;
const PLAYBOOK: &str = "
name: box-stop
when: {rules: {any: [box-burst]}}
steps:
  - {run: box.block, on_failure: continue}
  - {run: box.lock}
  - {manual: 확인}
verify: {quiet_for: 30m}
";

/// The requests that came, and the answers that are left to give.
#[derive(Default)]
struct Receiver {
    requests: Vec<(HeaderMap, Value)>,
    answers: VecDeque<u16>,
    /// Of every answer that is not a success.
    retry_after: Option<&'static str>,
}

type Shared = Arc<Mutex<Receiver>>;

async fn receive(State(all): State<Shared>, headers: HeaderMap, body: String) -> Response {
    let mut all = all.lock().unwrap();
    let body = serde_json::from_str(&body).unwrap();
    all.requests.push((headers, body));
    let code = all.answers.pop_front().unwrap_or(204);
    let code = StatusCode::from_u16(code).unwrap();
    match all.retry_after.filter(|_| !code.is_success()) {
        Some(text) => (code, [(header::RETRY_AFTER, text)]).into_response(),
        None => code.into_response(),
    }
}

fn listen(listener: tokio::net::TcpListener, receiver: &Shared) {
    let routes = Router::new()
        .route("/actions", post(receive))
        .with_state(Arc::clone(receiver));
    tokio::spawn(async move { axum::serve(listener, routes).await });
}

struct Server {
    app: Arc<App>,
    receiver: Shared,
    responder: Arc<Responder>,
    dir: tempfile::TempDir,
}

fn bundle(dir: &Path, playbooks: &[&str]) -> Connector {
    let shipped = Path::new(env!("CARGO_MANIFEST_DIR")).join("connectors/generic-alert");
    let bundle = dir.join("box");
    std::fs::create_dir_all(bundle.join("rules")).unwrap();
    std::fs::create_dir_all(bundle.join("playbooks")).unwrap();
    for file in ["normalize.yaml", "classifier.yaml", "examples.yaml"] {
        std::fs::copy(shipped.join(file), bundle.join(file)).unwrap();
    }
    let write = |file: &str, text: &str| std::fs::write(bundle.join(file), text).unwrap();
    write(
        "connector.yaml",
        "name: box\nversion: '1'\ngroup: external\nrecords: one\nevent_id: /id
actions:
  block: {target: src_ip}
  lock: {target: user, undo: unlock}
  unlock: {target: user}\n",
    );
    write(
        "rules/burst.yaml",
        "rules:
  - id: box-burst
    events: [{as: one, kind: login_failed, count: {gte: 3}, span: 5m}]
    relate: [{same: host, of: [one]}]
    emit: {kind: burst, entity: one, keep: [host]}\n",
    );
    for (at, text) in playbooks.iter().enumerate() {
        write(&format!("playbooks/{at}.yaml"), text);
    }
    Connector::load(&bundle).unwrap()
}

/// Another connector, which has an action only.
fn gate(dir: &Path) -> Connector {
    let from = Path::new(env!("CARGO_MANIFEST_DIR")).join("connectors/generic-alert");
    let to = dir.join("gate");
    std::fs::create_dir_all(&to).unwrap();
    for file in ["normalize.yaml", "classifier.yaml", "examples.yaml"] {
        std::fs::copy(from.join(file), to.join(file)).unwrap();
    }
    let text = "name: gate\nversion: '1'\ngroup: external\nrecords: one\nevent_id: /id
actions: {shut: {target: host}}\n";
    std::fs::write(to.join("connector.yaml"), text).unwrap();
    Connector::load(&to).unwrap()
}

/// What a connector takes that nothing is known about.
fn free(_: &str) -> Turn {
    Turn {
        room: usize::MAX,
        hold: None,
        retry_for: 15 * MINUTE,
    }
}

impl Server {
    async fn new(answers: &[u16]) -> Self {
        Self::with(&[PLAYBOOK], answers).await
    }

    /// Automatic playbooks are so from the start of the time in the tests.
    async fn with(playbooks: &[&str], answers: &[u16]) -> Self {
        Self::at(None, playbooks, answers).await
    }

    /// The actions of `box` go to another address, where nobody listens yet.
    /// Those of `gate` arrive.
    async fn at(away: Option<SocketAddr>, playbooks: &[&str], answers: &[u16]) -> Self {
        let receiver = Shared::default();
        receiver.lock().unwrap().answers = answers.iter().copied().collect();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/actions", listener.local_addr().unwrap());
        listen(listener, &receiver);

        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(Mutex::new(Store::open(&dir.path().join("db")).unwrap()));
        let source = |connector, url: &str| Source {
            connector: Arc::new(connector),
            token: Token::new("sender-token-sender-token-sender-token").unwrap(),
            silent_after: None,
            actions: Some(Actions {
                endpoint: Endpoint::new(url, SECRET).unwrap(),
                retry_for: 15 * MINUTE,
            }),
            added: false,
        };
        let gate = source(gate(dir.path()), &url);
        let away = away.map(|at| format!("http://{at}/actions"));
        let own = source(bundle(dir.path(), playbooks), away.as_ref().unwrap_or(&url));
        let sources = [("box".to_owned(), own), ("gate".to_owned(), gate)];
        let setup = Setup::new(sources.into(), 60);
        let setup = setup.ok().unwrap();
        assert_eq!(setup.warnings, []);
        let automatic = setup.playbooks.automatic();
        let current = Arc::new(Current::new(setup));
        let mut opened = store.lock().unwrap();
        opened.set_automatic(&automatic, START).unwrap();
        drop(opened);
        let lines = Arc::new(Lines::default());
        let responder = Arc::new(Responder {
            store: Arc::clone(&store),
            current: Arc::clone(&current),
            client: webhook::client().unwrap(),
            health: Arc::default(),
            lines: Arc::clone(&lines),
        });
        let app = Arc::new(App {
            bus: Bus::new(Arc::clone(&store), 100),
            store,
            current,
            respond: Arc::default(),
            correlate: Arc::default(),
            token: Token::new(API).unwrap(),
            gate: Gate::default(),
            health: Arc::default(),
            lines,
            backups: Arc::default(),
            started_at: log::now(),
        });
        Self {
            app,
            receiver,
            responder,
            dir,
        }
    }

    /// Receives alerts about failed logins, each with an address, and
    /// evaluates them.
    fn failures(&self, ids: &[&str], minute: i64) {
        self.failures_of("web-01", ids, minute);
    }

    /// Lets automatic playbooks start at a minute.
    fn automatic(&self, minute: i64) -> usize {
        let mut store = self.app.store.lock().unwrap();
        let now = START + minute * MINUTE;
        store
            .start_automatic(&self.app.current.get().playbooks, now)
            .unwrap()
    }

    fn failures_of(&self, host: &str, ids: &[&str], minute: i64) {
        let setup = self.app.current.get();
        let source = &setup.sources["box"];
        for id in ids {
            let body = json!({"id": id, "message": "Failed login", "host": host,
                "source_ip": format!("192.0.2.{id}"), "user": "deploy"});
            let at = START + minute * MINUTE;
            let body = body.to_string();
            ingest::accept(&source.connector, &self.app.bus, body.as_bytes(), at)
                .ok()
                .unwrap();
        }
        while step(&self.app.bus, &setup.sources).unwrap() > 0 {}
        self.evaluate(minute + 2);
    }

    fn evaluate(&self, minute: i64) {
        let now = START + minute * MINUTE;
        let setup = self.app.current.get();
        setup.correlation.step(&self.app.store, now).unwrap();
    }

    async fn call(&self, method: &str, path: &str, body: Value) -> (StatusCode, Value) {
        self.call_as(API, method, path, body).await
    }

    /// The token of a session.
    fn sign_in(&self, name: &str) -> String {
        let mut store = self.app.store.lock().unwrap();
        let now = log::now();
        let account = store.add_account(name, "hash", now).unwrap().unwrap();
        let (secret, token) = Token::random().unwrap();
        assert!(store
            .open_session(account.number, "hash", &token, now)
            .unwrap());
        secret
    }

    async fn call_as(
        &self,
        token: &str,
        method: &str,
        path: &str,
        body: Value,
    ) -> (StatusCode, Value) {
        let request = Request::builder()
            .method(method)
            .uri(format!("/v1/incidents/{path}"))
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .body(Body::from(body.to_string()))
            .unwrap();
        let response = router(Arc::clone(&self.app))
            .oneshot(request)
            .await
            .unwrap();
        let status = response.status();
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX);
        let body = serde_json::from_slice(&bytes.await.unwrap());
        (status, body.unwrap_or(Value::Null))
    }

    /// How many incidents have a last run in one of the states.
    async fn with_run(&self, states: &str) -> usize {
        let request = Request::builder()
            .uri(format!("/v1/incidents?run={states}"))
            .header(header::AUTHORIZATION, format!("Bearer {API}"))
            .body(Body::empty())
            .unwrap();
        let response = router(Arc::clone(&self.app)).oneshot(request).await;
        let bytes = axum::body::to_bytes(response.unwrap().into_body(), usize::MAX);
        let found: Vec<Value> = serde_json::from_slice(&bytes.await.unwrap()).unwrap();
        found.len()
    }

    async fn incident(&self) -> Value {
        self.call("GET", "1", Value::Null).await.1
    }

    async fn approve(&self) -> (StatusCode, Value) {
        let plan = self.incident().await["plans"][0]["id"].clone();
        let body = json!({"playbook": "box-stop", "plan": plan});
        self.call("POST", "1/runs", body).await
    }

    async fn decide(&self, step: i64, from: &str, state: &str) -> StatusCode {
        let path = format!("1/runs/1/steps/{step}");
        let body = json!({"from": from, "state": state});
        self.call("PATCH", &path, body).await.0
    }

    /// Lets the server work until the step is in the state.
    async fn work(&self, step: usize, state: &str) -> Value {
        let (stop, stopped) = watch::channel(false);
        let wake = Arc::clone(&self.app.respond);
        let working = tokio::spawn(respond::run(Arc::clone(&self.responder), wake, stopped));
        let mut run = Value::Null;
        for _ in 0..200 {
            run = self.incident().await["runs"][0].clone();
            if run["steps"][step - 1]["state"] == state {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        stop.send(true).unwrap();
        working.await.unwrap();
        assert_eq!(run["steps"][step - 1]["state"], state, "{run}");
        self.incident().await
    }

    /// Whom the incidents need, long after the last change.
    fn needs(&self) -> Vec<(Kind, String)> {
        let store = self.app.store.lock().unwrap();
        let playbooks = &self.app.current.get().playbooks;
        let needs = store.needs(playbooks, i64::MAX).unwrap();
        needs.into_iter().map(|one| (one.kind, one.key)).collect()
    }

    fn requests(&self) -> Vec<(HeaderMap, Value)> {
        self.receiver.lock().unwrap().requests.clone()
    }
}

const START: i64 = 1_800_000_000_000;

#[tokio::test]
async fn an_approved_playbook_runs_to_the_end() {
    let server = Server::new(&[503, 204, 200]).await;
    server.failures(&["1", "2", "3"], 0);
    let incident = server.incident().await;
    let plan = &incident["plans"][0];
    assert_eq!(plan["playbook"], "box-stop");
    assert_eq!(plan["steps"][0]["action"], "box.block");
    assert_eq!(
        plan["steps"][0]["values"],
        json!(["192.0.2.1", "192.0.2.2", "192.0.2.3"])
    );
    assert_eq!(plan["steps"][1]["values"], json!(["deploy"]));
    assert_eq!(plan["steps"][2]["text"], "확인");

    // Another address: what the person saw is no longer what would happen.
    let seen = json!({"playbook": "box-stop", "plan": plan["id"]});
    server.failures(&["4"], 1);
    let (status, _) = server.call("POST", "1/runs", seen).await;
    assert_eq!(status, StatusCode::CONFLICT);
    let plan = server.incident().await["plans"][0]["id"].clone();
    let body = json!({"playbook": "box-stop", "plan": plan});
    let (status, run) = server.call("POST", "1/runs", body.clone()).await;
    assert_eq!(
        (status, &run["state"]),
        (StatusCode::CREATED, &json!("running"))
    );

    // Approved twice.
    let (status, _) = server.call("POST", "1/runs", body).await;
    assert_eq!(status, StatusCode::CONFLICT);

    assert_eq!(server.with_run("none,running").await, 1);
    assert_eq!(server.with_run("none").await, 0);
    assert_eq!(server.with_run("running").await, 1);

    let incident = server.work(2, "done").await;
    assert_eq!(incident["incident"]["state"], "running");
    assert_eq!(incident["incident"]["run"]["done"], 2);
    assert_eq!(incident["plans"], json!([]));
    let requests = server.requests();
    assert_eq!(requests.len(), 3);
    // Sent again with the same id.
    assert_eq!(requests[0].0["webhook-id"], requests[1].0["webhook-id"]);
    assert_ne!(requests[1].0["webhook-id"], requests[2].0["webhook-id"]);
    assert_eq!(
        requests[2].1,
        json!({"type": "box.lock", "data": {"incident": 1, "run": 1, "step": 2,
            "target": "user", "values": ["deploy"]}})
    );

    assert_eq!(
        server.decide(3, "done", "pending").await,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        server.decide(2, "pending", "done").await,
        StatusCode::CONFLICT
    );
    assert_eq!(
        server.decide(4, "pending", "done").await,
        StatusCode::NOT_FOUND
    );
    assert_eq!(server.decide(3, "pending", "done").await, StatusCode::OK);
    let run = &server.incident().await["runs"][0];
    assert_eq!(run["state"], "watching");
    let who: Vec<_> = run["changes"].as_array().unwrap().iter().collect();
    assert_eq!(who.len(), 3);
    assert_eq!(who[2]["actor"], "program");
}

#[tokio::test]
async fn a_step_that_fails_stops_the_run_unless_it_may() {
    // The first step may fail, the second not.
    let server = Server::new(&[404, 500, 204]).await;
    server.failures(&["1", "2", "3"], 0);
    server.approve().await;
    let incident = server.work(2, "failed").await;
    let run = &incident["runs"][0];
    assert_eq!(run["steps"][0]["state"], "failed");
    assert_eq!(run["steps"][0]["reason"], "status_404");
    assert_eq!(run["state"], "stopped");
    assert_eq!(incident["incident"]["state"], "waiting");
    let changes = incident["changes"].as_array().unwrap();
    assert_eq!(changes.last().unwrap()["actor"], "playbook");

    // A person sends it again, and the run goes on from there.
    assert_eq!(server.decide(2, "failed", "pending").await, StatusCode::OK);
    let incident = server.work(2, "done").await;
    assert_eq!(incident["incident"]["state"], "running");
    assert_eq!(server.requests().len(), 3);
}

#[tokio::test]
async fn what_a_person_does_has_the_name_and_the_note() {
    let server = Server::new(&[204, 400, 204]).await;
    server.failures(&["1", "2", "3"], 0);
    let token = server.sign_in("김 a");
    let ask = |method, path, body| server.call_as(&token, method, path, body);
    let by = |one: &Value| {
        (
            one["actor"].clone(),
            one["name"].clone(),
            one["note"].clone(),
        )
    };
    let named = |note: Value| (json!("person"), json!("김 a"), note);

    let plan = server.incident().await["plans"][0]["id"].clone();
    let approval = |note: Value| json!({"playbook": "box-stop", "plan": plan, "note": note});
    for refused in [json!("a\nb"), json!("a".repeat(501)), json!(1)] {
        let (status, _) = ask("POST", "1/runs", approval(refused)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
    }
    let (status, run) = ask("POST", "1/runs", approval(json!(" 확인함 "))).await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(by(&run), named(json!("확인함")));

    server.work(2, "failed").await;
    let again = json!({"from": "failed", "state": "pending", "note": "다시"});
    let (status, _) = ask("PATCH", "1/runs/1/steps/2", again).await;
    assert_eq!(status, StatusCode::OK);
    let known = server.work(2, "done").await;
    let steps = known["runs"][0]["changes"].as_array().unwrap();
    assert_eq!(by(&steps[1]).0, "playbook");
    assert_eq!(by(&steps[2]), named(json!("다시")));

    let resolved = json!({"from": "running", "state": "resolved", "verdict": "false_positive",
        "note": "점검"});
    assert_eq!(ask("PATCH", "1", resolved).await.0, StatusCode::OK);
    // The note of the approval and of the step is only there.
    let changes = server.incident().await["changes"].clone();
    let changes: Vec<_> = changes.as_array().unwrap().iter().map(by).collect();
    let none = Value::Null;
    assert_eq!(
        changes,
        [
            (json!("rule"), none.clone(), none.clone()),
            named(none.clone()),
            (json!("playbook"), none.clone(), none.clone()),
            named(none.clone()),
            named(json!("점검")),
        ]
    );

    // A program has no name, and the sender cannot give one.
    let undecided = json!({"from": "resolved", "state": "resolved", "verdict": "undecided"});
    let mut other = undecided.clone();
    other["name"] = json!("b");
    assert_eq!(
        server.call("PATCH", "1", other).await.0,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(server.call("PATCH", "1", undecided).await.0, StatusCode::OK);
    let changes = server.incident().await["changes"].clone();
    assert_eq!(by(&changes[5]), (json!("program"), none.clone(), none));
}

#[tokio::test]
async fn a_step_without_an_answer_is_not_sent_again() {
    let server = Server::new(&[204]).await;
    server.failures(&["1", "2", "3"], 0);
    server.approve().await;
    // The server stops after the step was marked and before the answer.
    let taken = server.app.store.lock().unwrap().take_steps(START, free);
    assert_eq!(taken.unwrap().len(), 1);
    let incident = server.work(1, "unknown").await;
    assert_eq!(incident["runs"][0]["steps"][0]["reason"], "interrupted");
    assert_eq!(incident["runs"][0]["state"], "stopped");
    assert_eq!(incident["incident"]["state"], "waiting");
    assert!(server.requests().is_empty());

    // A person found that it was carried out.
    assert_eq!(server.decide(1, "unknown", "done").await, StatusCode::OK);
    server.work(2, "done").await;
    assert_eq!(server.requests().len(), 1);
}

#[tokio::test]
async fn a_person_takes_an_incident_back() {
    let server = Server::new(&[]).await;
    server.failures(&["1", "2", "3"], 0);
    server.approve().await;
    let back = json!({"from": "running", "state": "waiting"});
    assert_eq!(server.call("PATCH", "1", back).await.0, StatusCode::OK);
    let incident = server.incident().await;
    assert_eq!(incident["runs"][0]["state"], "stopped");
    assert_eq!(incident["plans"][0]["playbook"], "box-stop");
    assert!(server
        .app
        .store
        .lock()
        .unwrap()
        .take_steps(START, free)
        .unwrap()
        .is_empty());
    // Goes on where it was.
    assert_eq!(server.decide(1, "pending", "pending").await, StatusCode::OK);
    server.work(2, "done").await;
}

/// A run whose steps are over at a minute.
async fn watched(minute: i64) -> Server {
    let server = Server::new(&[]).await;
    server.failures(&["1", "2", "3"], 0);
    server.approve().await;
    server.work(2, "done").await;
    let done = serde_json::from_value(json!({"from": "pending", "state": "done"})).unwrap();
    let now = START + minute * MINUTE;
    let mut store = server.app.store.lock().unwrap();
    store
        .decide_step(1, 1, 3, done, &Actor::Person.into(), now)
        .unwrap();
    drop(store);
    server
}

/// The same server as it was at a copy of its database.
fn restored(server: Server, now: i64) -> Server {
    let path = |name: &str| server.dir.path().join(name);
    let copy = path("copy");
    Reader::open(&path("db")).unwrap().copy(&copy, now).unwrap();
    restore(&copy, &path("other"), now).unwrap();
    let mut store = Store::open(&path("other")).unwrap();
    let gap = store.settle_restored(now + MINUTE).unwrap().unwrap();
    assert_eq!((gap.backup_at, gap.restored_at), (now, now + MINUTE));
    assert_eq!(store.settle_restored(now + 2 * MINUTE).unwrap(), None);
    assert_eq!(store.restorations().unwrap(), [gap]);
    *server.app.store.lock().unwrap() = store;
    server
}

#[tokio::test]
async fn nothing_goes_on_by_itself_after_a_backup_was_restored() {
    let server = Server::new(&[204]).await;
    server.failures(&["1", "2", "3"], 0);
    server.approve().await;
    // The first step is done, the second one was sent, and no answer is known.
    {
        let mut store = server.app.store.lock().unwrap();
        assert_eq!(store.take_steps(START, free).unwrap().len(), 1);
        let done = webhook::Answer::Done;
        store.finish_step(1, 1, done, START).unwrap();
        assert_eq!(store.take_steps(START, free).unwrap().len(), 1);
    }
    let server = restored(server, START + MINUTE);
    let incident = server.incident().await;
    let run = &incident["runs"][0];
    assert_eq!(run["state"], "stopped");
    assert_eq!(run["steps"][1]["state"], "unknown");
    assert_eq!(incident["incident"]["state"], "waiting");
    let mut store = server.app.store.lock().unwrap();
    assert!(store.take_steps(i64::MAX, free).unwrap().is_empty());
}

#[tokio::test]
async fn a_watch_ends_when_a_backup_was_restored() {
    let server = restored(watched(0).await, START + 5 * MINUTE);
    server.evaluate(60);
    let later = START + 60 * MINUTE;
    let settled = server.app.store.lock().unwrap().settle_runs(later);
    settled.unwrap();
    let incident = server.incident().await;
    assert_eq!(incident["runs"][0]["state"], "stopped");
    assert_eq!(incident["incident"]["state"], "waiting");
    let changes = incident["changes"].as_array().unwrap();
    assert_eq!(changes.last().unwrap()["actor"], "restore");
}

#[tokio::test]
async fn an_automatic_playbook_leaves_the_incidents_of_a_restored_backup() {
    let server = Server::with(&[AUTOMATIC], &[]).await;
    server.failures(&["1", "2", "3"], 0);
    let server = restored(server, START + 3 * MINUTE);
    let automatic = server.app.current.get().playbooks.automatic();
    let mut store = server.app.store.lock().unwrap();
    store.set_automatic(&automatic, START + 4 * MINUTE).unwrap();
    drop(store);
    assert_eq!(server.automatic(5), 0);
    server.failures_of("web-02", &["4", "5", "6"], 6);
    assert_eq!(server.automatic(9), 1);
}

#[tokio::test]
async fn an_incident_that_stays_quiet_is_resolved() {
    let server = watched(10).await;
    for (minute, state) in [(39, "running"), (45, "resolved")] {
        server.evaluate(minute);
        server
            .app
            .store
            .lock()
            .unwrap()
            .settle_runs(START + minute * MINUTE)
            .unwrap();
        let incident = server.incident().await["incident"].clone();
        assert_eq!(incident["state"], state, "{minute}");
        assert_eq!(incident["verdict"] == "undecided", state == "resolved");
    }
    assert_eq!(server.incident().await["runs"][0]["state"], "finished");
}

#[tokio::test]
async fn an_incident_that_happens_again_waits_for_a_person() {
    // Longer after the last event than results are joined otherwise.
    let server = watched(100).await;
    server.failures(&["7", "8", "9"], 110);
    server
        .app
        .store
        .lock()
        .unwrap()
        .settle_runs(START + 112 * MINUTE)
        .unwrap();
    let incident = server.incident().await;
    assert_eq!(incident["incident"]["state"], "waiting");
    assert_eq!(incident["incident"]["event_count"], 6);
    assert_eq!(incident["runs"][0]["state"], "recurred");
    assert_eq!(server.requests().len(), 2);
    assert!(server.dir.path().exists());
}

#[test]
fn a_playbook_can_only_use_what_there_is() {
    let check = |text: &str, usable: bool| {
        let dir = tempfile::tempdir().unwrap();
        let connector = bundle(dir.path(), &[text]);
        pasu_server::playbook::Playbooks::new(&[(&connector, usable)], &[])
            .map(|(_, warnings)| warnings.join("\n"))
    };
    let refused = check(&PLAYBOOK.replace("box.lock", "box.open"), true).unwrap_err();
    assert!(refused.contains("playbooks/0.yaml: no connector has the action `box.open`"));
    let odd = check(PLAYBOOK, false).unwrap();
    assert!(odd.contains("no rule `box-burst`") && odd.contains("`box.lock` has no address"));
}

const AUTOMATIC: &str = "
name: box-auto
when: {rules: {any: [box-burst]}}
steps: [{run: box.lock}]
verify: {quiet_for: 30m}
automatic: {per_hour: 2}
";

impl Server {
    async fn of(&self, incident: i64) -> Value {
        let path = incident.to_string();
        self.call("GET", &path, Value::Null).await.1
    }

    fn permit(&self, playbooks: &[pasu_server::playbook::Automatic], minute: i64) {
        let mut store = self.app.store.lock().unwrap();
        store
            .set_automatic(playbooks, START + minute * MINUTE)
            .unwrap();
    }

    fn switch(&self, stopped: bool, minute: i64) {
        let mut store = self.app.store.lock().unwrap();
        let now = START + minute * MINUTE;
        let switch = store.set_switch(stopped, &Actor::Person.into(), now);
        assert_eq!(switch.unwrap().stopped, stopped);
    }
}

#[tokio::test]
async fn an_automatic_playbook_starts_once_and_not_too_often() {
    let server = Server::with(&[PLAYBOOK, AUTOMATIC], &[204]).await;
    server.failures(&["1", "2", "3"], 0);
    assert_eq!((server.automatic(3), server.automatic(3)), (1, 0));
    let one = server.work(1, "done").await;
    let run = &one["runs"][0];
    assert_eq!(
        (&run["playbook"], &run["automatic"]),
        (&json!("box-auto"), &json!(true))
    );
    assert_eq!(one["changes"][1]["actor"], "playbook");
    assert_eq!(one["held"], Value::Null);

    // The third within an hour waits for a person, also later.
    server.failures_of("web-02", &["11", "12", "13"], 4);
    server.failures_of("web-03", &["21", "22", "23"], 4);
    assert_eq!(server.automatic(7), 1);
    assert_eq!(server.automatic(62), 0);
    let three = server.of(3).await;
    assert_eq!(three["held"]["reason"], "limit");
    assert_eq!(three["incident"]["state"], "waiting");
    assert_eq!(three["plans"].as_array().unwrap().len(), 2);

    // An hour after the first there is room for another one.
    server.failures_of("web-04", &["31", "32", "33"], 61);
    assert_eq!(server.automatic(64), 1);
}

#[tokio::test]
async fn what_happened_before_or_was_touched_is_left_to_a_person() {
    let server = Server::with(&[AUTOMATIC], &[]).await;
    // Longer ago than an hour when the server gets to it.
    server.failures(&["1", "2", "3"], 0);
    assert_eq!(server.automatic(61), 0);

    server.failures_of("web-02", &["11", "12", "13"], 70);
    for (from, to) in [("waiting", "running"), ("running", "waiting")] {
        let body = json!({"from": from, "state": to});
        assert_eq!(server.call("PATCH", "2", body).await.0, StatusCode::OK);
    }
    assert_eq!(server.automatic(73), 0);

    // The file changed: a new permission, for what comes from now on.
    server.failures_of("web-03", &["21", "22", "23"], 80);
    let mut changed = server.app.current.get().playbooks.automatic();
    changed[0].version = "other".into();
    server.permit(&changed, 83);
    assert_eq!(server.automatic(84), 0);
    server.failures_of("web-04", &["31", "32", "33"], 85);
    assert_eq!(server.automatic(88), 1);
    assert_eq!(server.of(4).await["incident"]["state"], "running");
}

#[tokio::test]
async fn two_automatic_playbooks_are_a_choice_for_a_person() {
    let other = AUTOMATIC.replace("box-auto", "box-other");
    let server = Server::with(&[AUTOMATIC, &other], &[]).await;
    server.failures(&["1", "2", "3"], 0);
    assert_eq!(server.automatic(3), 0);
    let incident = server.incident().await;
    assert_eq!(incident["held"]["reason"], "several");
    assert_eq!(incident["plans"][0]["automatic"], 2);
}

#[tokio::test]
async fn the_switch_stops_all_automatic_playbooks() {
    let steps = "steps: [{run: box.lock}, {manual: 확인}]";
    let text = AUTOMATIC.replace("steps: [{run: box.lock}]", steps);
    let server = Server::with(&[&text], &[]).await;
    server.failures(&["1", "2", "3"], 0);
    assert_eq!(server.automatic(3), 1);
    server.switch(true, 4);
    let one = server.incident().await;
    assert_eq!(one["runs"][0]["state"], "stopped");
    assert_eq!(one["incident"]["state"], "waiting");
    let taken = server.app.store.lock().unwrap().take_steps(START * 2, free);
    assert!(taken.unwrap().is_empty());

    server.failures_of("web-02", &["11", "12", "13"], 5);
    assert_eq!(server.automatic(8), 0);
    // What was held back does not start when the switch is used again.
    server.switch(false, 9);
    assert_eq!(server.automatic(10), 0);
    assert_eq!(server.of(2).await["held"]["reason"], "stopped");
    server.failures_of("web-03", &["21", "22", "23"], 11);
    assert_eq!(server.automatic(14), 1);

    let call = |method: &'static str, token: &'static str, body: &'static str| {
        let request = Request::builder()
            .method(method)
            .uri("/v1/automation")
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .body(Body::from(body))
            .unwrap();
        router(Arc::clone(&server.app)).oneshot(request)
    };
    let stop = r#"{"stopped":true}"#;
    let refused = call("PATCH", "sender-token-sender-token-sender-token", stop);
    assert_eq!(refused.await.unwrap().status(), StatusCode::UNAUTHORIZED);
    let bad = call("PATCH", API, "{}").await.unwrap();
    assert_eq!(bad.status(), StatusCode::BAD_REQUEST);
    for request in [call("PATCH", API, stop), call("GET", API, "")] {
        let answer = request.await.unwrap();
        assert_eq!(answer.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(answer.into_body(), usize::MAX);
        let body: Value = serde_json::from_slice(&bytes.await.unwrap()).unwrap();
        assert_eq!(body["stopped"], true);
        assert_eq!(body["playbooks"], json!(["box-auto"]));
    }
}

const LOCKS: &str = "
name: box-locks
when: {rules: {any: [box-burst]}}
steps: [{run: box.lock}, {run: box.block}, {manual: 확인}, {run: box.lock}]
";

impl Server {
    /// Lets the server work until the last run of an incident has a state.
    async fn until(&self, incident: i64, state: &str) -> Value {
        self.while_working(incident, |run| run["state"] == state)
            .await
    }

    async fn until_step(&self, incident: i64, state: &str) -> Value {
        self.while_working(incident, |run| run["steps"][0]["state"] == state)
            .await
    }

    async fn while_working(&self, incident: i64, over: impl Fn(&Value) -> bool) -> Value {
        let (stop, stopped) = watch::channel(false);
        let wake = Arc::clone(&self.app.respond);
        let working = tokio::spawn(respond::run(Arc::clone(&self.responder), wake, stopped));
        let mut one = Value::Null;
        for _ in 0..200 {
            one = self.of(incident).await;
            if one["runs"].as_array().unwrap().last().is_some_and(&over) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        stop.send(true).unwrap();
        working.await.unwrap();
        assert!(
            one["runs"].as_array().unwrap().last().is_some_and(&over),
            "{one}"
        );
        one
    }

    async fn undo(&self, incident: i64) -> (StatusCode, Value) {
        let undo = self.of(incident).await["undos"][0].clone();
        let body = json!({"undoes": undo["run"], "plan": undo["id"]});
        self.call("POST", &format!("{incident}/runs"), body).await
    }
}

#[tokio::test]
async fn what_a_run_did_is_taken_back_after_the_incident_is_resolved() {
    let server = Server::with(&[LOCKS], &[]).await;
    server.failures(&["1", "2", "3"], 0);
    let plan = server.incident().await["plans"][0]["id"].clone();
    let body = json!({"playbook": "box-locks", "plan": plan});
    server.call("POST", "1/runs", body).await;
    let one = server.work(2, "done").await;
    // Not while it is at work.
    assert_eq!(one["undos"], json!([]));
    server.decide(3, "pending", "done").await;
    let one = server.work(4, "done").await;
    assert_eq!(one["incident"]["state"], "resolved");

    let undo = &one["undos"][0];
    let steps = undo["steps"].as_array().unwrap();
    let numbers: Vec<_> = steps.iter().map(|step| &step["step"]).collect();
    assert_eq!(numbers, [&json!(4), &json!(1)]);
    assert_eq!(steps[0]["action"], "box.unlock");
    assert_eq!(undo["kept"][0]["action"], "box.block");
    let old = json!({"undoes": 1, "plan": "0"});
    let (status, _) = server.call("POST", "1/runs", old).await;
    assert_eq!(status, StatusCode::CONFLICT);
    let both = json!({"undoes": 1, "playbook": "box-locks", "plan": undo["id"]});
    let (status, _) = server.call("POST", "1/runs", both).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // The first answer is a refusal: a person sends it again.
    server.receiver.lock().unwrap().answers = [500].into();
    let (status, run) = server.undo(1).await;
    assert_eq!((status, &run["undoes"]), (StatusCode::CREATED, &json!(1)));
    let wait = |state: &'static str| server.until(1, state);
    let one = wait("stopped").await;
    assert_eq!(one["incident"]["state"], "resolved");
    assert_eq!(one["undos"], json!([]));
    let again = json!({"from": "failed", "state": "pending"});
    let (status, _) = server.call("PATCH", "1/runs/2/steps/1", again).await;
    assert_eq!(status, StatusCode::OK);
    let one = wait("finished").await;
    assert_eq!(one["incident"]["state"], "resolved");
    assert_eq!(one["incident"]["run"]["undo"], true);
    assert_eq!((&one["undos"], &one["plans"]), (&json!([]), &json!([])));
    assert_eq!(one["changes"].as_array().unwrap().len(), 3);

    let requests = server.requests();
    assert_eq!(requests.len(), 6);
    let id = |at: usize| requests[at].0["webhook-id"].to_str().unwrap().to_owned();
    for (sent, undone) in [(4, 2), (5, 0)] {
        assert_eq!(requests[sent].1["type"], "box.unlock");
        assert_eq!(requests[sent].1["data"]["undoes"], id(undone));
    }
}

#[tokio::test]
async fn an_undo_names_the_others_and_leaves_the_incident_as_it_is() {
    let text = LOCKS.replace(
        "steps: [{run: box.lock}, {run: box.block}",
        "steps: [{run: box.lock}",
    );
    let server = Server::with(&[&text], &[]).await;
    server.failures(&["1", "2", "3"], 0);
    server.failures_of("web-02", &["11", "12", "13"], 0);
    for number in ["1", "2"] {
        let plan = server.of(number.parse().unwrap()).await["plans"][0]["id"].clone();
        let body = json!({"playbook": "box-locks", "plan": plan});
        server.call("POST", &format!("{number}/runs"), body).await;
    }
    server.work(1, "done").await;
    server.until_step(2, "done").await;
    let back = json!({"from": "running", "state": "waiting"});
    server.call("PATCH", "1", back).await;
    let one = server.incident().await;
    assert_eq!(one["undos"][0]["steps"][0]["also"], json!([2]));
    assert_eq!(server.undo(1).await.0, StatusCode::CREATED);
    // Nothing else starts now, and a change of the incident does not stop it.
    let one = server.incident().await;
    assert_eq!((&one["plans"], &one["undos"]), (&json!([]), &json!([])));
    let on = json!({"from": "waiting", "state": "running"});
    server.call("PATCH", "1", on).await;
    let one = server.until(1, "finished").await;
    assert_eq!(one["incident"]["state"], "running");
    // The run that was taken back cannot go on.
    assert_eq!(
        server.decide(2, "pending", "pending").await,
        StatusCode::CONFLICT
    );
    // Taken back here, so it is no longer named there.
    let back = json!({"from": "running", "state": "waiting"});
    server.call("PATCH", "2", back).await;
    let two = server.of(2).await;
    assert_eq!(two["undos"][0]["steps"][0]["also"], json!([]));
}

#[test]
fn an_undo_is_an_action_with_the_same_target() {
    for (undo, usable) in [
        ("open", true),
        ("shut", false),
        ("wide", false),
        ("gone", false),
    ] {
        let text = format!(
            "name: box\nversion: '1'\ngroup: external\nrecords: one\nevent_id: /id
actions: {{shut: {{target: user, undo: {undo}}}, open: {{target: user}}, wide: {{target: host}}}}\n"
        );
        let dir = tempfile::tempdir().unwrap();
        bundle(dir.path(), &[]);
        std::fs::write(dir.path().join("box/connector.yaml"), text).unwrap();
        let loaded = Connector::load(&dir.path().join("box"));
        assert_eq!(loaded.is_ok(), usable, "{undo}");
    }
}

#[tokio::test]
async fn a_person_is_needed_for_an_approval_and_for_a_step_that_failed() {
    let need = |kind, key: &str| vec![(kind, key.to_owned())];
    let server = Server::new(&[204, 400, 204]).await;
    server.failures(&["1", "2", "3"], 0);
    assert_eq!(server.needs(), need(Kind::Approval, "incident/1/0"));
    server.approve().await;
    assert_eq!(server.needs(), []);
    server.work(2, "failed").await;
    assert_eq!(server.needs(), need(Kind::Step, "step/1/2"));
    assert_eq!(server.decide(2, "failed", "pending").await, StatusCode::OK);
    assert_eq!(server.needs(), []);
    server.work(2, "done").await;
    // The next step is for the person who started it.
    assert_eq!(server.needs(), []);
}

#[tokio::test]
async fn an_incident_that_happens_again_is_another_need() {
    let server = watched(100).await;
    assert_eq!(server.needs(), []);
    server.failures(&["7", "8", "9"], 110);
    let mut store = server.app.store.lock().unwrap();
    store.settle_runs(START + 112 * MINUTE).unwrap();
    drop(store);
    let again = (Kind::Approval, "incident/1/1".to_owned());
    assert_eq!(server.needs(), [again]);
}

#[tokio::test]
async fn an_automatic_playbook_needs_a_person_only_for_a_manual_step() {
    let steps = "steps: [{run: box.lock}, {manual: 확인}]";
    let text = AUTOMATIC.replace("steps: [{run: box.lock}]", steps);
    let server = Server::with(&[&text], &[204]).await;
    server.failures(&["1", "2", "3"], 0);
    assert_eq!(server.automatic(1), 1);
    assert_eq!(server.needs(), []);
    server.work(1, "done").await;
    assert_eq!(server.needs(), [(Kind::Step, "step/1/2".to_owned())]);
}

#[test]
fn a_playbook_without_an_address_waits_for_no_approval() {
    let dir = tempfile::tempdir().unwrap();
    let connector = bundle(dir.path(), &[PLAYBOOK]);
    let rules = ["box-burst".to_owned()];
    let fits = |usable| {
        let (playbooks, _) =
            pasu_server::playbook::Playbooks::new(&[(&connector, usable)], &[]).unwrap();
        playbooks.can_start(&rules, &std::collections::BTreeSet::new())
    };
    assert!(fits(true));
    assert!(!fits(false));
}

const LOCK: &str = "
name: box-lock
when: {rules: {any: [box-burst]}}
steps: [{run: box.lock}]
";
const SHUT: &str = "
name: box-shut
when: {rules: {any: [box-burst]}}
steps: [{run: gate.shut}]
";
const SECOND: i64 = 1000;

impl Server {
    /// Incidents from 1 on, each with the same playbook approved.
    async fn approved(&self, count: i64, playbook: &str) {
        for number in 1..=count {
            let ids: Vec<_> = (0..3).map(|at| (number * 3 + at).to_string()).collect();
            let ids: Vec<_> = ids.iter().map(String::as_str).collect();
            self.failures_of(&format!("web-{number}"), &ids, 0);
        }
        for number in 1..=count {
            self.start(number, playbook).await;
        }
    }

    async fn start(&self, number: i64, playbook: &str) {
        let plans = self.of(number).await["plans"].clone();
        let mut plans = plans.as_array().unwrap().iter();
        let plan = plans.find(|one| one["playbook"] == playbook).unwrap();
        let body = json!({"playbook": playbook, "plan": plan["id"]});
        let path = format!("{number}/runs");
        assert!(self.call("POST", &path, body).await.0.is_success());
    }

    /// Lets the server work from one second to another, and says what it sent
    /// when.
    async fn pass(&self, seconds: std::ops::Range<i64>) -> Vec<(i64, Order)> {
        let mut sent = Vec::new();
        for second in seconds {
            let now = START + second * SECOND;
            for order in self.responder.take(now).await.unwrap() {
                let answer = self.responder.send(&order, now).await;
                self.responder.finish(&order, answer, now).await;
                sent.push((second, order));
            }
        }
        sent
    }

    fn metrics(&self) -> String {
        let (bus, setup) = (&self.app.bus, self.app.current.get());
        let connectors = setup.sources.keys().map(String::as_str);
        bus.metrics().text(connectors, None, bus.space().room(), 0)
    }

    async fn step_of(&self, number: i64) -> Value {
        self.of(number).await["runs"][0]["steps"][0].clone()
    }

    /// Why no steps go to `box`, as the first screen has it.
    async fn held(&self) -> Value {
        let request = Request::builder()
            .uri("/v1/overview")
            .header(header::AUTHORIZATION, format!("Bearer {API}"))
            .body(Body::empty())
            .unwrap();
        let response = router(Arc::clone(&self.app)).oneshot(request).await;
        let bytes = axum::body::to_bytes(response.unwrap().into_body(), usize::MAX);
        let all: Value = serde_json::from_slice(&bytes.await.unwrap()).unwrap();
        let mut all = all["connectors"].as_array().unwrap().iter();
        all.find(|one| one["name"] == "box").unwrap()["held"].clone()
    }
}

/// An address of this host where nobody listens.
fn away() -> SocketAddr {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.local_addr().unwrap()
}

#[tokio::test]
async fn every_step_is_carried_out_once_when_a_connector_was_away_for_five_minutes() {
    let address = away();
    let server = Server::at(Some(address), &[LOCK], &[]).await;
    server.approved(12, "box-lock").await;
    let tries = server.pass(0..300).await;
    // A few that find it out, and then one from time to time.
    assert!((6..=14).contains(&tries.len()), "{}", tries.len());
    let held = server.held().await;
    assert_eq!(held["reason"], "unreachable");
    assert_eq!(held["since"], START);
    for number in 1..=12 {
        let step = server.step_of(number).await;
        assert_eq!(step["state"], "pending");
        assert_eq!(step["reason"], "unreachable");
        assert!(step["next_at"].as_i64().unwrap() >= held["next_at"].as_i64().unwrap());
        // Counts from the first time that it could be sent.
        let wait = step["give_up_at"].as_i64().unwrap() - START - 15 * MINUTE;
        assert!((0..=2 * SECOND).contains(&wait), "{wait}");
    }

    listen(
        tokio::net::TcpListener::bind(address).await.unwrap(),
        &server.receiver,
    );
    let later = server.pass(300..480).await;
    assert_eq!(server.held().await, Value::Null);
    let text = server.metrics();
    let sent = tries.len() + later.len();
    for series in [
        format!("attempts_total{{connector=\"box\"}} {sent}"),
        "steps_total{connector=\"box\",result=\"done\"} 12".to_owned(),
        "steps_total{connector=\"box\",result=\"failed\"} 0".to_owned(),
    ] {
        assert!(text.contains(&series), "{series}\n{text}");
    }
    for number in 1..=12 {
        let step = server.step_of(number).await;
        assert_eq!(step["state"], "done", "{number}");
        assert_eq!(step["next_at"], Value::Null);
    }
    let requests = server.requests();
    let ids: BTreeSet<_> = requests
        .iter()
        .map(|(headers, _)| headers["webhook-id"].to_str().unwrap())
        .collect();
    assert_eq!((requests.len(), ids.len()), (12, 12));
}

#[tokio::test]
async fn a_connector_that_is_away_does_not_hold_back_another() {
    let server = Server::at(Some(away()), &[LOCK, SHUT], &[]).await;
    server.approved(20, "box-lock").await;
    server.pass(0..30).await;
    for number in 21..=24 {
        let ids = [0, 1, 2].map(|at| (number * 3 + at).to_string());
        let ids = [0, 1, 2].map(|at| ids[at].as_str());
        server.failures_of(&format!("web-{number}"), &ids, 0);
        server.start(number, "box-shut").await;
    }
    let sent = server.pass(30..31).await;
    let other = sent.iter().filter(|(_, order)| order.connector() == "gate");
    assert_eq!(other.count(), 4);
    for number in 21..=24 {
        assert_eq!(server.step_of(number).await["state"], "done");
    }
    assert_eq!(server.step_of(1).await["state"], "pending");
}

#[tokio::test]
async fn steps_that_fail_together_come_back_at_different_times() {
    let server = Server::with(&[LOCK], &[]).await;
    server.approved(40, "box-lock").await;
    {
        let mut store = server.app.store.lock().unwrap();
        let orders = store.take_steps(START, free).unwrap();
        assert_eq!(orders.len(), 40);
        let busy = webhook::Answer::Later(webhook::Reason::Status(503), None);
        for order in orders {
            store
                .finish_step(order.run, order.step, busy, START)
                .unwrap();
        }
    }
    let mut times = BTreeMap::new();
    for number in 1..=40 {
        let at = server.step_of(number).await["next_at"].as_i64().unwrap() - START;
        assert!((SECOND..3 * SECOND).contains(&at), "{at}");
        *times.entry(at / 100).or_insert(0) += 1;
    }
    // In none of the tenths of a second many of them.
    assert!(times.len() >= 10, "{times:?}");
    assert!(times.values().all(|count| *count <= 10), "{times:?}");
}

#[tokio::test]
async fn a_step_fails_after_the_time_of_its_connector_and_a_person_sends_it_again() {
    let address = away();
    let server = Server::at(Some(address), &[LOCK], &[]).await;
    server.approved(6, "box-lock").await;
    server.pass(0..899).await;
    for number in 1..=6 {
        assert_eq!(server.step_of(number).await["state"], "pending");
    }
    server.pass(899..961).await;
    for number in 1..=6 {
        let step = server.step_of(number).await;
        assert_eq!(
            (&step["state"], &step["reason"]),
            (&json!("failed"), &json!("unreachable"))
        );
        let incident = server.of(number).await;
        assert_eq!(incident["runs"][0]["state"], "stopped");
        assert_eq!(incident["incident"]["state"], "waiting");
    }
    // No step is left that would show that it is back.
    assert_eq!(server.held().await, Value::Null);

    listen(
        tokio::net::TcpListener::bind(address).await.unwrap(),
        &server.receiver,
    );
    assert_eq!(server.decide(1, "failed", "pending").await, StatusCode::OK);
    server.pass(3600..3602).await;
    assert_eq!(server.step_of(1).await["state"], "done");
    assert_eq!(server.step_of(2).await["state"], "failed");
}

#[tokio::test]
async fn steps_without_an_answer_are_left_to_a_person_and_hold_the_others() {
    let server = Server::with(&[LOCK], &[504; 4]).await;
    server.approved(7, "box-lock").await;
    assert_eq!(server.pass(0..5).await.len(), 4);
    assert_eq!(server.held().await["reason"], "status_504");
    for number in 5..=7 {
        let step = server.step_of(number).await;
        assert_eq!(
            (&step["state"], &step["reason"]),
            (&json!("pending"), &json!("not_sent"))
        );
    }
    server.pass(5..1200).await;
    for number in 1..=7 {
        let expected = if number <= 4 { "unknown" } else { "done" };
        assert_eq!(server.step_of(number).await["state"], expected);
    }
    assert_eq!(server.requests().len(), 7);
}

#[tokio::test]
async fn a_connector_says_when_it_takes_steps_again() {
    let server = Server::with(&[LOCK], &[503]).await;
    server.receiver.lock().unwrap().retry_after = Some("120");
    server.approved(1, "box-lock").await;
    let sent: Vec<_> = server.pass(0..130).await;
    let seconds: Vec<_> = sent.iter().map(|(second, _)| *second).collect();
    assert_eq!(seconds, [0, 120]);
    assert_eq!(server.step_of(1).await["state"], "done");
}
