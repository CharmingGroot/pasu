//! What needs a person is told once, outside, and without what it is about.

use std::collections::VecDeque;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::routing::post;
use axum::Router;
use pasu_server::alert::{Alert, Alerter, Kind};
use pasu_server::backup::{self, Plan};
use pasu_server::event::{Millis, Raw, Severity};
use pasu_server::health::{Health, Outside, Work};
use pasu_server::ingest::Source;
use pasu_server::normalize::Connector;
use pasu_server::retain::{Disk, Room, Space};
use pasu_server::setup::{Current, Setup};
use pasu_server::store::{Page, Size, Store};
use pasu_server::token::Token;
use pasu_server::webhook::{self, Endpoint};
use serde_json::{json, Value};
use tokio::sync::watch;

const SECRET: &str = "whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw";
const SECOND: Millis = 1000;
const MINUTE: Millis = 60 * SECOND;
const START: Millis = 1_790_000_000_000;

#[derive(Default)]
struct Receiver {
    /// The id and the body of each request.
    requests: Vec<(String, String)>,
    answers: VecDeque<u16>,
}

type Shared = Arc<Mutex<Receiver>>;

async fn receive(State(all): State<Shared>, headers: HeaderMap, body: String) -> StatusCode {
    let mut all = all.lock().unwrap();
    let id = headers["webhook-id"].to_str().unwrap().to_owned();
    assert!(headers.contains_key("webhook-signature"));
    all.requests.push((id, body));
    StatusCode::from_u16(all.answers.pop_front().unwrap_or(204)).unwrap()
}

struct Server {
    alerter: Arc<Alerter>,
    receiver: Shared,
    url: String,
    database: PathBuf,
    dir: Option<tempfile::TempDir>,
}

impl Server {
    async fn new() -> Self {
        let receiver = Shared::default();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/alerts", listener.local_addr().unwrap());
        let routes = Router::new()
            .route("/alerts", post(receive))
            .with_state(Arc::clone(&receiver));
        tokio::spawn(async move { axum::serve(listener, routes).await });
        let dir = tempfile::tempdir().unwrap();
        let database = dir.path().join("db");
        Self {
            alerter: Self::alerter(&database, &url, START),
            receiver,
            url,
            database,
            dir: Some(dir),
        }
    }

    fn alerter(database: &Path, url: &str, started_at: Millis) -> Arc<Alerter> {
        let bundle = Path::new(env!("CARGO_MANIFEST_DIR")).join("connectors/generic-alert");
        let source = Source {
            connector: Arc::new(Connector::load(&bundle).unwrap()),
            token: Token::new("sender-token-sender-token-sender-token").unwrap(),
            silent_after: Some(40 * MINUTE),
            actions: None,
            added: false,
        };
        let setup = Setup::new([("generic-alert".to_owned(), source)].into(), 60);
        Arc::new(Alerter {
            store: Arc::new(Mutex::new(Store::open(database).unwrap())),
            current: Arc::new(Current::new(setup.ok().unwrap())),
            space: Arc::new(Space::default()),
            health: Arc::new(Health::default()),
            backups: Arc::default(),
            endpoint: Some(Endpoint::new(url, SECRET).unwrap()),
            client: webhook::client().unwrap(),
            started_at,
        })
    }

    /// Stops the server and starts it on the same database.
    fn restart(self, at: Millis) -> Self {
        let Self {
            alerter,
            receiver,
            url,
            database,
            dir,
        } = self;
        drop(alerter);
        Self {
            alerter: Self::alerter(&database, &url, at),
            receiver,
            url,
            database,
            dir,
        }
    }

    fn change(&self, sql: &str) {
        let mut db = sqlite::open(&self.database).unwrap();
        db.set_busy_timeout(5_000).unwrap();
        db.execute(sql).unwrap();
    }

    fn incident(&self, severity: &str) {
        self.change(&format!(
            "INSERT INTO incident(entity,severity,state,state_since,first_at,last_at,opened_at)
             VALUES('user:deploy','{severity}','waiting',{START},1,1,{START})"
        ));
    }

    fn receives(&self, id: &str, at: Millis) {
        let raw = Raw {
            id: id.into(),
            connector: "generic-alert".into(),
            received_at: at,
            body: id.into(),
        };
        self.alerter.store.lock().unwrap().append(&[raw]).unwrap();
    }

    async fn step(&self, at: Millis) {
        self.alerter.step(at).await.unwrap();
    }

    fn alerts(&self) -> Vec<Alert> {
        let store = self.alerter.store.lock().unwrap();
        store.alerts(Page::After(0, 99)).unwrap()
    }

    fn requests(&self) -> Vec<(String, String)> {
        self.receiver.lock().unwrap().requests.clone()
    }

    fn answers(&self, codes: &[u16]) {
        self.receiver.lock().unwrap().answers = codes.iter().copied().collect();
    }
}

fn data(request: &(String, String)) -> Value {
    serde_json::from_str::<Value>(&request.1).unwrap()["data"].take()
}

#[tokio::test(flavor = "multi_thread")]
async fn an_incident_that_goes_on_is_one_alert_also_after_a_restart() {
    let server = Server::new().await;
    server.receives("a", START);
    server.incident("high");
    server.incident("medium");
    server.step(START + 5 * SECOND).await;
    assert_eq!(server.alerts(), [], "a playbook could start by itself");

    server.step(START + 10 * SECOND).await;
    for minute in 1..5 {
        server.change(&format!("UPDATE incident SET last_at={minute}"));
        server.step(START + minute * MINUTE).await;
    }
    server.change("UPDATE incident SET severity='critical' WHERE number=1");
    let server = server.restart(START + 5 * MINUTE);
    server.step(START + 6 * MINUTE).await;

    let alerts = server.alerts();
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].kind, Kind::Incident);
    assert_eq!(alerts[0].severity, Severity::Critical);
    assert_eq!(alerts[0].sent_at, Some(START + 10 * SECOND));
    let requests = server.requests();
    assert_eq!(requests.len(), 1);
    let expected = json!({"count": 1, "alerts": [{"number": 1, "kind": "incident",
        "severity": "high", "incident": 1, "opened_at": START + 10 * SECOND}]});
    assert_eq!(data(&requests[0]), expected);

    server.change("UPDATE incident SET state='resolved'");
    server.step(START + 7 * MINUTE).await;
    assert_eq!(server.alerts()[0].resolved_at, Some(START + 7 * MINUTE));
    assert_eq!(server.requests().len(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_backup_that_fails_is_one_alert_until_one_is_made() {
    let server = Server::new().await;
    let directory = server.database.with_file_name("backups");
    // No directory can be there.
    std::fs::write(&directory, "").unwrap();
    let plan = Plan {
        database: server.database.clone(),
        directory: directory.clone(),
        every: 60 * MINUTE,
        keep: 2,
    };
    let backups = Arc::clone(&server.alerter.backups);
    for (works, state) in [(false, None), (true, Some(START + MINUTE))] {
        if works {
            std::fs::remove_file(&directory).unwrap();
        }
        let (stop, stopped) = watch::channel(false);
        let run = tokio::spawn(backup::run(plan.clone(), Arc::clone(&backups), stopped));
        let is_done = || {
            let status = backups.status();
            status.is_some_and(|one| one.failure.is_some() || one.count > 0)
        };
        while !is_done() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        stop.send(true).unwrap();
        run.await.unwrap();
        server.step(START + i64::from(works) * MINUTE).await;
        let alerts = server.alerts();
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].kind, Kind::Backup);
        assert_eq!(alerts[0].subject.as_deref(), Some("failed"));
        assert_eq!(alerts[0].resolved_at, state);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_connector_that_comes_and_goes_is_one_alert_for_a_while() {
    let server = Server::new().await;
    let mut at = START;
    server.receives("0", at);
    for round in 1..4 {
        at += 41 * MINUTE;
        server.step(at).await;
        assert_eq!(server.alerts().len(), 1);
        assert_eq!(server.alerts()[0].resolved_at, None, "round {round}");
        // It sends once, as of some time ago, and is silent again soon.
        server.receives(&round.to_string(), at - 25 * MINUTE);
        server.step(at + MINUTE).await;
        assert!(server.alerts()[0].resolved_at.is_some());
        at -= 25 * MINUTE;
    }
    assert_eq!(server.requests().len(), 1);
    let one = server.alerts().remove(0);
    assert_eq!(one.kind, Kind::Connector);
    assert_eq!(one.subject.as_deref(), Some("generic-alert"));
    assert!(!server.requests()[0].1.contains("generic-alert"));

    // Much later, it is another one.
    server.receives("last", at + 30 * MINUTE);
    server.step(at + 80 * MINUTE).await;
    assert_eq!(server.alerts().len(), 2);
    assert_eq!(server.requests().len(), 2);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_restart_is_no_sign_of_a_connector() {
    let server = Server::new().await;
    server.step(START + 41 * MINUTE).await;
    let server = server.restart(START + 42 * MINUTE);
    for minute in [43, 60, 90, 200] {
        server.step(START + minute * MINUTE).await;
        assert_eq!(server.alerts().len(), 1);
        assert_eq!(server.alerts()[0].resolved_at, None);
    }
    assert_eq!(server.requests().len(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn an_address_that_comes_back_gets_what_waited() {
    let server = Server::new().await;
    server.receives("a", START + 20 * MINUTE);
    server.answers(&[500, 503, 404]);
    server.incident("high");
    let mut at = START + 10 * SECOND;
    server.step(at).await;
    assert_eq!(server.alerts()[0].sent_at, None);
    assert_eq!(server.alerts()[0].error.as_deref(), Some("status_500"));
    let signal = server.alerter.health.signal(Outside::Alerts).unwrap();
    assert_eq!(signal.error.as_deref(), Some("status_500"));
    server.step(at + SECOND).await;
    assert_eq!(server.requests().len(), 1, "too early");

    // Two more, one of which is over before its turn.
    server.incident("critical");
    server.incident("high");
    let server = server.restart(at);
    at += 10 * SECOND;
    server.step(at).await;
    server.change("UPDATE incident SET state='resolved' WHERE number=3");
    at += 30 * SECOND;
    server.step(at).await;
    at += 60 * SECOND;
    server.step(at).await;
    let requests = server.requests();
    assert_eq!(requests.len(), 4);
    assert!(requests.iter().all(|one| *one == requests[0]));
    assert_eq!(server.alerts()[0].sent_at, Some(at));
    assert_eq!(server.alerts()[0].error, None);

    server.step(at + 5 * SECOND).await;
    let requests = server.requests();
    assert_eq!(requests.len(), 5);
    assert_ne!(requests[4].0, requests[0].0);
    assert_eq!(data(&requests[4])["count"], 1);
    assert_eq!(data(&requests[4])["alerts"][0]["incident"], 2);
}

#[tokio::test(flavor = "multi_thread")]
async fn many_at_once_are_one_message() {
    let server = Server::new().await;
    server.receives("a", START);
    for _ in 0..30 {
        server.incident("high");
    }
    server.incident("critical");
    server.step(START + 10 * SECOND).await;
    server.incident("high");
    server.incident("high");
    server.step(START + 15 * SECOND).await;
    server.step(START + 69 * SECOND).await;
    let first = server.requests();
    assert_eq!(first.len(), 1);
    assert_eq!(data(&first[0])["count"], 31);
    assert_eq!(data(&first[0])["alerts"].as_array().unwrap().len(), 20);
    assert_eq!(data(&first[0])["alerts"][0]["severity"], "critical");
    server.step(START + 70 * SECOND).await;
    assert_eq!(data(&server.requests()[1])["count"], 2);
    assert!(server.alerts().iter().all(|one| one.sent_at.is_some()));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_disk_with_little_room_is_an_alert_for_each_level() {
    const GIB: u64 = 1024 * 1024 * 1024;
    let server = Server::new().await;
    server.receives("a", START);
    let room = |free| {
        let total = 500 * GIB;
        let room = Room::new(Some(Disk { free, total }), Size::default());
        server.alerter.space.set(room);
    };
    for (at, free) in [(1, 50), (2, 9), (3, 0), (4, 9), (5, 50)] {
        room(free * GIB);
        server.step(START + at * MINUTE).await;
    }
    let found: Vec<_> = server
        .alerts()
        .into_iter()
        .map(|one| (one.subject.unwrap(), one.severity, one.resolved_at))
        .collect();
    let over = |at| Some(START + at * MINUTE);
    assert_eq!(
        found,
        [
            ("low".to_owned(), Severity::Medium, over(5)),
            ("refusing".to_owned(), Severity::Critical, over(4)),
        ]
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn work_that_stops_is_told_also_when_incidents_cannot_be_read() {
    let mut server = Server::new().await;
    server.receives("a", START);
    server.incident("high");
    server.step(START + MINUTE).await;
    let mut own = Arc::try_unwrap(server.alerter).ok().unwrap();
    own.health = Arc::new(Health::new(Duration::ZERO));
    for work in [Work::Normalization, Work::Correlation, Work::Retention] {
        own.health.done(work, Duration::from_secs(3600));
    }
    own.health.done(Work::Alerts, Duration::from_secs(3600));
    server.alerter = Arc::new(own);
    server.change("ALTER TABLE run_step RENAME TO gone");

    let failed = server.alerter.step(START + 3 * MINUTE).await;
    assert!(failed.unwrap_err().contains("run_step"));
    let alerts = server.alerts();
    assert_eq!(alerts[0].resolved_at, None, "nobody knows");
    assert_eq!(alerts[1].kind, Kind::Work);
    assert_eq!(alerts[1].subject.as_deref(), Some("playbooks"));
    assert_eq!(server.requests().len(), 2);
}

#[tokio::test(flavor = "multi_thread")]
async fn without_an_address_alerts_are_kept_until_there_is_one() {
    let server = Server::new().await;
    server.receives("a", START);
    server.incident("high");
    let Server {
        alerter,
        receiver,
        url,
        database,
        dir,
    } = server;
    let mut own = Arc::try_unwrap(alerter).ok().unwrap();
    own.endpoint = None;
    let mut server = Server {
        alerter: Arc::new(own),
        receiver,
        url,
        database,
        dir,
    };
    server.step(START + MINUTE).await;
    assert_eq!(server.alerts().len(), 1);
    assert_eq!(server.alerter.health.signal(Outside::Alerts), None);
    server = server.restart(START + MINUTE);
    server.step(START + 2 * MINUTE).await;
    assert_eq!(server.requests().len(), 1);
}
