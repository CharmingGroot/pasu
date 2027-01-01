//! Work that stops is noticed, and only that work.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::body::{to_bytes, Body};
use axum::http::{header, Request, StatusCode};
use pasu_server::account::Gate;
use pasu_server::alert::{self, Alerter};
use pasu_server::api::{router, App};
use pasu_server::bus::Bus;
use pasu_server::event::Raw;
use pasu_server::health::{self, Health, Heartbeat, Outside, Work};
use pasu_server::ingest::Source;
use pasu_server::normalize::Connector;
use pasu_server::respond::{self, Responder};
use pasu_server::retain::{self, Retention, DAY};
use pasu_server::setup::{Current, Setup};
use pasu_server::store::Store;
use pasu_server::token::Token;
use pasu_server::{correlate, log, webhook, worker};
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::{watch, Notify};
use tokio::task::JoinHandle;
use tower::ServiceExt;

const API: &str = "api-token-api-token-api-token-api-token";
const LIMIT: Duration = Duration::from_millis(1500);

struct Server {
    app: Arc<App>,
    database: PathBuf,
    stop: watch::Sender<bool>,
    work: Vec<JoinHandle<()>>,
    _dir: tempfile::TempDir,
}

fn raw(id: &str) -> Raw {
    Raw {
        id: id.into(),
        connector: "generic-alert".into(),
        received_at: log::now(),
        body: json!({"id": id, "message": "Failed login", "host": "web-01"}).to_string(),
    }
}

impl Server {
    /// Breaks something in the database before the work starts.
    fn start(fault: &str) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let database = dir.path().join("db");
        let mut store = Store::open(&database).unwrap();
        store.save_findings(&[], 1, 0, 1).unwrap();
        let store = Arc::new(Mutex::new(store));
        let bundle = Path::new(env!("CARGO_MANIFEST_DIR")).join("connectors/generic-alert");
        let source = Source {
            connector: Arc::new(Connector::load(&bundle).unwrap()),
            token: Token::new("sender-token-sender-token-sender-token").unwrap(),
            silent_after: None,
            actions: None,
            added: false,
        };
        let setup = Setup::new([("generic-alert".to_owned(), source)].into(), 60);
        let current = Arc::new(Current::new(setup.ok().unwrap()));
        let app = Arc::new(App {
            bus: Bus::new(Arc::clone(&store), 1000),
            store,
            current,
            respond: Arc::default(),
            correlate: Arc::default(),
            token: Token::new(API).unwrap(),
            gate: Gate::default(),
            health: Arc::new(Health::new(LIMIT)),
            lines: Arc::default(),
            backups: Arc::default(),
            started_at: log::now(),
        });
        let (stop, _) = watch::channel(false);
        let mut server = Self {
            app,
            database,
            stop,
            work: Vec::new(),
            _dir: dir,
        };
        server.change(fault);
        server.work();
        server
    }

    fn change(&self, sql: &str) {
        let mut db = sqlite::open(&self.database).unwrap();
        db.set_busy_timeout(5_000).unwrap();
        db.execute(sql).unwrap();
    }

    fn work(&mut self) {
        let app = &self.app;
        let (current, store) = (|| Arc::clone(&app.current), || Arc::clone(&app.store));
        let (health, stop) = (|| Arc::clone(&app.health), || self.stop.subscribe());
        let normalized = Arc::new(Notify::new());
        let retention = Retention::new(store(), Arc::clone(app.bus.space()), 90 * DAY);
        let responder = Responder {
            store: store(),
            current: current(),
            client: webhook::client().unwrap(),
            health: health(),
            lines: Arc::clone(&app.lines),
        };
        let alerter = Alerter {
            store: store(),
            current: current(),
            space: Arc::clone(app.bus.space()),
            health: health(),
            backups: Arc::default(),
            endpoint: None,
            client: webhook::client().unwrap(),
            started_at: app.started_at,
        };
        self.work = vec![
            tokio::spawn(alert::run(Arc::new(alerter), stop())),
            tokio::spawn(worker::normalize(
                app.bus.clone(),
                current(),
                Arc::clone(&normalized),
                health(),
                stop(),
            )),
            tokio::spawn(correlate::run(
                current(),
                store(),
                normalized,
                health(),
                stop(),
            )),
            tokio::spawn(respond::run(
                Arc::new(responder),
                Arc::clone(&app.respond),
                stop(),
            )),
            tokio::spawn(retain::run(
                retention,
                current(),
                self.database.clone(),
                health(),
                stop(),
            )),
        ];
    }

    async fn get(&self, path: &str) -> (StatusCode, Value) {
        let request = Request::get(path)
            .header(header::AUTHORIZATION, format!("Bearer {API}"))
            .body(Body::empty())
            .unwrap();
        let response = router(Arc::clone(&self.app)).oneshot(request).await;
        let response = response.unwrap();
        let status = response.status();
        let bytes = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let body = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        (status, body)
    }

    async fn stops_and_goes_on(mut self, work: Work, repair: &str) {
        until(|| self.app.health.stalled() == [work]).await;
        // The others had time to stop too.
        tokio::time::sleep(LIMIT).await;
        assert_eq!(self.app.health.stalled(), [work]);

        let (status, answer) = self.get("/v1/health").await;
        assert_eq!(status, StatusCode::OK);
        for one in answer["work"].as_array().unwrap() {
            let is_this = one["work"] == json!(work);
            assert_eq!(one["stalled"], is_this, "{answer}");
            assert_eq!(one["error"].is_string(), is_this, "{answer}");
            assert_eq!(one["done_at"].is_null(), is_this, "{answer}");
        }
        assert_eq!(self.get("/readyz").await.0, StatusCode::OK);
        self.app.bus.publish(&[raw("while stopped")]).unwrap();

        self.change(repair);
        until(|| self.app.health.stalled().is_empty()).await;
        self.end().await;
    }

    async fn end(&mut self) {
        self.stop.send(true).unwrap();
        for work in self.work.drain(..) {
            work.await.unwrap();
        }
    }
}

async fn until(is_so: impl Fn() -> bool) {
    let started = Instant::now();
    while !is_so() {
        assert!(started.elapsed() < Duration::from_secs(30));
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn normalization_that_fails_is_the_only_one_that_stops() {
    let server = Server::start(
        "CREATE TRIGGER fault BEFORE INSERT ON event BEGIN SELECT RAISE(ABORT,'fault'); END",
    );
    server.app.bus.publish(&[raw("first")]).unwrap();
    let app = Arc::clone(&server.app);
    until(|| !app.health.stalled().is_empty()).await;
    let (_, overview) = server.get("/v1/overview").await;
    assert_eq!(overview["stalled"], json!(["normalization"]));
    let (_, answer) = server.get("/v1/health").await;
    assert!(answer["waiting_since"]["normalization"].is_i64());
    assert!(answer["waiting_since"]["correlation"].is_null());
    server
        .stops_and_goes_on(Work::Normalization, "DROP TRIGGER fault")
        .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn correlation_that_fails_is_the_only_one_that_stops() {
    Server::start(
        "CREATE TRIGGER fault BEFORE INSERT ON evaluated BEGIN SELECT RAISE(ABORT,'fault'); END",
    )
    .stops_and_goes_on(Work::Correlation, "DROP TRIGGER fault")
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn playbooks_that_fail_are_the_only_ones_that_stop() {
    Server::start("ALTER TABLE run RENAME COLUMN quiet_for TO gone")
        .stops_and_goes_on(
            Work::Playbooks,
            "ALTER TABLE run RENAME COLUMN gone TO quiet_for",
        )
        .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn retention_that_fails_is_the_only_one_that_stops() {
    Server::start("ALTER TABLE loss RENAME TO lost; ALTER TABLE tally RENAME TO gone")
        .stops_and_goes_on(
            Work::Retention,
            "ALTER TABLE lost RENAME TO loss; ALTER TABLE gone RENAME TO tally",
        )
        .await;
}

/// An address that counts requests, and answers them or not.
async fn receiver(answers: bool) -> (String, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = format!("http://{}/a-secret", listener.local_addr().unwrap());
    let count = Arc::new(AtomicUsize::new(0));
    let counted = Arc::clone(&count);
    tokio::spawn(async move {
        let mut open = Vec::new();
        while let Ok((mut stream, _)) = listener.accept().await {
            counted.fetch_add(1, Ordering::Relaxed);
            if answers {
                let _ = stream.read(&mut [0; 2048]).await;
                let answer = b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\nconnection: close\r\n\r\n";
                let _ = stream.write_all(answer).await;
            } else {
                open.push(stream);
            }
        }
    });
    (address, count)
}

fn signals(health: &Arc<Health>, address: &str, stop: &watch::Sender<bool>) -> JoinHandle<()> {
    let heartbeat = Heartbeat::new(address, Duration::from_millis(30)).unwrap();
    let client = webhook::client().unwrap();
    tokio::spawn(health::run(
        Arc::clone(health),
        heartbeat,
        client,
        stop.subscribe(),
    ))
}

#[tokio::test(flavor = "multi_thread")]
async fn signals_end_while_work_is_stopped() {
    const HOUR: Duration = Duration::from_secs(3600);
    let all = [
        Work::Normalization,
        Work::Correlation,
        Work::Playbooks,
        Work::Retention,
        Work::Alerts,
    ];
    let (address, count) = receiver(true).await;
    let health = Arc::new(Health::new(Duration::from_millis(200)));
    let (stop, _) = watch::channel(false);
    let signals = signals(&health, &address, &stop);
    for work in &all[1..] {
        health.done(*work, HOUR);
    }
    tokio::time::sleep(Duration::from_millis(150)).await;
    assert_eq!(count.load(Ordering::Relaxed), 0, "one was never done");

    health.done(all[0], HOUR);
    until(|| count.load(Ordering::Relaxed) > 2).await;
    until(|| health.signal(Outside::Heartbeat).unwrap().sent_at.is_some()).await;

    health.begin(all[0]);
    until(|| health.stalled() == [all[0]]).await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    let before = count.load(Ordering::Relaxed);
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(count.load(Ordering::Relaxed), before);

    health.done(all[0], HOUR);
    until(|| count.load(Ordering::Relaxed) > before).await;
    stop.send(true).unwrap();
    signals.await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn an_address_without_an_answer_holds_nothing_back() {
    let (address, count) = receiver(false).await;
    let mut server = Server::start("SELECT 1");
    let signals = signals(&server.app.health, &address, &server.stop);
    until(|| count.load(Ordering::Relaxed) == 1).await;
    for one in 0..20 {
        server.app.bus.publish(&[raw(&one.to_string())]).unwrap();
    }
    let store = Arc::clone(&server.app.store);
    until(|| store.lock().unwrap().counts("normalize").unwrap().events == 20).await;
    assert_eq!(server.app.health.stalled(), []);
    let started = Instant::now();
    server.end().await;
    signals.await.unwrap();
    assert!(started.elapsed() < Duration::from_secs(5));
}

#[tokio::test(flavor = "multi_thread")]
async fn an_address_that_refuses_is_told_without_its_secret() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = format!("http://{}/a-secret", listener.local_addr().unwrap());
    drop(listener);
    let mut server = Server::start("SELECT 1");
    let signals = signals(&server.app.health, &address, &server.stop);
    let health = Arc::clone(&server.app.health);
    until(|| {
        health
            .signal(Outside::Heartbeat)
            .is_some_and(|one| one.error.is_some())
    })
    .await;
    let (_, answer) = server.get("/v1/health").await;
    assert_eq!(answer["heartbeat"]["error"], "unreachable");
    assert!(!answer.to_string().contains("a-secret"));
    server.end().await;
    signals.await.unwrap();
    for bad in ["http://example.com/x", "x", "https://a:b@example.com/"] {
        assert!(Heartbeat::new(bad, LIMIT).is_err(), "{bad}");
    }
}
