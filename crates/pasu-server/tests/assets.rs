//! Assets from two sources and from events, up to the answers of the API.

use std::path::Path;
use std::sync::{Arc, Mutex};

use axum::body::Body;
use axum::http::{header, Request, StatusCode};
use pasu_server::account::Gate;
use pasu_server::api::{router, App};
use pasu_server::bus::Bus;
use pasu_server::ingest::{self, Refusal, Source};
use pasu_server::log;
use pasu_server::normalize::Connector;
use pasu_server::setup::{Current, Setup};
use pasu_server::store::Store;
use pasu_server::token::Token;
use pasu_server::worker::step;
use serde_json::{json, Value};
use tower::ServiceExt;

const API: &str = "api-token-api-token-api-token-api-token";
const MINUTE: i64 = 60_000;
const HEADER: &str = "id,kind,name,mac,ip,team,uses";
const LIST: &str = "id,kind,name,mac,ip,team,uses
A-1,host,web-01.example.com,02-00-5E-00-00-01,192.0.2.31,store,db-01
A-2,host,db-01,02-00-5E-00-00-02,192.0.2.21,data,
A-3,host,dev-07,02-00-5E-00-00-03,192.0.2.17,data,web-01
A-4,user,deploy,,,store,
";
const PROTECTION: &str = "
schemas:
  - name: asset
    version: 1
    fields:
      - {name: id, type: string, required: true}
      - {name: kind, type: string}
      - {name: name, type: string, required: true}
      - {name: mac, type: string, list: true}
      - {name: ip, type: ip, list: true}
      - {name: team, type: string}
      - {name: uses, type: string, list: true}
parser:
  format: json
  fields: {id: /serial, name: /name, mac: /macs/-, ip: /ips/-}
mapper:
  schema: {name: asset, version: 1}
resp:
  schema: {name: asset, version: 1}
";

fn bundle(name: &str) -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("connectors")
        .join(name)
}

struct Server {
    app: Arc<App>,
    /// When the test takes place. Everything is received before it.
    now: i64,
    dir: tempfile::TempDir,
}

impl Server {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let protection = dir.path().join("protection");
        std::fs::create_dir(&protection).unwrap();
        let write = |file: &str, text: &str| std::fs::write(protection.join(file), text).unwrap();
        write(
            "connector.yaml",
            "{name: protection, version: '1', records: lines, assets: {covers: [host]}}",
        );
        write("normalize.yaml", PROTECTION);
        write(
            "examples.yaml",
            r#"[{name: one, record: '{"serial":"S","name":"a","macs":["m"]}', fields: {id: S, mac: [m]}}]"#,
        );
        let source = |path: &Path| Source {
            connector: Arc::new(Connector::load(path).unwrap()),
            token: Token::new("sender-token-sender-token-sender-token").unwrap(),
            silent_after: Some(30 * MINUTE),
            actions: None,
            added: false,
        };
        let sources = [&bundle("asset-list"), &protection, &bundle("generic-alert")]
            .map(|path| source(path))
            .map(|source| (source.connector.name().to_owned(), source));
        let setup = Setup::new(sources.into(), 60).ok().unwrap();
        let store = Arc::new(Mutex::new(Store::open(&dir.path().join("db")).unwrap()));
        let now = log::now();
        let app = Arc::new(App {
            bus: Bus::new(Arc::clone(&store), 1000),
            store,
            current: Arc::new(Current::new(setup)),
            respond: Arc::default(),
            correlate: Arc::default(),
            token: Token::new(API).unwrap(),
            gate: Gate::default(),
            health: Arc::default(),
            lines: Arc::default(),
            backups: Arc::default(),
            started_at: now - 60 * MINUTE,
        });
        Self { app, now, dir }
    }

    /// Receives a body some minutes ago.
    fn receive(&self, connector: &str, body: &str, ago: i64) {
        let setup = self.app.current.get();
        let source = &setup.sources[connector];
        let at = self.now - ago * MINUTE;
        ingest::accept(&source.connector, &self.app.bus, body.as_bytes(), at)
            .ok()
            .unwrap();
        while step(&self.app.bus, &setup.sources).unwrap() > 0 {}
    }

    fn protected(&self, devices: &[(&str, &str, &str)], ago: i64) {
        let line = |(id, name, mac): &(&str, &str, &str)| {
            json!({"serial": id, "name": name, "macs": [mac]}).to_string()
        };
        let lines: Vec<String> = devices.iter().map(line).collect();
        self.receive("protection", &lines.join("\n"), ago);
    }

    fn alert(&self, id: &str, more: &Value, ago: i64) {
        let mut body = json!({"id": id, "message": "Failed login"});
        let more = more.as_object().unwrap().clone();
        body.as_object_mut().unwrap().extend(more);
        self.receive("generic-alert", &body.to_string(), ago);
    }

    async fn get(&self, path: &str) -> (StatusCode, Value) {
        self.list(&format!("/v1/assets{path}")).await
    }

    async fn list(&self, path: &str) -> (StatusCode, Value) {
        let request = Request::builder()
            .uri(path)
            .header(header::AUTHORIZATION, format!("Bearer {API}"))
            .body(Body::empty())
            .unwrap();
        let response = router(Arc::clone(&self.app))
            .oneshot(request)
            .await
            .unwrap();
        let status = response.status();
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX);
        let body = serde_json::from_slice(&bytes.await.unwrap());
        (status, body.unwrap())
    }

    async fn assets(&self) -> Value {
        self.get("").await.1
    }

    fn sql(&self, sql: &str) -> i64 {
        let db = sqlite::open(self.dir.path().join("db")).unwrap();
        let mut row = db.prepare(sql).unwrap();
        row.next().unwrap();
        row.read(0).unwrap()
    }
}

#[track_caller]
fn named<'a>(assets: &'a Value, name: &str) -> &'a Value {
    let mut all = assets["assets"].as_array().unwrap().iter();
    let found = all.find(|one| one["name"] == name);
    found.unwrap_or_else(|| panic!("no {name} in {assets}"))
}

fn names(assets: &Value) -> Vec<&str> {
    let all = assets["assets"].as_array().unwrap().iter();
    all.map(|one| one["name"].as_str().unwrap()).collect()
}

#[tokio::test]
async fn three_sources_give_one_asset_each_device() {
    let server = Server::new();
    server.alert("1", &json!({"host": "WEB-01", "user": "deploy"}), 9);
    server.alert("2", &json!({"host": "lab-9"}), 9);
    server.receive("asset-list", LIST, 6);
    let devices = [
        ("S-1", "web-01", "02:00:5e:00:00:01"),
        ("S-2", "database", "0200.5e00.0002"),
    ];
    server.protected(&devices, 5);

    let all = server.assets().await;
    assert_eq!(all["total"], 5, "{all}");
    let web = named(&all, "web-01.example.com");
    assert_eq!(web["sources"], json!(["asset-list", "protection"]));
    assert_eq!(
        (&web["team"], &web["doubts"]),
        (&json!("store"), &json!([]))
    );
    assert_eq!(named(&all, "db-01")["doubts"], json!(["names_differ"]));
    let unprotected = json!([{"missing": "protection"}]);
    assert_eq!(named(&all, "dev-07")["doubts"], unprotected);
    let unknown = json!([{"missing": "asset-list"}, {"missing": "protection"}]);
    assert_eq!(named(&all, "lab-9")["doubts"], unknown);
    assert_eq!(named(&all, "deploy")["doubts"], json!([]));
    assert_eq!(all["sources"][0]["assets"], 4);

    // An asset source sends no events.
    assert_eq!(server.sql("SELECT count(*) FROM event"), 2);
    assert_eq!(server.sql("SELECT sum(events) FROM tally"), 2);
}

#[tokio::test]
async fn two_devices_with_one_name_stay_apart() {
    let server = Server::new();
    server.receive("asset-list", LIST, 6);
    server.protected(&[("S-1", "web-01", "02:00:5e:00:00:99")], 5);
    let all = server.assets().await;
    let same = |one: &&Value| {
        one["doubts"]
            .as_array()
            .unwrap()
            .contains(&json!("same_name"))
    };
    let twins = all["assets"].as_array().unwrap().iter().filter(same);
    let twins: Vec<_> = twins.map(|one| one["name"].as_str().unwrap()).collect();
    assert_eq!(twins, ["web-01.example.com", "web-01"], "{all}");
    assert_eq!(all["incomplete"], Value::Null);
}

#[tokio::test]
async fn an_asset_keeps_its_number_and_only_the_last_record() {
    let server = Server::new();
    server.receive("asset-list", LIST, 9);
    let number = named(&server.assets().await, "db-01")["number"].clone();
    let raws = server.sql("SELECT count(*) FROM raw");
    let moved = "A-2,host,db-02,02-00-5E-00-00-02,192.0.2.22,,";
    server.receive("asset-list", &[HEADER, moved].join("\n"), 5);
    server.receive("asset-list", &[HEADER, moved].join("\n"), 4);

    let all = server.assets().await;
    assert_eq!(all["total"], 4);
    assert_eq!(named(&all, "db-02")["number"], number);
    assert_eq!(server.sql("SELECT count(*) FROM raw"), raws);
    let (_, one) = server.get(&format!("/{number}")).await;
    assert_eq!(one["records"][0]["ips"], json!(["192.0.2.22"]));
    assert_eq!(one["records"][0]["last_at"], server.now - 4 * MINUTE);
}

#[tokio::test]
async fn nothing_is_missing_from_a_source_that_was_not_heard_since() {
    let server = Server::new();
    server.receive("asset-list", LIST, 5);
    server.alert("1", &json!({"host": "lab-9"}), 4);
    let all = server.assets().await;
    assert_eq!(named(&all, "lab-9")["doubts"], json!([]));
    server.receive("asset-list", LIST, 3);
    let all = server.assets().await;
    let unknown = json!([{"missing": "asset-list"}]);
    assert_eq!(named(&all, "lab-9")["doubts"], unknown);

    let silent = Server::new();
    silent.alert("1", &json!({"host": "lab-9"}), 50);
    silent.receive("asset-list", LIST, 40);
    let all = silent.assets().await;
    assert_eq!(all["sources"][0]["silent"], true);
    assert_eq!(named(&all, "lab-9")["doubts"], json!([]));
}

#[tokio::test]
async fn a_failure_reaches_what_uses_the_asset_and_not_what_only_talked_to_it() {
    let server = Server::new();
    server.receive("asset-list", LIST, 9);
    let talk = json!({"host": "db-01", "user": "deploy", "destination_ip": "192.0.2.17"});
    server.alert("1", &talk, 5);
    server.alert(
        "2",
        &json!({"host": "db-01", "destination_ip": "198.51.100.7"}),
        5,
    );

    let all = server.assets().await;
    let number = |name| named(&all, name)["number"].as_i64().unwrap();
    let (web, db) = (number("web-01.example.com"), number("db-01"));
    let (dev, deploy) = (number("dev-07"), number("deploy"));
    let link = |from, to, observed| json!({"from": from, "to": to, "observed": observed});
    let mut links = all["links"].as_array().unwrap().clone();
    links.sort_by_key(ToString::to_string);
    let mut expected = [
        link(web, db, false),
        link(dev, web, false),
        link(db, dev, true),
        link(deploy, db, true),
    ];
    expected.sort_by_key(ToString::to_string);
    assert_eq!(links, expected);
    let (_, one) = server.get(&format!("/{db}")).await;
    let mut affected = [web, dev];
    affected.sort_unstable();
    assert_eq!(one["affected"], json!(affected));
    assert_eq!(named(&all, "db-01")["affected"], 2);
    // Only one that another was seen to reach.
    assert_eq!(named(&all, "deploy").get("affected"), None);
}

#[tokio::test]
async fn an_open_incident_marks_its_assets() {
    let server = Server::new();
    server.receive("asset-list", LIST, 9);
    let body = json!({"source_ip": "198.51.100.7", "user": "deploy", "host": "web-01",
        "category": "auth"});
    for id in 0..12 {
        server.alert(&id.to_string(), &body, 5);
    }
    let correlation = &server.app.current.get().correlation;
    correlation.step(&server.app.store, server.now).unwrap();

    let all = server.assets().await;
    let web = named(&all, "web-01.example.com");
    assert_eq!(web["incidents"], json!([1]), "{all}");
    assert!(web["severity"].is_string());
    assert_eq!(named(&all, "deploy")["incidents"], json!([1]));
    assert_eq!(named(&all, "db-01")["severity"], Value::Null);
    let (_, one) = server.get(&format!("/{}", web["number"])).await;
    assert_eq!(one["incidents"][0]["number"], 1);

    // The incidents of an asset are those with an event about it.
    for (name, count) in [("web-01.example.com", 1), ("deploy", 1), ("db-01", 0)] {
        let asset = &named(&all, name)["number"];
        for path in [
            "incidents?order=newest&",
            "incidents?order=severity&",
            "incidents/groups?",
            "incidents/groups?q=web&",
        ] {
            let (status, found) = server.list(&format!("/v1/{path}asset={asset}")).await;
            assert_eq!(status, StatusCode::OK, "{found}");
            assert_eq!(found.as_array().unwrap().len(), count, "{path} {name}");
        }
    }
}

#[tokio::test]
async fn an_asset_names_the_rules_that_wait_with_its_events() {
    let server = Server::new();
    server.receive("asset-list", LIST, 9);
    let correlation = &server.app.current.get().correlation;
    let rules = async |name: &str| {
        correlation.step(&server.app.store, server.now).unwrap();
        let number = named(&server.assets().await, name)["number"].clone();
        server.get(&format!("/{number}")).await.1["rules"].clone()
    };
    // The address of web-01 is in the list, so each event names it twice.
    let body = json!({"source_ip": "192.0.2.31", "user": "deploy", "host": "WEB-01"});
    for id in 0..3 {
        server.alert(&id.to_string(), &body, 2);
    }
    let failures = "generic-alert-repeated-login-failures";
    for name in ["web-01.example.com", "deploy"] {
        let one = rules(name).await;
        assert_eq!(one.as_array().unwrap().len(), 1, "{one}");
        assert_eq!(one[0]["rule"], failures);
        assert_eq!(one[0]["kinds"], json!({"login_failed": 3}));
        // Five minutes for the rule and one for late events.
        assert_eq!(one[0]["until"], server.now + 4 * MINUTE);
    }
    assert_eq!(rules("db-01").await, json!([]));

    // What one rule found is what the next one waits with.
    for id in 3..5 {
        server.alert(&id.to_string(), &body, 2);
    }
    let one = rules("web-01.example.com").await;
    assert_eq!(one.as_array().unwrap().len(), 1, "{one}");
    assert_eq!(one[0]["rule"], "generic-alert-login-after-failures");
    assert_eq!(one[0]["kinds"], json!({"repeated_login_failures": 1}));
}

#[tokio::test]
async fn the_events_of_an_asset_are_found_by_every_name_it_has() {
    let server = Server::new();
    server.receive("asset-list", LIST, 9);
    // One address is in use twice and says nothing.
    let more = "id,kind,name,mac,ip,team,uses
A-5,host,old-01,02-00-5E-00-00-05,192.0.2.50,,
A-6,host,old-02,02-00-5E-00-00-06,192.0.2.50,,
";
    server.receive("asset-list", more, 9);
    server.protected(&[("S-2", "database-01", "02:00:5e:00:00:02")], 9);
    for (id, body) in [
        ("short", json!({"host": "DB-01"})),
        ("long", json!({"host": "database-01.example.com"})),
        ("address", json!({"source_ip": "192.0.2.21"})),
        ("longer", json!({"host": "db-010"})),
        ("account", json!({"user": "db-01"})),
        (
            "text",
            json!({"host": "dev-07", "message": "Failed login to db-01"}),
        ),
        ("shared", json!({"source_ip": "192.0.2.50"})),
    ] {
        server.alert(id, &body, 5);
    }
    let number = async |name: &str| {
        let all = server.assets().await;
        named(&all, name)["number"].clone()
    };
    let events = async |number: &Value, more: &str| {
        let path = format!("/v1/events?order=newest&asset={number}{more}");
        let (status, found) = server.list(&path).await;
        assert_eq!(status, StatusCode::OK, "{found}");
        found.as_array().unwrap().len()
    };
    let (database, old) = (number("db-01").await, number("old-01").await);
    assert_eq!(events(&database, "").await, 3);
    assert_eq!(events(&database, "&kind=login_failed&limit=2").await, 2);
    assert_eq!(events(&database, "&q=192.0.2.21").await, 1);
    assert_eq!(events(&number("dev-07").await, "").await, 1);
    assert_eq!(events(&old, "").await, 0);
    assert_eq!(events(&json!(99), "").await, 0);

    let (_, flows) = server
        .list(&format!("/v1/flows?period=hour&asset={database}"))
        .await;
    assert_eq!(flows[0]["events"], 3, "{flows}");
    let (status, _) = server.list(&format!("/v1/events?asset={database}")).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn a_search_finds_values_of_every_source() {
    let server = Server::new();
    server.receive("asset-list", LIST, 5);
    server.protected(&[("S-2", "database", "02:00:5e:00:00:02")], 5);
    for (words, expected) in [
        ("DATABASE", &["db-01"][..]),
        ("192.0.2.17", &["dev-07"]),
        ("store%20web", &["web-01.example.com"]),
        ("protection", &["db-01"]),
        ("nothing", &[]),
    ] {
        let (_, found) = server.get(&format!("?q={words}")).await;
        assert_eq!(names(&found), expected, "{words}");
    }
    assert_eq!(server.get("/99").await.0, StatusCode::NOT_FOUND);
    assert_eq!(server.get("?wrong=1").await.0, StatusCode::BAD_REQUEST);
}

#[test]
fn a_list_with_other_columns_is_refused_whole() {
    let server = Server::new();
    let source = &server.app.current.get().sources["asset-list"];
    for body in [
        "id,name,kind,mac,ip,team,uses\nA-1,a,host,,,,",
        "A-1,host,a,,,,",
    ] {
        let refused = ingest::accept(&source.connector, &server.app.bus, body.as_bytes(), 1);
        assert!(matches!(refused, Err(Refusal::Unreadable(_))), "{body}");
    }
}

#[test]
fn a_bundle_for_assets_is_checked() {
    let refused = |file: &str, from: &str, to: &str, reason: &str| {
        let dir = tempfile::tempdir().unwrap();
        for entry in std::fs::read_dir(bundle("asset-list")).unwrap() {
            let entry = entry.unwrap();
            std::fs::copy(entry.path(), dir.path().join(entry.file_name())).unwrap();
        }
        let path = dir.path().join(file);
        let text = std::fs::read_to_string(&path).unwrap_or_default();
        assert!(text.contains(from), "{from}");
        std::fs::write(path, text.replacen(from, to, 1)).unwrap();
        let error = Connector::load(dir.path()).unwrap_err().to_string();
        assert!(error.contains(reason), "{error}");
    };
    refused("classifier.yaml", "", "x", "has no classifier");
    refused(
        "connector.yaml",
        "records:",
        "event_id: /id\nrecords:",
        "event_id",
    );
    refused("connector.yaml", "[host]", "[car]", "car");
    let team = "{name: team, type: string}";
    refused(
        "normalize.yaml",
        team,
        "{name: owner, type: string}",
        "team",
    );
    let more = [team, "\n      - {name: owner, type: string}"].concat();
    refused("normalize.yaml", team, &more, "no field `owner`");
    let many = "{name: team, type: string, list: true}";
    refused("normalize.yaml", team, many, "a single");
}
