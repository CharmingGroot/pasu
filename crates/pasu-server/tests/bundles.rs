//! Bundles that are changed while the server runs, and what a start uses.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use axum::body::{to_bytes, Body};
use axum::http::{header, Request, StatusCode};
use pasu_server::account::Gate;
use pasu_server::api::{router, App};
use pasu_server::bus::Bus;
use pasu_server::config::{Config, Start};
use pasu_server::ingest;
use pasu_server::log;
use pasu_server::normalize::Files;
use pasu_server::setup::Current;
use pasu_server::store::{Page, Store};
use pasu_server::token::Token;
use pasu_server::worker::step;
use serde_json::{json, Value};
use tower::ServiceExt;

const API: &str = "api-token-api-token-api-token-api-token";
const NAME: &str = "generic-alert";
const SETUP: &str = "/v1/setup";
const ONE: &str = "/v1/connectors/generic-alert";

struct Place(tempfile::TempDir);

impl Place {
    /// A configuration with a copy of a shipped bundle.
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let shipped = Path::new(env!("CARGO_MANIFEST_DIR")).join("connectors");
        let files = Files::open(&shipped.join(NAME)).unwrap();
        files.write(&dir.path().join(NAME)).unwrap();
        fs::write(dir.path().join("api"), API).unwrap();
        fs::write(dir.path().join("sender"), API.replace("api", "own")).unwrap();
        fs::write(
            dir.path().join("server.yaml"),
            "database: db\napi_token_file: api\n\
             connectors: [{bundle: generic-alert, token_file: sender}]\n",
        )
        .unwrap();
        Self(dir)
    }

    fn file(&self, path: &str) -> PathBuf {
        self.0.path().join(NAME).join(path)
    }

    fn edit(&self, path: &str, from: &str, to: &str) {
        let text = fs::read_to_string(self.file(path)).unwrap();
        assert!(text.contains(from), "{from}");
        fs::write(self.file(path), text.replace(from, to)).unwrap();
    }

    fn start(&self, take: bool) -> Result<(Start, Store), String> {
        let config = Config::load(&self.0.path().join("server.yaml"))?;
        let mut store = Store::open(&config.database).unwrap();
        let start = config.start(&Token::new(API).unwrap(), Some(&store), |_| take)?;
        start.save(&mut store, log::now()).unwrap();
        Ok((start, store))
    }

    fn server(&self) -> Server {
        let (start, store) = self.start(false).unwrap();
        let store = Arc::new(Mutex::new(store));
        Server(Arc::new(App {
            bus: Bus::new(Arc::clone(&store), 1000),
            store,
            current: Arc::new(Current::new(start.setup)),
            respond: Arc::default(),
            correlate: Arc::default(),
            token: Token::new(API).unwrap(),
            gate: Gate::default(),
            health: Arc::default(),
            lines: Arc::default(),
            backups: Arc::default(),
            started_at: log::now(),
        }))
    }
}

struct Server(Arc<App>);

impl Server {
    async fn send(&self, path: &str, token: &str, body: Option<Value>) -> (StatusCode, Value) {
        let method = if body.is_some() { "POST" } else { "GET" };
        self.request(method, path, token, body).await
    }

    async fn request(
        &self,
        method: &str,
        path: &str,
        token: &str,
        body: Option<Value>,
    ) -> (StatusCode, Value) {
        let body = body.map(|body| body.to_string()).unwrap_or_default();
        let request = Request::builder()
            .method(method)
            .uri(path)
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .body(Body::from(body))
            .unwrap();
        let response = router(Arc::clone(&self.0)).oneshot(request).await.unwrap();
        let status = response.status();
        let bytes = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let body = match &bytes[..] {
            [] => Value::Null,
            // An OTLP answer and a refused record are not JSON.
            bytes => serde_json::from_slice(bytes).unwrap_or_default(),
        };
        (status, body)
    }

    async fn get(&self, path: &str) -> Value {
        let (status, body) = self.send(path, API, None).await;
        assert_eq!(status, StatusCode::OK, "{path}: {body}");
        body
    }

    /// The bundle in use with one text changed, ready to be sent.
    async fn changed(&self, path: &str, from: &str, to: &str) -> Value {
        let one = self.get(ONE).await;
        let mut files = one["files"].clone();
        let text = files[path].as_str().unwrap();
        assert!(text.contains(from), "{from}");
        files[path] = text.replace(from, to).into();
        json!({"base": one["revision"]["number"], "files": files})
    }

    async fn check(&self, changed: &Value) -> Value {
        let body = json!({"files": changed["files"]});
        let (status, check) = self.send(&format!("{ONE}/checks"), API, Some(body)).await;
        assert_eq!(status, StatusCode::OK, "{check}");
        check
    }

    async fn apply(&self, changed: &Value) -> (StatusCode, Value) {
        let path = format!("{ONE}/revisions");
        self.send(&path, API, Some(changed.clone())).await
    }

    fn receive(&self, id: &str, message: &str) {
        let setup = self.0.current.get();
        let body = json!({"id": id, "message": message, "source_ip": "192.0.2.7"}).to_string();
        let connector = &setup.sources[NAME].connector;
        ingest::accept(connector, &self.0.bus, body.as_bytes(), log::now()).unwrap();
        step(&self.0.bus, &setup.sources).unwrap();
    }

    /// The kinds of the stored events, oldest first.
    fn kinds(&self) -> Vec<String> {
        let store = self.0.store.lock().unwrap();
        let events = store.events(Page::After(0, 100), &pasu_server::store::Filter::default());
        let classes = events.unwrap().into_iter().map(|(_, event)| event.class);
        classes
            .map(|class| class.map(|class| class.kind).unwrap_or_default())
            .collect()
    }
}

#[test]
fn the_directory_counts_until_a_person_changes_the_bundle() {
    let place = Place::new();
    assert_eq!(place.start(false).unwrap().0.taken.len(), 1);
    assert_eq!(place.start(false).unwrap().0.taken.len(), 0);

    place.edit("names.yaml", "외부 경고", "바깥 경고");
    let (start, store) = place.start(false).unwrap();
    assert_eq!(start.taken.len(), 1);
    assert_eq!(start.setup.names.connectors[NAME].name, "바깥 경고");
    let revisions = store.revisions(NAME, 10).unwrap();
    assert_eq!(revisions[0].changed, ["names.yaml"]);
    assert_eq!(revisions.len(), 2);
}

#[tokio::test]
async fn a_change_of_a_person_outlives_a_restart_and_files_that_changed_later() {
    let place = Place::new();
    let server = place.server();
    let changed = server.changed("names.yaml", "외부 경고", "우리 경고");
    let (status, revision) = server.apply(&changed.await).await;
    assert_eq!(status, StatusCode::CREATED, "{revision}");
    assert_eq!(revision["origin"], "program");
    assert_eq!(revision["changed"], json!(["names.yaml"]));
    drop(server);

    let (start, store) = place.start(false).unwrap();
    assert_eq!(start.setup.names.connectors[NAME].name, "우리 경고");
    assert!(start.setup.passed_over.is_empty());
    drop(store);

    // Broken files do not keep the server from starting, they are not used.
    place.edit("names.yaml", "외부 경고", "바깥: 경고");
    let (start, store) = place.start(false).unwrap();
    assert_eq!(start.setup.names.connectors[NAME].name, "우리 경고");
    assert!(start.setup.passed_over.contains(NAME));
    drop(store);
    assert!(place.start(true).is_err());

    place.edit("names.yaml", "바깥: 경고", "바깥 경고");
    let (start, store) = place.start(true).unwrap();
    assert_eq!(start.setup.names.connectors[NAME].name, "바깥 경고");
    let origins = store.revisions(NAME, 10).unwrap();
    let origins: Vec<_> = origins.iter().map(|one| json!(one.origin)).collect();
    assert_eq!(origins, ["files", "program", "files"]);
}

#[tokio::test]
async fn a_changed_classifier_reads_the_next_events() {
    let place = Place::new();
    let server = place.server();
    server.receive("1", "Failed login");
    server.receive("2", "Port scan");
    let mut changed = server
        .changed(
            "classifier.yaml",
            "kind: login_failed",
            "kind: sign_in_failed",
        )
        .await;
    let text = changed["files"]["examples.yaml"].as_str().unwrap();
    changed["files"]["examples.yaml"] = text
        .replace("kind: login_failed", "kind: sign_in_failed")
        .into();

    let check = server.check(&changed).await;
    assert_eq!(check["problems"], json!([]));
    assert_eq!(check["trial"]["records"], 2);
    assert_eq!(
        check["trial"]["kinds"],
        json!([{"from": "login_failed", "to": "sign_in_failed", "records": 1}])
    );
    // The rule still waits for the old kind.
    let warnings = check["warnings"].as_array().unwrap();
    assert!(warnings
        .iter()
        .any(|one| one["file"] == "rules/logins.yaml"));
    assert_eq!(server.get(SETUP).await["warnings"], json!([]));

    assert_eq!(server.apply(&changed).await.0, StatusCode::CREATED);
    server.receive("3", "Failed login");
    assert_eq!(
        server.kinds(),
        ["login_failed", "network_alert", "sign_in_failed"]
    );
    let setup = server.get(SETUP).await;
    let kinds = setup["connectors"][0]["kinds"].as_array().unwrap();
    assert!(kinds.contains(&json!("sign_in_failed")));
    assert!(!kinds.contains(&json!("login_failed")));
}

fn effects(check: &Value) -> Vec<String> {
    let effects = check["effects"].as_array().unwrap().iter();
    let text = |value: &Value| value.as_str().unwrap().to_owned();
    effects
        .map(|one| [&one["part"], &one["how"], &one["id"]].map(text).join(" "))
        .collect()
}

#[tokio::test]
async fn a_check_names_what_a_change_reaches() {
    let place = Place::new();
    let server = place.server();
    let failures = "generic-alert-repeated-login-failures";
    let after = "rule reached generic-alert-login-after-failures";
    let playbook = "playbook reached generic-alert-check-login";

    let rule = server
        .changed("rules/logins.yaml", "gte: 5", "gte: 3")
        .await;
    let changed = format!("rule changed {failures}");
    assert_eq!(
        effects(&server.check(&rule).await),
        [&changed, after, playbook]
    );
    // A comment and a name change nothing of a rule.
    let comment = server
        .changed("rules/logins.yaml", "rules:", "# Logins\nrules:")
        .await;
    assert!(effects(&server.check(&comment).await).is_empty());
    let name = server.changed("names.yaml", "외부 경고", "가").await;
    assert!(effects(&server.check(&name).await).is_empty());

    let step = server
        .changed("playbooks/login.yaml", "quiet_for: 1h", "quiet_for: 2h")
        .await;
    assert_eq!(
        effects(&server.check(&step).await),
        ["playbook changed generic-alert-check-login"]
    );
    let mut gone = server.changed("names.yaml", "외부 경고", "가").await;
    let files = gone["files"].as_object_mut().unwrap();
    files.remove("playbooks/login.yaml");
    assert_eq!(
        effects(&server.check(&gone).await),
        ["playbook removed generic-alert-check-login"]
    );
}

#[tokio::test]
async fn a_field_that_is_read_otherwise_reaches_the_rules_of_its_kind() {
    let place = Place::new();
    let server = place.server();
    server.receive("1", "Failed login");
    let mut changed = server
        .changed("normalize.yaml", "src_ip: /source_ip", "src_ip: /address")
        .await;
    let text = changed["files"]["examples.yaml"].as_str().unwrap();
    changed["files"]["examples.yaml"] = text.replace("source_ip", "address").into();
    let check = server.check(&changed).await;
    assert_eq!(check["problems"], json!([]));
    assert_eq!(check["trial"]["kinds"], json!([]));
    assert_eq!(check["trial"]["fields"], 1);
    let effects = effects(&check);
    assert_eq!(effects[0], "kind changed login_failed");
    assert!(effects.contains(&"rule reached generic-alert-repeated-login-failures".to_owned()));
}

#[tokio::test]
async fn a_changed_rule_finds_what_is_already_stored() {
    let place = Place::new();
    let server = place.server();
    for id in ["1", "2", "3"] {
        server.receive(id, "Failed login");
    }
    let now = log::now() + 120_000;
    let evaluate = || {
        let setup = server.0.current.get();
        setup.correlation.step(&server.0.store, now).unwrap()
    };
    assert_eq!(evaluate(), 0);
    let changed = server
        .changed("rules/logins.yaml", "gte: 5", "gte: 3")
        .await;
    assert_eq!(server.apply(&changed).await.0, StatusCode::CREATED);
    assert_eq!(evaluate(), 1);
}

#[tokio::test]
async fn a_bundle_that_cannot_be_used_changes_nothing() {
    let place = Place::new();
    let server = place.server();
    let cases = [
        ("classifier.yaml", "kind: login_failed", "kind: [", true),
        ("rules/logins.yaml", "gte: 5", "gte: {", true),
        (
            "rules/logins.yaml",
            "same: src_ip",
            "same: nothing_known",
            false,
        ),
        (
            "playbooks/login.yaml",
            "quiet_for: 1h",
            "quiet_for: soon",
            false,
        ),
        ("examples.yaml", "kind: login_failed", "kind: other", false),
        (
            "connector.yaml",
            "name: generic-alert",
            "name: other",
            false,
        ),
        ("names.yaml", "{ name: 외부 경고", "{ nome: 외부 경고", true),
    ];
    for (file, from, to, has_line) in cases {
        let changed = server.changed(file, from, to).await;
        let check = server.check(&changed).await;
        if file == "rules/logins.yaml" && to.contains("nothing_known") {
            // An unknown field is no error of a rule: it never matches.
            continue;
        }
        let problem = &check["problems"][0];
        assert_eq!(problem["file"], file, "{to}: {check}");
        assert_eq!(problem["connector"], NAME);
        assert_eq!(problem["line"].is_number(), has_line, "{problem}");
        let (status, body) = server.apply(&changed).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(body["problems"], check["problems"]);
    }
    let one = server.get(ONE).await;
    assert_eq!(one["revision"]["origin"], "files");
    let revisions = server.get(&format!("{ONE}/revisions")).await;
    assert_eq!(revisions.as_array().unwrap().len(), 1);
}

#[tokio::test]
async fn only_the_bundle_that_was_seen_is_replaced() {
    let place = Place::new();
    let server = place.server();
    let first = server.changed("names.yaml", "외부 경고", "가").await;
    let second = server.changed("names.yaml", "외부 경고", "나").await;
    let number = first["base"].clone();
    assert_eq!(server.apply(&first).await.0, StatusCode::CREATED);
    assert_eq!(server.apply(&second).await.0, StatusCode::CONFLICT);
    assert_eq!(
        server.get(SETUP).await["names"]["connectors"][NAME]["name"],
        "가"
    );

    let old = server.get(&format!("{ONE}/revisions/{number}")).await;
    let base = server.get(ONE).await["revision"]["number"].clone();
    let back = json!({"base": base, "files": old["files"]});
    assert_eq!(server.apply(&back).await.0, StatusCode::CREATED);
    assert_eq!(server.get(ONE).await["files"], old["files"]);
}

#[tokio::test]
async fn a_revision_has_the_name_and_the_note_of_the_person() {
    let place = Place::new();
    let server = place.server();
    let secret = {
        let mut store = server.0.store.lock().unwrap();
        let now = log::now();
        let account = store.add_account("김 a", "hash", now).unwrap().unwrap();
        let (secret, token) = Token::random().unwrap();
        assert!(store
            .open_session(account.number, "hash", &token, now)
            .unwrap());
        secret
    };
    let mut changed = server.changed("names.yaml", "외부 경고", "우리 경고").await;
    changed["note"] = json!("이름 통일");
    let path = format!("{ONE}/revisions");
    let (status, revision) = server.send(&path, &secret, Some(changed)).await;
    assert_eq!(status, StatusCode::CREATED, "{revision}");
    let all = server.get(&path).await;
    assert_eq!(all[0], revision);
    assert_eq!(
        (&all[0]["origin"], &all[0]["name"], &all[0]["note"]),
        (&json!("person"), &json!("김 a"), &json!("이름 통일"))
    );
    assert_eq!(all[1]["name"], Value::Null);
}

#[tokio::test]
async fn a_playbook_starts_on_its_own_only_if_a_person_saw_that() {
    let place = Place::new();
    let server = place.server();
    let mut changed = server
        .changed(
            "playbooks/login.yaml",
            "verify:",
            "automatic: { per_hour: 5 }\nverify:",
        )
        .await;
    let expected = json!([{"name": "generic-alert-check-login", "actions": []}]);
    assert_eq!(server.check(&changed).await["automatic"], expected);
    let (status, body) = server.apply(&changed).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(body["automatic"], expected);
    assert_eq!(server.get("/v1/automation").await["playbooks"], json!([]));

    changed["automatic"] = json!(["generic-alert-check-login"]);
    assert_eq!(server.apply(&changed).await.0, StatusCode::CREATED);
    let automation = server.get("/v1/automation").await;
    assert_eq!(
        automation["playbooks"],
        json!(["generic-alert-check-login"])
    );
    // It is no news any more.
    let next = server.changed("names.yaml", "외부 경고", "가").await;
    assert_eq!(server.check(&next).await["automatic"], json!([]));
    assert_eq!(server.apply(&next).await.0, StatusCode::CREATED);
}

#[tokio::test]
async fn only_files_of_a_bundle_are_taken() {
    let place = Place::new();
    let server = place.server();
    let mut changed = server.changed("names.yaml", "외부 경고", "가").await;
    for path in [
        "../server.yaml",
        "rules/../a.yaml",
        "rules/a/b.yaml",
        "rules/.a.yaml",
        "README.md",
        "rules/a.yml",
    ] {
        changed["files"][path] = "rules: []".into();
        let check = server.check(&changed).await;
        assert_eq!(check["problems"][0]["file"], path, "{check}");
        assert_eq!(
            server.apply(&changed).await.0,
            StatusCode::UNPROCESSABLE_ENTITY
        );
        changed["files"].as_object_mut().unwrap().remove(path);
    }
    changed["files"]["rules/more.yaml"] = "rules: []".into();
    changed["files"]
        .as_object_mut()
        .unwrap()
        .remove("playbooks/login.yaml");
    let (status, revision) = server.apply(&changed).await;
    assert_eq!(status, StatusCode::CREATED, "{revision}");
    assert_eq!(
        revision["changed"],
        json!(["names.yaml", "playbooks/login.yaml", "rules/more.yaml"])
    );
}

#[tokio::test]
async fn settings_need_the_token_of_the_api() {
    let place = Place::new();
    let server = place.server();
    let sender = API.replace("api", "own");
    for token in ["", &sender] {
        for path in [
            SETUP,
            ONE,
            &format!("{ONE}/revisions"),
            &format!("{ONE}/revisions/1"),
        ] {
            let (status, _) = server.send(path, token, None).await;
            assert_eq!(status, StatusCode::UNAUTHORIZED, "{path}");
        }
        for (method, path) in [
            ("POST", "/v1/connectors"),
            ("DELETE", ONE),
            ("POST", &format!("{ONE}/token")),
        ] {
            let body = Some(json!({"files": {}}));
            let (status, _) = server.request(method, path, token, body).await;
            assert_eq!(status, StatusCode::UNAUTHORIZED, "{method} {path}");
        }
        for path in ["checks", "revisions"] {
            let body = Some(json!({"base": 1, "files": {}}));
            let (status, _) = server.send(&format!("{ONE}/{path}"), token, body).await;
            assert_eq!(status, StatusCode::UNAUTHORIZED, "{path}");
        }
    }
    for path in [
        "/v1/connectors/other",
        &format!("{ONE}/revisions/99"),
        &format!("{ONE}/revisions/x"),
    ] {
        assert_eq!(server.send(path, API, None).await.0, StatusCode::NOT_FOUND);
    }
}

/// The shipped bundle under another name, without what only one bundle can
/// have.
fn another(name: &str) -> Value {
    let shipped = Path::new(env!("CARGO_MANIFEST_DIR")).join("connectors");
    let files = Files::open(&shipped.join(NAME)).unwrap();
    let files = files.texts().iter().filter(|(path, _)| !path.contains('/'));
    let text = |text: &str| text.replace(&format!("name: {NAME}"), &format!("name: {name}"));
    let files = files.map(|(path, one)| (path.clone(), text(one).into()));
    json!({"files": files.collect::<serde_json::Map<_, _>>()})
}

const ADD: &str = "/v1/connectors";
const MORE: &str = "/v1/connectors/more";

fn alert(id: &str) -> Value {
    json!({"id": id, "message": "Failed login", "source_ip": "192.0.2.7"})
}

#[tokio::test]
async fn a_connector_is_added_while_the_server_runs() {
    let place = Place::new();
    let server = place.server();
    let checks = format!("{MORE}/checks");
    let (status, check) = server.send(&checks, API, Some(another("more"))).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(check["problems"], json!([]), "{check}");
    assert_eq!(server.send(MORE, API, None).await.0, StatusCode::NOT_FOUND);

    let (status, added) = server.send(ADD, API, Some(another("more"))).await;
    assert_eq!(status, StatusCode::CREATED, "{added}");
    assert_eq!(added["id"], "more");
    assert_eq!(added["revision"]["origin"], "program");
    let token = added["token"].as_str().unwrap();
    let records = format!("{MORE}/records");
    for wrong in [API, &API.replace("api", "own")] {
        let (status, _) = server.send(&records, wrong, Some(alert("a"))).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }
    let (status, _) = server.send(&records, token, Some(alert("a"))).await;
    assert_eq!(status, StatusCode::OK);
    let setup = server.get(SETUP).await;
    let connectors = setup["connectors"].as_array().unwrap();
    let those = connectors.iter().map(|one| (&one["id"], &one["added"]));
    let those: Vec<_> = those.collect();
    assert_eq!(
        those,
        [
            (&json!(NAME), &json!(false)),
            (&json!("more"), &json!(true))
        ]
    );
    // The token is in no other answer, and not in the database.
    assert!(!setup.to_string().contains(token));
    assert!(!server.get(MORE).await.to_string().contains(token));
    drop(server);
    let db = fs::read(place.0.path().join("db")).unwrap();
    let found = |text: &str| db.windows(text.len()).any(|part| part == text.as_bytes());
    assert!(found("more") && !found(token));

    // It is there after a restart, with the same token.
    let server = place.server();
    let (status, _) = server.send(&records, token, Some(alert("b"))).await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn every_shipped_bundle_can_be_added() {
    let place = Place::new();
    let server = place.server();
    let (status, _) = server.send("/v1/templates", "", None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let templates = server.get("/v1/templates").await;
    let setup = server.get(SETUP).await;
    for one in templates.as_array().unwrap() {
        let wanted = json!({"files": one["files"]});
        let (status, added) = server.send(ADD, API, Some(wanted)).await;
        if one["id"] == NAME {
            assert_eq!(status, StatusCode::CONFLICT);
            assert_eq!(one["path"], setup["connectors"][0]["path"]);
            assert_eq!(one["names"]["connector"]["name"], "외부 경고");
            continue;
        }
        assert_eq!(status, StatusCode::CREATED, "{added}");
        assert_eq!(added["id"], one["id"]);
        let path = one["path"].as_str().unwrap();
        let path = path.replace("/otlp", "/otlp/v1/logs");
        let token = added["token"].as_str().unwrap();
        let (status, _) = server.send(&path, token, Some(json!({}))).await;
        let refused = [StatusCode::UNAUTHORIZED, StatusCode::NOT_FOUND];
        assert!(!refused.contains(&status), "{path}: {status}");
    }
    let setup = server.get(SETUP).await;
    assert_eq!(setup["warnings"], json!([]));
    assert_eq!(
        setup["connectors"].as_array().unwrap().len(),
        templates.as_array().unwrap().len()
    );

    // None of them leaves an id on the screen.
    let names = &setup["names"];
    let ids = |list: &str, id: &str| {
        let list = setup[list].as_array().unwrap().iter();
        let ids: Vec<_> = list.filter_map(|one| one[id].as_str()).collect();
        assert!(!ids.is_empty(), "{id}");
        ids
    };
    let sent = setup["connectors"].as_array().unwrap().iter();
    let sent = sent.flat_map(|one| one["kinds"].as_array().unwrap());
    let mut kinds: Vec<_> = sent.map(|kind| kind.as_str().unwrap()).collect();
    kinds.extend(ids("rules", "creates"));
    let parts = [
        ("connectors", ids("connectors", "id")),
        ("kinds", kinds),
        ("rules", ids("rules", "id")),
        ("playbooks", ids("playbooks", "name")),
    ];
    for (part, ids) in parts {
        for id in ids {
            assert!(names[part][id]["name"].is_string(), "{part} {id}");
        }
    }
}

#[tokio::test]
async fn a_connector_can_be_made_from_records() {
    const DRAFTS: &str = "/v1/drafts";
    let place = Place::new();
    let server = place.server();
    let sample = r#"{"id": 1, "type": "odd", "level": "high"}"#;
    let wanted = json!({"name": "own", "title": "직접", "sample": sample});
    let (status, _) = server.send(DRAFTS, "", Some(wanted.clone())).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, draft) = server.send(DRAFTS, API, Some(wanted.clone())).await;
    assert_eq!(status, StatusCode::OK, "{draft}");
    assert_eq!(draft["problem"], Value::Null);
    assert_eq!(draft["events"][0]["event"]["severity"], "high");
    assert_eq!(draft["called"], json!({"odd": "odd"}));
    // Nothing is there until it is added.
    assert_eq!(server.get(SETUP).await["connectors"][1], Value::Null);

    // What came back can be sent again with a change.
    let mut again = wanted.clone();
    again["choices"] = draft["choices"].clone();
    again["choices"]["kinds"]["odd"] = json!("이상 행동");
    let (_, draft) = server.send(DRAFTS, API, Some(again)).await;
    assert_eq!(draft["called"], json!({"odd": "이상 행동"}));
    let added = json!({"files": draft["files"]});
    let (status, added) = server.send(ADD, API, Some(added)).await;
    assert_eq!(status, StatusCode::CREATED, "{added}");
    let setup = server.get(SETUP).await;
    assert_eq!(setup["warnings"], json!([]));
    assert_eq!(setup["names"]["kinds"]["odd"]["name"], "이상 행동");
    let path = "/v1/connectors/own/records";
    let record = serde_json::from_str(sample).unwrap();
    let token = added["token"].as_str().unwrap();
    let (status, body) = server.send(path, token, Some(record)).await;
    assert!(status.is_success(), "{body}");

    for bad in [
        json!({"name": "own", "title": "", "sample": "text"}),
        json!({"name": "own", "title": "", "sample": "{\"a\":1}", "offset": "9"}),
    ] {
        let (status, body) = server.send(DRAFTS, API, Some(bad)).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    }
}

#[tokio::test]
async fn only_a_usable_bundle_with_a_free_name_is_added() {
    let place = Place::new();
    let server = place.server();
    let (status, _) = server.send(ADD, API, Some(another(NAME))).await;
    assert_eq!(status, StatusCode::CONFLICT);
    let (status, body) = server.send(ADD, API, Some(another("No Name"))).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(body["problems"][0]["file"], "connector.yaml", "{body}");
    let (status, _) = server.send(ADD, API, Some(json!({"files": {}}))).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);

    // A playbook that starts without a person needs an agreement.
    let mut wanted = another("more");
    wanted["files"]["playbooks/a.yaml"] =
        "name: more-a\nwhen: { kinds: { any: [login_failed] } }\n\
         automatic: { per_hour: 1 }\nsteps: [{ manual: look }]\nverify: { quiet_for: 1h }\n"
            .into();
    let (status, body) = server.send(ADD, API, Some(wanted.clone())).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["automatic"][0]["name"], "more-a");
    assert_eq!(server.send(MORE, API, None).await.0, StatusCode::NOT_FOUND);
    wanted["automatic"] = json!(["more-a"]);
    let (status, body) = server.send(ADD, API, Some(wanted)).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
}

#[tokio::test]
async fn a_new_token_replaces_the_one_before() {
    let place = Place::new();
    let server = place.server();
    let (_, added) = server.send(ADD, API, Some(another("more"))).await;
    let new = format!("{MORE}/token");
    let (status, new) = server.send(&new, API, Some(json!({}))).await;
    assert_eq!(status, StatusCode::CREATED);
    let records = format!("{MORE}/records");
    let tokens = [&added["token"], &new["token"]].map(|token| token.as_str().unwrap().to_owned());
    let opens = async |server: Server| {
        for (token, expected) in tokens
            .iter()
            .zip([StatusCode::UNAUTHORIZED, StatusCode::OK])
        {
            let (status, _) = server.send(&records, token, Some(alert("a"))).await;
            assert_eq!(status, expected);
        }
    };
    opens(server).await;
    opens(place.server()).await;
}

#[tokio::test]
async fn a_removed_connector_leaves_its_events() {
    let place = Place::new();
    let server = place.server();
    let (_, added) = server.send(ADD, API, Some(another("more"))).await;
    let token = added["token"].as_str().unwrap().to_owned();
    let records = format!("{MORE}/records");
    server.send(&records, &token, Some(alert("a"))).await;
    step(&server.0.bus, &server.0.current.get().sources).unwrap();

    let gone = server.request("DELETE", MORE, API, None).await;
    assert_eq!(gone, (StatusCode::NO_CONTENT, Value::Null));
    let (status, _) = server.request("DELETE", MORE, API, None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _) = server.send(&records, &token, Some(alert("b"))).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(server.kinds(), ["login_failed"]);
    drop(server);

    // Also after a restart, and the name is free again.
    let server = place.server();
    assert_eq!(server.send(MORE, API, None).await.0, StatusCode::NOT_FOUND);
    let (status, again) = server.send(ADD, API, Some(another("more"))).await;
    assert_eq!(status, StatusCode::CREATED);
    assert!(again["revision"]["changed"].as_array().unwrap().len() > 3);
    let revisions = server.get(&format!("{MORE}/revisions")).await;
    assert_eq!(revisions.as_array().unwrap().len(), 2, "{revisions}");
}

#[tokio::test]
async fn what_is_gone_keeps_its_name() {
    let place = Place::new();
    let server = place.server();
    let mut more = another("more");
    let named =
        "{connector: {name: Second desk, icon: bell}, kinds: {paper_jam: {name: Paper jam}}}";
    more["files"]["names.yaml"] = named.into();
    server.send(ADD, API, Some(more)).await;
    server.request("DELETE", MORE, API, None).await;
    let names = async |server: &Server| server.get("/v1/overview").await["names"].clone();
    let after = names(&server).await;
    assert_eq!(after["connectors"]["more"]["name"], "Second desk");
    assert_eq!(after["connectors"]["more"]["icon"], "bell");
    assert_eq!(after["kinds"]["paper_jam"]["name"], "Paper jam");

    // Something in use is called what its bundle says now, or by its id.
    let own = after["connectors"][NAME]["name"].as_str().unwrap();
    let changed = server.changed("names.yaml", own, "Another name").await;
    assert_eq!(server.apply(&changed).await.0, StatusCode::CREATED);
    let text = changed["files"]["names.yaml"].as_str().unwrap();
    let line = text
        .lines()
        .find(|line| line.contains("Another name"))
        .unwrap();
    let changed = server.changed("names.yaml", line, "").await;
    let (status, answer) = server.apply(&changed).await;
    assert_eq!(status, StatusCode::CREATED, "{answer}");
    assert_eq!(names(&server).await["connectors"][NAME], Value::Null);
    drop(server);
    let after = names(&place.server()).await;
    assert_eq!(after["connectors"]["more"]["name"], "Second desk");
    assert_eq!(after["connectors"][NAME], Value::Null);
}

#[tokio::test]
async fn the_configuration_file_keeps_its_connectors() {
    let place = Place::new();
    let server = place.server();
    let (status, _) = server.request("DELETE", ONE, API, None).await;
    assert_eq!(status, StatusCode::CONFLICT);
    let token = format!("{ONE}/token");
    let (status, _) = server.send(&token, API, Some(json!({}))).await;
    assert_eq!(status, StatusCode::CONFLICT);

    // One name cannot have two tokens.
    server.send(ADD, API, Some(another("more"))).await;
    drop(server);
    let more = place.0.path().join("more");
    fs::create_dir(&more).unwrap();
    for (path, text) in another("more")["files"].as_object().unwrap() {
        fs::write(more.join(path), text.as_str().unwrap()).unwrap();
    }
    let config = place.0.path().join("server.yaml");
    let text = fs::read_to_string(&config).unwrap();
    let configured = text.replace(NAME, "more");
    fs::write(&config, &configured).unwrap();
    let Err(reason) = place.start(false) else {
        panic!("it started");
    };
    let expected = "`more` is in the configuration file";
    assert!(reason.contains(expected), "{reason}");

    // Its directory counts once the added one was removed.
    fs::write(&config, &text).unwrap();
    let server = place.server();
    let (status, _) = server.request("DELETE", MORE, API, None).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    drop(server);
    fs::write(&config, &configured).unwrap();
    let setup = place.server().get(SETUP).await;
    assert_eq!(setup["connectors"][0]["id"], "more");
    assert_eq!(setup["connectors"][0]["added"], false);
}
