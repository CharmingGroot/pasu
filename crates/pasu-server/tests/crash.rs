//! The program is killed while it receives and correlates. Every record
//! that was acknowledged is there once afterwards, in one finding. And a copy of
//! the database is whole, or not there.
#![cfg(unix)]

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use pasu_server::event::Raw;
use pasu_server::store::{verify, Store};
use serde_json::{json, Value};

const API: &str = "api-token-api-token-api-token-api-token";
const SENDER: &str = "sender-token-sender-token-sender-token";
const SENDERS: usize = 4;
const ROUNDS: usize = 5;

struct Server {
    child: Child,
    address: String,
}

impl Server {
    fn start(config: &Path) -> Self {
        let mut child = Command::new(env!("CARGO_BIN_EXE_pasu-server"))
            .args(["serve", "--config"])
            .arg(config)
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut lines = BufReader::new(child.stderr.take().unwrap()).lines();
        let line = lines.next().unwrap().unwrap();
        let line: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(line["message"], "listening", "{line}");
        std::thread::spawn(move || lines.for_each(drop));
        let address = line["fields"]["address"].as_str().unwrap().to_owned();
        Self { child, address }
    }

    fn kill(self) {}
}

/// Also when the test fails: the server would go on running.
impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// `None` when the server did not answer.
fn request(address: &str, head: &str, token: &str, body: &str) -> Option<Value> {
    let mut stream = TcpStream::connect(address).ok()?;
    let request = format!(
        "{head} HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer {token}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(request.as_bytes()).ok()?;
    let mut answer = String::new();
    stream.read_to_string(&mut answer).ok()?;
    let (head, body) = answer.split_once("\r\n\r\n")?;
    head.starts_with("HTTP/1.1 200")
        .then(|| serde_json::from_str(body).ok())?
}

/// Writes a configuration, and returns its path.
fn configure(dir: &Path) -> PathBuf {
    let file = |name: &str| dir.join(name);
    std::fs::write(file("api"), API).unwrap();
    std::fs::write(file("sender"), SENDER).unwrap();
    let bundle = Path::new(env!("CARGO_MANIFEST_DIR")).join("connectors/generic-alert");
    let config = json!({
        "listen": "127.0.0.1:0", "database": "db", "api_token_file": "api",
        "connectors": [{"bundle": bundle, "token_file": "sender"}],
    });
    std::fs::write(file("server.yaml"), config.to_string()).unwrap();
    file("server.yaml")
}

fn command(config: &Path, name: &str, path: [&str; 2]) {
    let done = Command::new(env!("CARGO_BIN_EXE_pasu-server"))
        .args([name, "--config"])
        .arg(config)
        .args(path)
        .output()
        .unwrap();
    assert!(done.status.success(), "{done:?}");
}

/// The files of the directory for copies, which may not be there yet.
fn copies(dir: &Path, end: &str) -> Vec<PathBuf> {
    let entries = std::fs::read_dir(dir.join("backups"));
    let paths = entries.into_iter().flatten().map(|one| one.unwrap().path());
    paths
        .filter(|path| path.to_str().unwrap().ends_with(end))
        .collect()
}

fn wait<T>(what: &str, mut look: impl FnMut() -> Option<T>) -> T {
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        if let Some(found) = look() {
            return found;
        }
        assert!(Instant::now() < deadline, "{what}");
        std::thread::sleep(Duration::from_millis(1));
    }
}

#[test]
fn a_copy_that_was_not_finished_is_never_used() {
    let dir = tempfile::tempdir().unwrap();
    let config = configure(dir.path());
    let record = |number: usize| Raw {
        id: number.to_string(),
        connector: "generic-alert".into(),
        received_at: 1,
        body: "x".repeat(4000),
    };
    let records: Vec<_> = (0..20_000).map(record).collect();
    let mut store = Store::open(&dir.path().join("db")).unwrap();
    store.append(&records).unwrap();
    drop(store);
    // A whole one from long ago.
    std::fs::create_dir(dir.path().join("backups")).unwrap();
    let old = dir.path().join("backups/db.20200101T000000Z.backup");
    command(&config, "backup", ["--to", old.to_str().unwrap()]);

    let server = Server::start(&config);
    let partial = wait("no copy began", || copies(dir.path(), ".partial").pop());
    server.kill();
    assert!(partial.exists(), "the copy was made before the end");
    assert_eq!(copies(dir.path(), ".backup"), [old.as_path()]);
    verify(&old).unwrap();

    let server = Server::start(&config);
    let new = wait("no copy was made", || {
        let mut copies = copies(dir.path(), ".backup");
        copies.retain(|path| *path != old);
        copies.pop()
    });
    verify(&new).unwrap();
    assert!(copies(dir.path(), ".partial").is_empty());
    server.kill();
}

#[test]
fn a_restored_server_has_what_the_backup_had() {
    let dir = tempfile::tempdir().unwrap();
    let config = configure(dir.path());
    let server = Server::start(&config);
    for id in 0..6 {
        post(&server.address, &id.to_string()).unwrap();
    }
    let get = |server: &Server, path: &str| {
        request(&server.address, &format!("GET /v1/{path}"), API, "").unwrap()
    };
    wait("no incident", || {
        (get(&server, "incidents")[0]["event_count"] == 6).then_some(())
    });
    let paths = ["incidents", "events", "findings", "setup"];
    let all = |server: &Server| paths.map(|path| get(server, path));
    let before = all(&server);
    let copy = dir.path().join("copy");
    command(&config, "backup", ["--to", copy.to_str().unwrap()]);

    // Another one after the copy, which is lost.
    post(&server.address, "later").unwrap();
    wait("not stored", || {
        (get(&server, "events").as_array().unwrap().len() == 7).then_some(())
    });
    server.kill();
    command(&config, "restore", ["--from", copy.to_str().unwrap()]);

    let server = Server::start(&config);
    assert_eq!(all(&server), before);
    let storage = get(&server, "storage");
    let gap = &storage["restorations"][0];
    assert!(gap["backup_at"].as_i64() < gap["restored_at"].as_i64());
    assert_eq!(get(&server, "overview")["restorations"][0], *gap);
    // A sender that repeats it fills the gap.
    assert_eq!(post(&server.address, "later").unwrap()["stored"], 1);
    server.kill();
}

#[test]
fn a_killed_server_loses_and_repeats_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let file = |name: &str| dir.path().join(name);
    configure(dir.path());

    let mut acknowledged = Vec::new();
    let mut unanswered = Vec::new();
    let mut storage = Value::Null;
    for round in 0..ROUNDS {
        let server = Server::start(&file("server.yaml"));
        let stop = AtomicBool::new(false);
        std::thread::scope(|scope| {
            let senders: Vec<_> = (0..SENDERS)
                .map(|sender| {
                    let (stop, address) = (&stop, server.address.clone());
                    scope.spawn(move || {
                        let (mut yes, mut no) = (Vec::new(), Vec::new());
                        for number in 0.. {
                            if stop.load(Ordering::Relaxed) {
                                break;
                            }
                            let id = format!("{round}-{sender}-{number}");
                            match post(&address, &id) {
                                Some(_) => yes.push(id),
                                None => no.push(id),
                            }
                        }
                        (yes, no)
                    })
                })
                .collect();
            std::thread::sleep(Duration::from_millis(150 + 70 * round as u64));
            // A disk without room is another reason why nothing is acknowledged.
            if let Some(now) = request(&server.address, "GET /v1/storage", API, "") {
                storage = now;
            }
            server.kill();
            stop.store(true, Ordering::Relaxed);
            for sender in senders {
                let (yes, no) = sender.join().unwrap();
                acknowledged.extend(yes);
                // The rest never reached a server.
                unanswered.extend(no.into_iter().take(1));
            }
        });
    }
    assert!(
        acknowledged.len() > 100,
        "{} acknowledged: {storage}",
        acknowledged.len()
    );

    // The sender repeats what was not answered, and here all the rest too.
    let server = Server::start(&file("server.yaml"));
    for id in &unanswered {
        post(&server.address, id).unwrap();
    }
    for id in &acknowledged {
        let answer = post(&server.address, id).unwrap();
        assert_eq!(answer["duplicates"], 1, "{id} was acknowledged and lost");
    }

    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        let status = request(&server.address, "GET /v1/status", API, "").unwrap();
        if status["counts"]["pending"] == 0 {
            break;
        }
        assert!(Instant::now() < deadline, "{status}");
        std::thread::sleep(Duration::from_millis(50));
    }

    let mut stored = Vec::new();
    let mut after = 0;
    loop {
        let head = format!("GET /v1/events?after={after}");
        let page = request(&server.address, &head, API, "").unwrap();
        let Some(last) = page.as_array().unwrap().last() else {
            break;
        };
        after = last["seq"].as_i64().unwrap();
        for row in page.as_array().unwrap() {
            stored.push(row["event"]["id"].as_str().unwrap().to_owned());
        }
    }
    let mut sent: Vec<_> = acknowledged
        .iter()
        .chain(&unanswered)
        .map(|id| format!("generic-alert:id:{id}"))
        .collect();
    sent.sort_unstable();
    stored.sort_unstable();
    assert_eq!(stored, sent);

    // All records come from one address: they are one finding, with every one.
    loop {
        let findings = request(&server.address, "GET /v1/findings", API, "").unwrap();
        assert!(findings.as_array().unwrap().len() <= 1, "{findings}");
        if findings[0]["event_count"] == sent.len() {
            break;
        }
        assert!(Instant::now() < deadline, "{findings}");
        std::thread::sleep(Duration::from_millis(200));
    }
    server.kill();
}

fn post(address: &str, id: &str) -> Option<Value> {
    let body = json!({"id": id, "message": "Failed login", "source_ip": "192.0.2.1"}).to_string();
    request(
        address,
        "POST /v1/connectors/generic-alert/records",
        SENDER,
        &body,
    )
}
