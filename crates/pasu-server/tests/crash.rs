//! The program is killed while it receives and correlates. Every record
//! that was acknowledged is there once afterwards, in one finding.
#![cfg(unix)]

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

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

#[test]
fn a_killed_server_loses_and_repeats_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let file = |name: &str| dir.path().join(name);
    std::fs::write(file("api"), API).unwrap();
    std::fs::write(file("sender"), SENDER).unwrap();
    let bundle = Path::new(env!("CARGO_MANIFEST_DIR")).join("connectors/generic-alert");
    let config = json!({
        "listen": "127.0.0.1:0", "database": "db", "api_token_file": "api",
        "connectors": [{"bundle": bundle, "token_file": "sender"}],
    });
    std::fs::write(file("server.yaml"), config.to_string()).unwrap();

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
