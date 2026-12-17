//! The whole approval path as a deployment wires it: a guard, the approval
//! console, a journal behind a tee, and the replay that reads it back.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use pasu_analyze::Input;
use pasu_audit::{JournalSink, MemorySink};
use pasu_core::{AuditSink, Event, EventKind, Guard, RuleEngine, Verdict};
use pasu_correlation::{analyze, Analysis, Approval, Limits, Outcome, Trust};
use pasu_events::{Refusal, ResponseKind};
use pasu_journal::Finding;
use pasu_ui::{approvers, Actor, Answer, AppState, Approvers, UiApprover};
use tokio::task::JoinHandle;

struct Policy;

impl RuleEngine for Policy {
    fn evaluate(&self, event: &Event) -> Verdict {
        match &event.kind {
            EventKind::ToolCall { name, .. } if name == "read" => Verdict::Allow,
            EventKind::ToolCall { name, .. } if name == "rm" => Verdict::Deny("policy".into()),
            _ => Verdict::Ask("moves money".into()),
        }
    }
}

fn tool(name: &str) -> Event {
    Event {
        kind: EventKind::ToolCall {
            name: name.into(),
            input: r#"{"token":"synthetic-secret"}"#.into(),
        },
    }
}

struct Stack {
    dir: tempfile::TempDir,
    guard: Arc<Guard<Policy, UiApprover>>,
    state: AppState,
    journal: Arc<JournalSink>,
    lines: Arc<MemorySink>,
    registry: Approvers,
    /// `(token, registry entry)` per approver, in the order given.
    issued: Vec<(String, String)>,
}

impl Stack {
    fn new(names: &[&str], timeout: Duration) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let issued: Vec<_> = names
            .iter()
            .map(|name| {
                let credential = approvers::issue(name).unwrap();
                (credential.token, credential.entry)
            })
            .collect();
        let stack_registry = dir.path().join("approvers.yaml");
        std::fs::write(&stack_registry, registry_text(&issued, names.len())).unwrap();
        let registry = Approvers::from_path(&stack_registry).unwrap();
        let approver = UiApprover::identified(registry.clone(), timeout);
        let state = approver.state();
        let lines = Arc::new(MemorySink::default());
        let (sink, journal) = pasu_audit::add_journal(
            Some(lines.clone() as Arc<dyn AuditSink>),
            dir.path().join("journal.db"),
            10_000,
            "pasu-proxy",
        )
        .unwrap();
        let guard = Arc::new(Guard::with_approver(Policy, approver, "llm-proxy").with_sink(sink));
        Self {
            dir,
            guard,
            state,
            journal,
            lines,
            registry,
            issued,
        }
    }

    fn journal_path(&self) -> PathBuf {
        self.dir.path().join("journal.db")
    }

    /// Keep only the first `keep` approvers in the registry file.
    fn register_first(&self, keep: usize) {
        let path = self.dir.path().join("approvers.yaml");
        std::fs::write(path, registry_text(&self.issued, keep)).unwrap();
    }

    fn actor(&self, index: usize) -> Actor {
        self.registry.authenticate(&self.issued[index].0).unwrap()
    }

    /// Start a decision about `call` and return once its request is waiting.
    async fn ask(&self, call: &str) -> (JoinHandle<Verdict>, String) {
        let before: Vec<String> = self.waiting();
        let guard = self.guard.clone();
        let call_id = call.to_string();
        let handle =
            tokio::spawn(async move { guard.decide_call(&tool("pay"), Some(&call_id)).await });
        loop {
            if let Some(new) = self.waiting().into_iter().find(|key| !before.contains(key)) {
                return (handle, new);
            }
            tokio::task::yield_now().await;
        }
    }

    fn waiting(&self) -> Vec<String> {
        self.state
            .waiting()
            .into_iter()
            .map(|w| w.request)
            .collect()
    }

    /// Stop the journal writer and replay what it stored.
    fn replay(&self) -> (Input, Analysis) {
        self.journal.finish().unwrap();
        let mut input = Input::default();
        input.read_journal(&self.journal_path()).unwrap();
        let analysis = analyze(&input.records, Trust::default(), Limits::default());
        (input, analysis)
    }

    fn audit_lines(&self) -> Vec<String> {
        self.lines
            .records()
            .iter()
            .map(|record| serde_json::to_string(record).unwrap())
            .collect()
    }
}

fn registry_text(issued: &[(String, String)], keep: usize) -> String {
    let entries: String = issued[..keep]
        .iter()
        .map(|(_, entry)| entry.as_str())
        .collect();
    if entries.is_empty() {
        "approvers: []\n".to_string()
    } else {
        format!("approvers:\n{entries}")
    }
}

fn by_call<'a>(analysis: &'a Analysis, call: &str) -> &'a Approval {
    analysis
        .approvals
        .iter()
        .find(|a| a.call.as_deref() == Some(call))
        .unwrap_or_else(|| panic!("no approval for {call}"))
}

fn files_under(dir: &Path) -> Vec<PathBuf> {
    std::fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect()
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack
        .windows(needle.len())
        .any(|window| window == needle)
}

/// Every way a request ends, through one guard, read back from its journal.
#[tokio::test(flavor = "multi_thread")]
async fn each_ending_is_decided_stored_and_replayed_as_what_it_was() {
    let stack = Stack::new(&["alice", "bob"], Duration::from_millis(400));
    let (alice, bob) = (stack.actor(0), stack.actor(1));

    assert_eq!(stack.guard.decide(&tool("read")).await, Verdict::Allow);
    assert!(matches!(
        stack.guard.decide(&tool("rm")).await,
        Verdict::Deny(_)
    ));

    // 1. Approved by a registered approver.
    let (pending, key) = stack.ask("call_1").await;
    assert_eq!(stack.state.answer(&key, true, &alice), Answer::Applied);
    assert_eq!(pending.await.unwrap(), Verdict::Allow);

    // 2. Denied by one.
    let (pending, key) = stack.ask("call_2").await;
    assert_eq!(stack.state.answer(&key, false, &bob), Answer::Applied);
    assert_eq!(
        pending.await.unwrap(),
        Verdict::Deny("denied by approver (HITL): moves money".into())
    );

    // 3. Nobody answers in time.
    let (pending, key) = stack.ask("call_3").await;
    assert_eq!(
        pending.await.unwrap(),
        Verdict::Deny("approval expired (HITL): moves money".into())
    );
    // An answer after the expiry finds nothing and changes nothing.
    assert_eq!(stack.state.answer(&key, true, &alice), Answer::Unknown);

    // 4. The caller goes away while the request waits.
    let (pending, key) = stack.ask("call_4").await;
    pending.abort();
    let _ = pending.await;
    assert!(stack.waiting().is_empty());
    assert_eq!(stack.state.answer(&key, true, &alice), Answer::Unknown);

    // 5. A yes by queue number names nobody.
    let (pending, _) = stack.ask("call_5").await;
    let (number, _) = stack.state.list().remove(0);
    assert!(stack.state.decide(number, true));
    assert_eq!(
        pending.await.unwrap(),
        Verdict::Deny("approval not accepted, approver not identified (HITL): moves money".into())
    );

    // 6. An approver removed from the registry after signing in.
    let (pending, key) = stack.ask("call_6").await;
    stack.register_first(1);
    assert_eq!(stack.state.answer(&key, true, &bob), Answer::NotCurrent);
    assert_eq!(
        stack.waiting(),
        std::slice::from_ref(&key),
        "the request is still waiting"
    );
    assert_eq!(stack.state.answer(&key, true, &alice), Answer::Applied);
    assert_eq!(pending.await.unwrap(), Verdict::Allow);

    let (input, analysis) = stack.replay();
    assert!(analysis.notes.is_empty(), "{:?}", analysis.notes);
    assert_eq!(analysis.approvals.len(), 6);

    let seen = |call: &str| {
        let a = by_call(&analysis, call);
        (a.outcome, a.response, a.actor.as_deref(), a.refusal)
    };
    use Outcome::{Allowed, Denied, Unanswered};
    assert_eq!(
        seen("call_1"),
        (Allowed, Some(ResponseKind::Approved), Some("alice"), None)
    );
    assert_eq!(
        seen("call_2"),
        (Denied, Some(ResponseKind::Denied), Some("bob"), None)
    );
    assert_eq!(
        seen("call_3"),
        (Denied, Some(ResponseKind::Expired), None, None)
    );
    // No answer was written, and no reason for that is made up.
    assert_eq!(seen("call_4"), (Unanswered, None, None, None));
    assert_eq!(by_call(&analysis, "call_4").answer, None);
    assert_eq!(
        seen("call_5"),
        (
            Denied,
            Some(ResponseKind::Approved),
            None,
            Some(Refusal::ActorUnidentified)
        )
    );
    assert_eq!(
        seen("call_6"),
        (Allowed, Some(ResponseKind::Approved), Some("alice"), None)
    );

    // Approval decisions are version 3 and the two automatic ones stay 2.
    let versions = |approval: bool| -> Vec<u16> {
        input
            .records
            .iter()
            .filter(|r| r.approval.is_some() == approval)
            .map(|r| r.version)
            .collect()
    };
    assert_eq!(versions(false), [2, 2]);
    assert_eq!(versions(true), [3; 11]);
    assert_eq!(input.chains[0].finding, Finding::Intact);

    // The JSONL line keeps its four fields, with or without an approval.
    let lines = stack.audit_lines();
    assert_eq!(lines.len(), 13);
    for line in &lines {
        let value: serde_json::Value = serde_json::from_str(line).unwrap();
        let mut keys: Vec<_> = value.as_object().unwrap().keys().cloned().collect();
        keys.sort();
        assert_eq!(keys, ["layer", "reason", "subject", "verdict"], "{line}");
    }

    // No token, digest, tool argument or reason text reached a stored file.
    let stored: Vec<u8> = files_under(stack.dir.path())
        .into_iter()
        .filter(|path| path.file_name().unwrap() != "approvers.yaml")
        .flat_map(|path| std::fs::read(path).unwrap())
        .collect();
    assert!(
        contains(&stored, b"alice"),
        "the approver identifier is stored"
    );
    for (token, entry) in &stack.issued {
        let digest = entry.rsplit(' ').next().unwrap().trim();
        assert!(!contains(&stored, token.as_bytes()));
        assert!(!contains(&stored, digest.as_bytes()));
        assert!(!lines.concat().contains(token) && !lines.concat().contains(digest));
    }
    assert!(!contains(&stored, b"synthetic-secret"));
    assert!(!contains(&stored, b"moves money"));
}

/// Two requests carry the same provider call identifier and are answered in
/// the opposite order. Each caller gets the answer to its own request.
#[tokio::test(flavor = "multi_thread")]
async fn answers_in_reverse_order_reach_their_own_requests() {
    let stack = Stack::new(&["alice", "bob"], Duration::from_secs(10));
    let (alice, bob) = (stack.actor(0), stack.actor(1));
    let (first, first_key) = stack.ask("call_1").await;
    let (second, second_key) = stack.ask("call_1").await;
    assert_ne!(first_key, second_key);

    assert_eq!(stack.state.answer(&second_key, true, &bob), Answer::Applied);
    assert_eq!(second.await.unwrap(), Verdict::Allow);
    assert_eq!(
        stack.state.answer(&first_key, false, &alice),
        Answer::Applied
    );
    assert!(matches!(first.await.unwrap(), Verdict::Deny(_)));

    let (_, analysis) = stack.replay();
    let found = |key: &str| {
        analysis
            .approvals
            .iter()
            .find(|a| a.request == key)
            .unwrap()
    };
    assert_eq!(found(&first_key).outcome, Outcome::Denied);
    assert_eq!(found(&first_key).actor.as_deref(), Some("alice"));
    assert_eq!(found(&second_key).outcome, Outcome::Allowed);
    assert_eq!(found(&second_key).actor.as_deref(), Some("bob"));
    assert!(analysis.notes.is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_second_answer_is_refused_and_one_answer_is_stored() {
    let stack = Stack::new(&["alice", "bob"], Duration::from_secs(10));
    let (alice, bob) = (stack.actor(0), stack.actor(1));
    let (pending, key) = stack.ask("call_1").await;
    assert_eq!(stack.state.answer(&key, false, &alice), Answer::Applied);
    assert_eq!(stack.state.answer(&key, true, &bob), Answer::Unknown);
    assert!(matches!(pending.await.unwrap(), Verdict::Deny(_)));

    let (input, analysis) = stack.replay();
    assert_eq!(input.records.len(), 2);
    assert_eq!(analysis.approvals.len(), 1);
    assert_eq!(analysis.approvals[0].actor.as_deref(), Some("alice"));
    assert!(analysis.notes.is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn with_no_approver_registered_the_request_is_denied_at_once_and_stored_as_failed() {
    let stack = Stack::new(&[], Duration::from_secs(600));
    let verdict = tokio::time::timeout(
        Duration::from_secs(5),
        stack.guard.decide_call(&tool("pay"), Some("call_1")),
    )
    .await
    .expect("refused without waiting");
    assert_eq!(
        verdict,
        Verdict::Deny("approval failed (HITL): moves money".into())
    );
    let (_, analysis) = stack.replay();
    let only = by_call(&analysis, "call_1");
    assert_eq!(only.outcome, Outcome::Denied);
    assert_eq!(
        (only.response, only.actor.clone()),
        (Some(ResponseKind::Error), None)
    );
}

/// A journal written now, read together with records of the earlier wire
/// versions and a four-field audit line.
#[tokio::test(flavor = "multi_thread")]
async fn records_of_every_version_replay_together_and_keep_their_bytes() {
    let stack = Stack::new(&["alice"], Duration::from_secs(10));
    let (pending, key) = stack.ask("call_1").await;
    assert_eq!(
        stack.state.answer(&key, true, &stack.actor(0)),
        Answer::Applied
    );
    assert_eq!(pending.await.unwrap(), Verdict::Allow);

    let v1 = r#"{"version":1,"source":"audit","id":"old-1","evidence":"ref:1","occurred":{"clock":"unix","ns":5,"precision_ns":1},"collected":{"clock":"unix","ns":5,"precision_ns":1},"quality":"observed","kind":"decision","verdict":"allow"}"#;
    let v2 = r#"{"version":2,"source":"pasu-proxy-old","id":"1-0","evidence":"sha256:00","occurred":{"clock":"unix","ns":7,"precision_ns":1000},"collected":{"clock":"unix","ns":7,"precision_ns":1000},"quality":"observed","kind":"decision","verdict":"deny","target":{"tool":"rm"},"cause":{"source":"gen_ai.tool.call","id":"call_0"}}"#;
    let four = r#"{"layer":"llm-proxy","subject":"read","verdict":"allow","reason":null}"#;
    let events = stack.dir.path().join("events.jsonl");
    std::fs::write(&events, format!("{four}\n{v1}\n{v2}\n")).unwrap();

    stack.journal.finish().unwrap();
    let mut input = Input::default();
    input.read_events(&events).unwrap();
    input.read_journal(&stack.journal_path()).unwrap();
    assert_eq!(
        (input.records.len(), input.legacy, input.rejected),
        (4, 1, 0)
    );
    let versions: Vec<u16> = input.records.iter().map(|r| r.version).collect();
    assert_eq!(versions, [1, 2, 3, 3]);

    // Read and written again, an older record gains no newer field.
    for (line, record) in [v1, v2].iter().zip(&input.records) {
        let again = serde_json::to_value(record).unwrap();
        let original: serde_json::Value = serde_json::from_str(line).unwrap();
        assert_eq!(again, original);
    }

    let expected = analyze(&input.records, Trust::default(), Limits::default());
    assert_eq!(expected.approvals.len(), 1);
    assert_eq!(expected.approvals[0].actor.as_deref(), Some("alice"));
    let mut reversed = input.records.clone();
    reversed.reverse();
    assert_eq!(
        analyze(&reversed, Trust::default(), Limits::default()),
        expected
    );
}

/// The console over HTTP: a session the browser invents answers nothing, and
/// no response repeats a credential.
#[tokio::test(flavor = "multi_thread")]
async fn an_invented_session_answers_nothing_and_no_page_repeats_a_credential() {
    use axum::body::Body;
    use axum::http::{header, Request, StatusCode};
    use tower::ServiceExt;

    const ADDR: &str = "127.0.0.1:8789";
    let stack = Stack::new(&["alice"], Duration::from_secs(10));
    let access = pasu_ui::Access::generate().unwrap();
    let url = access.login_url(ADDR.parse().unwrap());
    let ui_token = url.split_once("token=").unwrap().1.to_string();
    let app = pasu_ui::router(stack.state.clone(), pasu_ui::AuditFeed::new(8), access);
    let (pending, key) = stack.ask("call_1").await;

    let send = |method: &str, path: &str, cookies: String, body: String| {
        let app = app.clone();
        let request = Request::builder()
            .method(method)
            .uri(path)
            .header(header::HOST, ADDR)
            .header(header::ORIGIN, format!("http://{ADDR}"))
            .header(header::COOKIE, cookies)
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from(body))
            .unwrap();
        async move {
            let response = app.oneshot(request).await.unwrap();
            let status = response.status();
            let headers = format!("{:?}", response.headers());
            let body = axum::body::to_bytes(response.into_body(), 1 << 20)
                .await
                .unwrap();
            (status, headers + &String::from_utf8_lossy(&body))
        }
    };
    let shared = format!("pasu_ui={ui_token}");
    let mut seen = String::new();

    // A real sign-in, then the pages an approver sees.
    let (status, text) = send(
        "POST",
        "/approver",
        shared.clone(),
        format!("token={}", stack.issued[0].0),
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    let session = text
        .split_once("pasu_approver=")
        .unwrap()
        .1
        .split(';')
        .next()
        .unwrap()
        .to_string();
    // With a real session open, a value the browser made up still answers
    // nothing: neither the approver's name, the request key, the UI token
    // nor no session at all.
    for forged in [
        "pasu_approver=alice",
        &format!("pasu_approver={key}"),
        "other=1",
    ] {
        let cookies = format!("{shared}; {forged}");
        let (status, text) = send(
            "POST",
            "/decision",
            cookies,
            format!("id={key}&approve=true"),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        seen.push_str(&text);
    }
    assert_eq!(
        stack.waiting(),
        std::slice::from_ref(&key),
        "nothing was consumed"
    );

    let cookies = format!("{shared}; pasu_approver={session}");
    for path in ["/", "/audit"] {
        let (status, text) = send("GET", path, cookies.clone(), String::new()).await;
        assert_eq!(status, StatusCode::OK);
        assert!(!text.contains(&session), "{path} repeats the session value");
        seen.push_str(&text);
    }
    let (status, text) = send(
        "POST",
        "/decision",
        cookies,
        format!("id={key}&approve=true"),
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    seen.push_str(&text);
    assert_eq!(pending.await.unwrap(), Verdict::Allow);

    let digest = stack.issued[0].1.rsplit(' ').next().unwrap().trim();
    assert!(
        !seen.contains(&stack.issued[0].0),
        "an approver token was repeated"
    );
    assert!(!seen.contains(digest));
    assert!(!seen.contains(&ui_token));
    assert!(!seen.contains("synthetic-secret"));

    let (_, analysis) = stack.replay();
    assert_eq!(analysis.approvals[0].actor.as_deref(), Some("alice"));
}
