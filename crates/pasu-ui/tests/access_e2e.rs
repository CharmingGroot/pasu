//! The UI must answer only to the operator.
//!
//! The kernel layer always lets loopback through, so the agent being guarded
//! can reach this port. Before the access token, one guessed form post
//! approved the agent's own pending `Ask` — the first test here is that attack,
//! and it passed against the old router.

use std::time::Duration;

use axum::body::Body;
use axum::http::{header, Request, StatusCode};
use axum::Router;
use pasu_core::{
    ApprovalRequest, ApprovalResponse, Approver, Event, EventKind, Guard, ResponseKind, RuleEngine,
    Verdict,
};
use pasu_ui::dashboard::{EgressAdmin, EgressUi};
use pasu_ui::{approvers, router, router_with_dashboard, Access, Approvers, AuditFeed, UiApprover};
use tower::ServiceExt;

const ADDR: &str = "127.0.0.1:8789";

fn token(access: &Access) -> String {
    let url = access.login_url(ADDR.parse().unwrap());
    url.split_once("token=").unwrap().1.to_string()
}

struct AskEverything;

impl RuleEngine for AskEverything {
    fn evaluate(&self, _event: &Event) -> Verdict {
        Verdict::Ask("moves money".into())
    }
}

/// Hands the guard's request to the UI and keeps what came back.
#[derive(Clone)]
struct Recording {
    ui: UiApprover,
    seen: std::sync::Arc<std::sync::Mutex<Vec<ApprovalResponse>>>,
}

impl Approver for Recording {
    async fn approve(&self, reason: &str) -> bool {
        self.ui.approve(reason).await
    }

    async fn respond(&self, request: &ApprovalRequest<'_>) -> ApprovalResponse {
        let response = self.ui.respond(request).await;
        self.seen.lock().unwrap().push(response.clone());
        response
    }
}

struct Console {
    app: Router,
    approver: Recording,
    access: Access,
    /// One approver token per registered name.
    tokens: Vec<String>,
}

fn console(names: &[&str], timeout: Duration) -> Console {
    let issued: Vec<_> = names.iter().map(|n| approvers::issue(n).unwrap()).collect();
    let entries: String = issued.iter().map(|c| c.entry.as_str()).collect();
    let registry = Approvers::from_yaml(&format!("approvers:\n{entries}")).unwrap();
    let ui = UiApprover::identified(registry, timeout);
    let access = Access::generate().unwrap();
    Console {
        app: router(ui.state(), AuditFeed::new(8), access.clone()),
        approver: Recording {
            ui,
            seen: Default::default(),
        },
        access,
        tokens: issued.into_iter().map(|c| c.token).collect(),
    }
}

fn setup() -> Console {
    console(&["alice"], Duration::from_millis(300))
}

impl Console {
    fn ui_cookie(&self) -> String {
        format!("pasu_ui={}", token(&self.access))
    }

    fn post(
        &self,
        path: &str,
        cookie: Option<&str>,
        origin: Option<&str>,
        body: String,
    ) -> Request<Body> {
        let mut b = Request::post(path)
            .header(header::HOST, ADDR)
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded");
        if let Some(c) = cookie {
            b = b.header(header::COOKIE, c);
        }
        if let Some(o) = origin {
            b = b.header(header::ORIGIN, o);
        }
        b.body(Body::from(body)).unwrap()
    }

    /// Sign in with an approver token; the cookies to send afterwards.
    async fn sign_in(&self, approver_token: &str) -> Option<String> {
        let req = self.post(
            "/approver",
            Some(&self.ui_cookie()),
            Some(&format!("http://{ADDR}")),
            format!("token={approver_token}"),
        );
        let resp = self.app.clone().oneshot(req).await.unwrap();
        let session = resp.headers().get(header::SET_COOKIE)?.to_str().unwrap();
        assert!(session.contains("SameSite=Strict") && session.contains("HttpOnly"));
        assert!(
            !session.contains(approver_token),
            "the cookie is not the token"
        );
        let session = session.split(';').next().unwrap();
        Some(format!("{}; {session}", self.ui_cookie()))
    }

    /// The key of the one waiting request, read from the page as `cookies` see it.
    async fn waiting_key(&self, cookies: &str) -> String {
        let req = Request::get("/")
            .header(header::HOST, ADDR)
            .header(header::COOKIE, cookies)
            .body(Body::empty())
            .unwrap();
        let resp = self.app.clone().oneshot(req).await.unwrap();
        let body = axum::body::to_bytes(resp.into_body(), 1 << 20)
            .await
            .unwrap();
        let html = String::from_utf8(body.to_vec()).unwrap();
        let rest = html.split_once("name=id value=\"").expect("answer form").1;
        rest.split_once('"').unwrap().0.to_string()
    }

    fn answer(
        &self,
        cookies: Option<&str>,
        origin: Option<&str>,
        key: &str,
        approve: bool,
    ) -> Request<Body> {
        self.post(
            "/decision",
            cookies,
            origin,
            format!("id={key}&approve={approve}"),
        )
    }
}

/// Ask through a guard with its default settings, run `act` while the request
/// waits, and report the verdict and the UI's response.
async fn ask_then<F, Fut>(console: &Console, act: F) -> (StatusCode, Verdict, ApprovalResponse)
where
    F: FnOnce() -> Fut,
    Fut: std::future::Future<Output = StatusCode>,
{
    let guard = Guard::with_approver(AskEverything, console.approver.clone(), "app");
    let pending = tokio::spawn(async move {
        let event = Event {
            kind: EventKind::ToolCall {
                name: "pay".into(),
                input: "{}".into(),
            },
        };
        guard.decide(&event).await
    });
    while console.approver.ui.state().list().is_empty() {
        tokio::task::yield_now().await;
    }
    let status = act().await;
    let verdict = pending.await.unwrap();
    let response = console.approver.seen.lock().unwrap().pop().unwrap();
    (status, verdict, response)
}

async fn send(console: &Console, req: Request<Body>) -> StatusCode {
    console.app.clone().oneshot(req).await.unwrap().status()
}

fn origin() -> String {
    format!("http://{ADDR}")
}

#[tokio::test]
async fn a_post_without_the_token_cannot_approve() {
    let c = setup();
    let (status, verdict, response) = ask_then(&c, || async {
        send(&c, c.answer(None, None, "0", true)).await
    })
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert!(
        matches!(verdict, Verdict::Deny(_)),
        "the agent approved its own Ask"
    );
    assert_eq!(response.kind, ResponseKind::Expired);
}

#[tokio::test]
async fn a_wrong_token_cannot_approve() {
    let c = setup();
    let (status, verdict, _) = ask_then(&c, || async {
        send(&c, c.answer(Some("pasu_ui=00000000"), None, "0", true)).await
    })
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert!(matches!(verdict, Verdict::Deny(_)));
}

/// The shared UI token opens the console. It does not answer: before approver
/// credentials this exact request approved.
#[tokio::test]
async fn the_shared_ui_token_alone_cannot_answer_and_leaves_the_request_waiting() {
    let c = setup();
    let alice = c.sign_in(&c.tokens[0]).await.unwrap();
    for approve in [true, false] {
        let (status, verdict, response) = ask_then(&c, || async {
            let key = c.waiting_key(&alice).await;
            let shared = c.ui_cookie();
            let status = send(&c, c.answer(Some(&shared), Some(&origin()), &key, approve)).await;
            // Refused without consuming the request: it is still listed.
            assert_eq!(c.approver.ui.state().list().len(), 1);
            status
        })
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert!(matches!(verdict, Verdict::Deny(_)));
        assert_eq!(response, ApprovalResponse::new(ResponseKind::Expired));
    }
}

#[tokio::test]
async fn a_signed_in_approver_decides_and_is_named() {
    let c = console(&["alice", "bob"], Duration::from_secs(5));
    let bob = c.sign_in(&c.tokens[1]).await.unwrap();
    for (approve, kind) in [
        (true, ResponseKind::Approved),
        (false, ResponseKind::Denied),
    ] {
        let (status, verdict, response) = ask_then(&c, || async {
            let key = c.waiting_key(&bob).await;
            send(&c, c.answer(Some(&bob), Some(&origin()), &key, approve)).await
        })
        .await;
        assert_eq!(status, StatusCode::SEE_OTHER);
        assert_eq!(matches!(verdict, Verdict::Allow), approve);
        assert_eq!(response, ApprovalResponse::new(kind).by("bob"));
    }
}

#[tokio::test]
async fn an_unregistered_approver_token_starts_no_session() {
    let c = setup();
    assert!(c.sign_in("0000").await.is_none());
    // Neither does the shared UI token, nor a registered token's digest.
    assert!(c.sign_in(&token(&c.access)).await.is_none());
    let req = c.post(
        "/approver",
        Some(&c.ui_cookie()),
        Some(&origin()),
        "token=0000".into(),
    );
    assert_eq!(send(&c, req).await, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn an_invented_session_cannot_answer() {
    let c = setup();
    let alice = c.sign_in(&c.tokens[0]).await.unwrap();
    let (status, verdict, _) = ask_then(&c, || async {
        let key = c.waiting_key(&alice).await;
        let forged = format!("{}; pasu_approver=alice", c.ui_cookie());
        send(&c, c.answer(Some(&forged), Some(&origin()), &key, true)).await
    })
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(matches!(verdict, Verdict::Deny(_)));
}

#[tokio::test]
async fn signing_out_ends_the_right_to_answer() {
    let c = setup();
    let alice = c.sign_in(&c.tokens[0]).await.unwrap();
    let (status, verdict, _) = ask_then(&c, || async {
        let key = c.waiting_key(&alice).await;
        let out = c.post(
            "/approver/out",
            Some(&alice),
            Some(&origin()),
            String::new(),
        );
        assert_eq!(send(&c, out).await, StatusCode::SEE_OTHER);
        send(&c, c.answer(Some(&alice), Some(&origin()), &key, true)).await
    })
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(matches!(verdict, Verdict::Deny(_)));
}

/// A form rendered for a request that is gone, such as one from before a
/// restart, changes nothing.
#[tokio::test]
async fn an_answer_to_a_request_that_is_not_waiting_changes_nothing() {
    let c = console(&["alice"], Duration::from_millis(300));
    let alice = c.sign_in(&c.tokens[0]).await.unwrap();
    let (status, verdict, response) = ask_then(&c, || async {
        // The queue number of the waiting request is not its key.
        send(&c, c.answer(Some(&alice), Some(&origin()), "0", true)).await
    })
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert!(matches!(verdict, Verdict::Deny(_)));
    assert_eq!(response.kind, ResponseKind::Expired);
}

#[tokio::test]
async fn a_second_answer_does_not_replace_the_first() {
    let c = console(&["alice", "bob"], Duration::from_secs(5));
    let alice = c.sign_in(&c.tokens[0]).await.unwrap();
    let bob = c.sign_in(&c.tokens[1]).await.unwrap();
    let (status, verdict, response) = ask_then(&c, || async {
        let key = c.waiting_key(&alice).await;
        assert_eq!(
            send(&c, c.answer(Some(&alice), Some(&origin()), &key, false)).await,
            StatusCode::SEE_OTHER
        );
        send(&c, c.answer(Some(&bob), Some(&origin()), &key, true)).await
    })
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert!(matches!(verdict, Verdict::Deny(_)));
    assert_eq!(
        response,
        ApprovalResponse::new(ResponseKind::Denied).by("alice")
    );
}

/// A page on another site that somehow carries the cookies (a browser that
/// ignores `SameSite`) is still refused on the `Origin`.
#[tokio::test]
async fn a_cross_site_post_is_refused_even_with_the_cookies() {
    let c = setup();
    let alice = c.sign_in(&c.tokens[0]).await.unwrap();
    let (status, verdict, _) = ask_then(&c, || async {
        let key = c.waiting_key(&alice).await;
        send(
            &c,
            c.answer(Some(&alice), Some("https://evil.example"), &key, true),
        )
        .await
    })
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert!(matches!(verdict, Verdict::Deny(_)));
    let cross = c.post(
        "/approver",
        Some(&c.ui_cookie()),
        Some("https://evil.example"),
        format!("token={}", c.tokens[0]),
    );
    assert_eq!(send(&c, cross).await, StatusCode::UNAUTHORIZED);
}

/// With nobody registered the request is refused at once, and the queue
/// number path cannot approve either.
#[tokio::test]
async fn with_no_approver_registered_every_ask_is_denied() {
    let c = console(&[], Duration::from_secs(600));
    let guard = Guard::with_approver(AskEverything, c.approver.clone(), "app");
    let event = Event {
        kind: EventKind::ToolCall {
            name: "pay".into(),
            input: "{}".into(),
        },
    };
    let verdict = tokio::time::timeout(Duration::from_secs(5), guard.decide(&event))
        .await
        .expect("refused without waiting for the timeout");
    assert_eq!(
        verdict,
        Verdict::Deny("approval failed (HITL): moves money".into())
    );
}

#[tokio::test]
async fn approving_by_queue_number_is_not_an_approval() {
    let c = console(&["alice"], Duration::from_secs(5));
    let (_, verdict, response) = ask_then(&c, || async {
        let state = c.approver.ui.state();
        let (id, _) = state.list()[0].clone();
        assert!(state.decide(id, true));
        StatusCode::OK
    })
    .await;
    assert_eq!(response, ApprovalResponse::new(ResponseKind::Approved));
    assert_eq!(
        verdict,
        Verdict::Deny("approval not accepted, approver not identified (HITL): moves money".into())
    );
}

#[tokio::test]
async fn opening_the_login_url_sets_a_strict_cookie_and_drops_the_token() {
    let Console { app, access, .. } = setup();
    let req = Request::get(format!("/?token={}", token(&access)))
        .header(header::HOST, ADDR)
        .body(Body::empty())
        .unwrap();
    let resp = app.oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    let cookie = resp.headers()[header::SET_COOKIE].to_str().unwrap();
    assert!(cookie.contains("SameSite=Strict") && cookie.contains("HttpOnly"));
    assert_eq!(resp.headers()[header::LOCATION], "/");
}

#[tokio::test]
async fn reading_the_audit_view_needs_the_token_too() {
    let Console { app, .. } = setup();
    let req = Request::get("/audit")
        .header(header::HOST, ADDR)
        .body(Body::empty())
        .unwrap();
    assert_eq!(
        app.oneshot(req).await.unwrap().status(),
        StatusCode::UNAUTHORIZED
    );
}

/// The dashboard edits the kernel allowlist; the same attack there would open
/// egress to anywhere.
#[tokio::test]
async fn the_egress_allowlist_cannot_be_edited_without_the_token() {
    let approver = UiApprover::new();
    let egress = EgressUi::new(EgressAdmin::new("/nonexistent.sock"), None);
    let app = router_with_dashboard(
        approver.state(),
        AuditFeed::new(8),
        Some(egress),
        Access::generate().unwrap(),
    );
    let req = Request::post("/egress/allow")
        .header(header::HOST, ADDR)
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(Body::from("ip=203.0.113.9"))
        .unwrap();
    assert_eq!(
        app.oneshot(req).await.unwrap().status(),
        StatusCode::UNAUTHORIZED
    );
}
