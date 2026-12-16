//! End-to-end HITL: a tool call that the policy marks `ask` is held at the
//! proxy until a human decides in the UI, and the decision actually changes
//! what the caller gets.
//!
//! 두 계층(proxy·ui)은 각자 단위 테스트가 있었지만 **이음매**는 비어 있었다.
//! `Verdict::Ask` → UI 대기열 등록 → 승인/거부 → 요청 진행/차단으로 이어지는
//! 왕복 전체를 여기서 검증한다.

use std::sync::Arc;
use std::time::Duration;

use axum::{
    body::Body,
    http::{HeaderMap, Request, StatusCode},
    response::IntoResponse,
    routing::post,
    Json, Router,
};
use pasu_core::{Guard, VerdictKind};
use pasu_proxy::{router, Judge, Provider, ProxyState};
use pasu_rules::RulesetEngine;
use pasu_ui::{approvers, Actor, Approvers, AuditFeed, UiApprover};
use tower::ServiceExt;

// `ask` 규칙이 있는 운영형 룰셋. 나머지는 fail-closed.
const RULES: &str = r#"
rules:
  - name: ask-transfer
    match: { tool: transfer_funds }
    action: ask
    reason: moves money
  - name: allow-search
    match: { tool: web_search }
    action: allow
default: deny
"#;

async fn mock_completions(headers: HeaderMap) -> impl IntoResponse {
    let tool = headers
        .get("x-test-tool")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("web_search")
        .to_string();
    Json(serde_json::json!({
        "choices": [ { "message": { "role": "assistant", "tool_calls": [
            { "id": "c1", "type": "function",
              "function": { "name": tool, "arguments": "{}" } }
        ] } } ]
    }))
}

async fn spawn_mock_upstream() -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind mock");
    let addr = listener.local_addr().expect("addr");
    let app = Router::new().route("/v1/chat/completions", post(mock_completions));
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    format!("http://{addr}")
}

/// 프록시 + UI 승인자를 실제 배선대로 묶는다(`--ui` 를 준 것과 같은 구성).
fn proxy_with_ui(upstream_base: String) -> (Router, pasu_ui::AppState, AuditFeed) {
    proxy_with_timeout(upstream_base, Duration::from_secs(5))
}

fn proxy_with_timeout(
    upstream_base: String,
    timeout: Duration,
) -> (Router, pasu_ui::AppState, AuditFeed) {
    proxy_with_approver(
        upstream_base,
        UiApprover::identified(registry().0.clone(), timeout),
    )
}

fn proxy_with_approver(
    upstream_base: String,
    approver: UiApprover,
) -> (Router, pasu_ui::AppState, AuditFeed) {
    let approvals = approver.state();
    let feed = AuditFeed::new(8);
    let state = Arc::new(ProxyState {
        judge: Judge {
            guard: Guard::with_approver(
                RulesetEngine::from_yaml(RULES).expect("ruleset"),
                approver,
                "llm-proxy",
            )
            .with_sink(Arc::new(feed.clone())),
            provider: Arc::new(Provider::OpenAi),
            inspectors: Vec::new(),
            redaction: Default::default(),
            options: Default::default(),
        },
        client: reqwest::Client::new(),
        upstream_base,
    });
    (router(state), approvals, feed)
}

/// 운영자가 등록한 승인자 한 명과, 그 토큰으로 확인된 주체.
fn registry() -> &'static (Approvers, Actor) {
    static REGISTRY: std::sync::OnceLock<(Approvers, Actor)> = std::sync::OnceLock::new();
    REGISTRY.get_or_init(|| {
        let issued = approvers::issue("operator-1").expect("token");
        let registry =
            Approvers::from_yaml(&format!("approvers:\n{}", issued.entry)).expect("registry");
        let actor = registry.authenticate(&issued.token).expect("registered");
        (registry, actor)
    })
}

fn verdicts(feed: &AuditFeed) -> Vec<VerdictKind> {
    feed.recent().iter().map(|r| r.verdict).collect()
}

fn request_for(tool: &str) -> Request<Body> {
    Request::builder()
        .method("POST")
        .uri("/v1/chat/completions")
        .header("x-test-tool", tool)
        .body(Body::empty())
        .expect("request")
}

/// 승인 대기열에 항목이 뜰 때까지 기다린다(폴링). 뜨면 그 id 를 준다.
async fn wait_for_pending(approvals: &pasu_ui::AppState) -> (String, String) {
    for _ in 0..100 {
        if let Some(first) = approvals.waiting().into_iter().next() {
            return (first.request, first.reason);
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("승인 요청이 UI 대기열에 등록되지 않았다");
}

#[tokio::test]
async fn ask_is_held_then_approved_and_the_call_proceeds() {
    let (app, approvals, feed) = proxy_with_ui(spawn_mock_upstream().await);

    // 요청을 띄워 둔다 — ask 판정이라 응답이 곧바로 오지 않아야 한다.
    let pending_req = tokio::spawn(async move { app.oneshot(request_for("transfer_funds")).await });

    // UI 대기열에 이유와 함께 올라온다.
    let (id, reason) = wait_for_pending(&approvals).await;
    assert!(
        reason.contains("moves money"),
        "규칙의 reason 이 사람에게 전달되어야 한다: {reason:?}"
    );

    assert_eq!(
        verdicts(&feed),
        [VerdictKind::Ask],
        "응답 전에 요청이 남아야 한다"
    );

    // 사람이 승인한다.
    assert_eq!(
        approvals.answer(&id, true, &registry().1),
        pasu_ui::Answer::Applied,
        "대기 중인 요청에 응답할 수 있어야 한다"
    );

    // 승인 뒤에야 응답이 나오고, 통과한다.
    let resp = pending_req
        .await
        .expect("요청 태스크")
        .expect("프록시 응답");
    assert_eq!(
        resp.status(),
        StatusCode::OK,
        "승인했으므로 업스트림 응답이 그대로 전달되어야 한다"
    );
    assert!(
        approvals.list().is_empty(),
        "해소된 항목은 대기열에서 빠진다"
    );
    assert_eq!(verdicts(&feed), [VerdictKind::Ask, VerdictKind::Allow]);
    // Both records name the provider's call, so the request, the hold and
    // the answer can be joined later.
    let calls: Vec<_> = feed.recent().iter().map(|r| r.call.clone()).collect();
    assert_eq!(calls, [Some("c1".to_string()), Some("c1".to_string())]);
}

#[tokio::test]
async fn ask_is_held_then_denied_and_the_call_is_blocked() {
    let (app, approvals, feed) = proxy_with_ui(spawn_mock_upstream().await);
    let pending_req = tokio::spawn(async move { app.oneshot(request_for("transfer_funds")).await });

    let (id, _) = wait_for_pending(&approvals).await;
    assert_eq!(
        approvals.answer(&id, false, &registry().1),
        pasu_ui::Answer::Applied
    );

    let resp = pending_req
        .await
        .expect("요청 태스크")
        .expect("프록시 응답");
    assert_eq!(
        resp.status(),
        StatusCode::FORBIDDEN,
        "거부했으므로 tool call 이 차단되어야 한다"
    );
    assert_eq!(verdicts(&feed), [VerdictKind::Ask, VerdictKind::Deny]);
}

/// 아무도 결정하지 않으면 열어두지 않는다 — 타임아웃은 거부다.
#[tokio::test]
async fn ask_without_a_decision_fails_closed() {
    let (app, _, feed) =
        proxy_with_timeout(spawn_mock_upstream().await, Duration::from_millis(150));

    let resp = app
        .oneshot(request_for("transfer_funds"))
        .await
        .expect("프록시 응답");
    assert_eq!(
        resp.status(),
        StatusCode::FORBIDDEN,
        "결정이 없으면 fail-closed 여야 한다"
    );
    assert_eq!(verdicts(&feed), [VerdictKind::Ask, VerdictKind::Deny]);
}

/// ask 규칙이 다른 도구의 판정을 바꾸지 않는다(오탐 회귀).
#[tokio::test]
async fn allowed_tool_is_not_sent_to_the_approval_queue() {
    let (app, approvals, feed) = proxy_with_ui(spawn_mock_upstream().await);

    let resp = app
        .oneshot(request_for("web_search"))
        .await
        .expect("프록시 응답");
    assert_eq!(resp.status(), StatusCode::OK);
    assert!(
        approvals.list().is_empty(),
        "allow 판정은 사람을 부르지 않는다"
    );
    assert_eq!(verdicts(&feed), [VerdictKind::Allow]);
}

/// 승인자를 밝히지 않은 긍정 응답은 승인이 아니다. 개인 토큰 도입 전에는 이
/// 경로(대기열 번호만으로 승인)가 호출을 통과시켰다.
#[tokio::test]
async fn an_approval_that_names_no_approver_blocks_the_call() {
    let (app, approvals, feed) = proxy_with_ui(spawn_mock_upstream().await);
    let pending_req = tokio::spawn(async move { app.oneshot(request_for("transfer_funds")).await });

    wait_for_pending(&approvals).await;
    let (number, _) = approvals.list().remove(0);
    assert!(approvals.decide(number, true));

    let resp = pending_req
        .await
        .expect("요청 태스크")
        .expect("프록시 응답");
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    let records = feed.recent();
    assert_eq!(records[1].verdict, VerdictKind::Deny);
    assert_eq!(
        records[1].reason.as_deref(),
        Some("approval not accepted, approver not identified (HITL): moves money")
    );
}

/// 등록된 승인자가 없으면 기다리지 않고 거부한다.
#[tokio::test]
async fn with_no_approver_registered_an_ask_is_blocked_without_waiting() {
    let (app, approvals, feed) = proxy_with_approver(
        spawn_mock_upstream().await,
        UiApprover::with_timeout(Duration::from_secs(600)),
    );
    let resp = tokio::time::timeout(
        Duration::from_secs(5),
        app.oneshot(request_for("transfer_funds")),
    )
    .await
    .expect("승인 대기 시간만큼 기다리지 않아야 한다")
    .expect("프록시 응답");
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    assert!(approvals.list().is_empty());
    assert_eq!(verdicts(&feed), [VerdictKind::Ask, VerdictKind::Deny]);
}
