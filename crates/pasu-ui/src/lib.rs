//! pasu-ui — a lightweight human-in-the-loop approval UI.
//!
//! [`UiApprover`] implements [`pasu_core::Approver`]: a `Verdict::Ask` parks a
//! pending request and awaits a human decision (approve/deny) from the web UI.
//! **Fail-closed**: a timeout or dropped channel denies.
//!
//! Server-rendered approval, audit and optional egress views.
//! Assets are embedded and work without a network connection.

// 이 crate 에는 unsafe 가 필요 없다. 선언해 두면 향후 유입을 컴파일 타임에 막는다.
#![forbid(unsafe_code)]
// 공개 API 문서 누락을 조용히 통과시키지 않는다(crates.io 배포 대상).
#![warn(missing_docs)]
pub mod access;
pub mod dashboard;
pub mod shutdown;

pub use access::{Access, AccessError};

#[cfg(doctest)]
#[doc = include_str!("../README.md")]
struct ReadmeExamples;

use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::extract::{Form, State};
use axum::response::{Html, Redirect};
use axum::routing::{get, post};
use axum::{Extension, Router};
use pasu_core::{Approver, AuditRecord, AuditSink};
use serde::Deserialize;
use tokio::sync::oneshot;

/// Default time a pending approval waits before failing closed.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(120);

struct Pending {
    reason: String,
    tx: oneshot::Sender<bool>,
}

#[derive(Default)]
struct Inner {
    pending: Mutex<HashMap<u64, Pending>>,
    next_id: AtomicU64,
}

/// Shared approval state. Cloneable handle; give one clone to the axum app and
/// keep one in the [`UiApprover`].
#[derive(Clone, Default)]
pub struct AppState {
    inner: Arc<Inner>,
}

impl AppState {
    fn park(&self, reason: &str) -> (u64, oneshot::Receiver<bool>) {
        let (tx, rx) = oneshot::channel();
        let id = self.inner.next_id.fetch_add(1, Ordering::Relaxed);
        self.inner.pending.lock().unwrap().insert(
            id,
            Pending {
                reason: reason.to_string(),
                tx,
            },
        );
        (id, rx)
    }

    fn drop_pending(&self, id: u64) {
        self.inner.pending.lock().unwrap().remove(&id);
    }

    /// Resolve a pending approval. Returns `false` if the id is unknown.
    pub fn decide(&self, id: u64, approve: bool) -> bool {
        match self.inner.pending.lock().unwrap().remove(&id) {
            Some(p) => {
                let _ = p.tx.send(approve);
                true
            }
            None => false,
        }
    }

    /// `(id, reason)` of every pending approval — for rendering.
    pub fn list(&self) -> Vec<(u64, String)> {
        let mut v: Vec<_> = self
            .inner
            .pending
            .lock()
            .unwrap()
            .iter()
            .map(|(id, p)| (*id, p.reason.clone()))
            .collect();
        v.sort_by_key(|(id, _)| *id);
        v
    }
}

/// [`Approver`] backed by the web UI. Share [`Self::state`] with [`router`].
#[derive(Clone)]
pub struct UiApprover {
    state: AppState,
    timeout: Duration,
}

impl Default for UiApprover {
    fn default() -> Self {
        Self::new()
    }
}

impl UiApprover {
    /// Approver that parks `Ask` verdicts until a browser decides, with the
    /// default timeout. Timing out denies (fail-closed).
    #[must_use]
    pub fn new() -> Self {
        Self {
            state: AppState::default(),
            timeout: DEFAULT_TIMEOUT,
        }
    }

    /// Same as [`UiApprover::new`] with a custom wait before failing closed.
    #[must_use]
    pub fn with_timeout(timeout: Duration) -> Self {
        Self {
            state: AppState::default(),
            timeout,
        }
    }

    /// Clone of the shared state to hand to [`router`] / [`serve`].
    pub fn state(&self) -> AppState {
        self.state.clone()
    }
}

impl Approver for UiApprover {
    fn approve(&self, reason: &str) -> impl core::future::Future<Output = bool> + Send {
        let (id, rx) = self.state.park(reason);
        let state = self.state.clone();
        let timeout = self.timeout;
        async move {
            match tokio::time::timeout(timeout, rx).await {
                Ok(Ok(decision)) => decision,
                // timeout or dropped sender → fail-closed
                _ => {
                    state.drop_pending(id);
                    false
                }
            }
        }
    }
}

// --- web UI (server-rendered) ---

/// A bounded ring buffer of recent audit records, exposed at `/audit`.
/// Implements [`AuditSink`], so layers record into it via `with_sink`.
#[derive(Clone)]
pub struct AuditFeed {
    inner: Arc<Mutex<VecDeque<AuditRecord>>>,
    cap: usize,
}

impl AuditFeed {
    /// A feed keeping the most recent `cap` records.
    pub fn new(cap: usize) -> Self {
        Self {
            inner: Arc::new(Mutex::new(VecDeque::new())),
            cap,
        }
    }

    /// Snapshot of buffered records, oldest first.
    pub fn recent(&self) -> Vec<AuditRecord> {
        self.inner.lock().unwrap().iter().cloned().collect()
    }
}

impl AuditSink for AuditFeed {
    fn record(&self, record: &AuditRecord) {
        let mut q = self.inner.lock().unwrap();
        if self.cap > 0 && q.len() >= self.cap {
            q.pop_front();
        }
        q.push_back(record.clone());
    }
}

/// Which nav tabs to render. The `egress` tab is only shown when the egress
/// dashboard is actually mounted, so it never links to a 404.
#[derive(Clone, Copy)]
struct Nav {
    egress: bool,
}

/// The approval + audit routes (no egress dashboard).
fn routes(approvals: AppState, feed: AuditFeed) -> Router {
    Router::new()
        .route("/", get(index))
        .route("/decision", post(decision))
        .with_state(approvals)
        .merge(
            Router::new()
                .route("/audit", get(audit_index))
                .with_state(feed),
        )
}

/// axum router: approval UI (`/`, `/decision`) + audit view (`/audit`).
///
/// Every route requires `access`; there is no unauthenticated form of the UI.
pub fn router(approvals: AppState, feed: AuditFeed, access: Access) -> Router {
    router_with_dashboard(approvals, feed, None, access)
}

/// Router including the egress dashboard (`/egress`) when an admin client is
/// given. `policy_path` (optional) renders the read-only ruleset view.
pub fn router_with_dashboard(
    approvals: AppState,
    feed: AuditFeed,
    egress: Option<dashboard::EgressUi>,
    access: Access,
) -> Router {
    let egress_on = egress.is_some();
    let base = routes(approvals, feed);
    let combined = match egress {
        Some(ui) => base.merge(dashboard::router(ui)),
        None => base,
    };
    combined.layer(Extension(Nav { egress: egress_on })).layer(
        axum::middleware::from_fn_with_state(access, access::require),
    )
}

/// Serve the UI on `addr` until the process exits.
pub async fn serve(
    addr: std::net::SocketAddr,
    approvals: AppState,
    feed: AuditFeed,
    access: Access,
) -> std::io::Result<()> {
    serve_all(addr, approvals, feed, None, access).await
}

/// Serve the UI plus the egress dashboard (when `egress` is provided).
pub async fn serve_all(
    addr: std::net::SocketAddr,
    approvals: AppState,
    feed: AuditFeed,
    egress: Option<dashboard::EgressUi>,
    access: Access,
) -> std::io::Result<()> {
    let listener = tokio::net::TcpListener::bind(addr).await?;
    // 종료 신호를 받으면 처리 중인 요청을 마친 뒤 닫는다. 승인 대기 중인
    // 요청이 응답 없이 끊기면 호출자 쪽에서 fail-closed 로 처리된다.
    axum::serve(
        listener,
        router_with_dashboard(approvals, feed, egress, access),
    )
    .with_graceful_shutdown(shutdown::signal())
    .await
}

async fn audit_index(
    State(feed): State<AuditFeed>,
    Extension(nav): Extension<Nav>,
) -> Html<String> {
    let recent = feed.recent();
    let inner = if recent.is_empty() {
        "<p class=empty>No decisions recorded in this session.</p>".to_string()
    } else {
        let rows: String = recent
            .iter()
            .rev()
            .map(|r| {
                let reason = r.reason.as_deref().map(escape).unwrap_or_default();
                format!(
                    "<tr><td>{}</td><td class=mono>{}</td><td>{}</td><td class=muted>{}</td></tr>",
                    verdict_pill(&format!("{:?}", r.verdict)),
                    escape(&r.subject),
                    format_args!("<span class=chip>{}</span>", escape(&r.layer)),
                    reason,
                )
            })
            .collect();
        format!(
            "<div class=table-wrap tabindex=0><table class=audit><thead><tr><th scope=col>Decision</th><th scope=col>Subject</th><th scope=col>Layer</th><th scope=col>Reason</th></tr></thead><tbody>{rows}</tbody></table></div>"
        )
    };
    let body = format!(
        "<div class=card><h2>Recent decisions <span class=count>{}</span></h2>\
         <p class=sub>Decisions in this session, newest first.</p>{inner}</div>",
        recent.len()
    );
    Html(page("/audit", &body, nav.egress))
}

async fn index(State(state): State<AppState>, Extension(nav): Extension<Nav>) -> Html<String> {
    let pending = state.list();
    let inner = if pending.is_empty() {
        "<p class=empty>No requests are waiting for your approval.</p>".to_string()
    } else {
        let rows: String = pending
            .iter()
            .map(|(id, reason)| {
                format!(
                    "<li class=row><span><span class=muted>#{id}</span> {reason}</span>\
                     <span class=actions>\
                     <form class=row-form method=post action=/decision>\
                     <input type=hidden name=id value={id}>\
                     <button class=\"btn btn-ok btn-sm\" name=approve value=true>Approve</button></form>\
                     <form class=row-form method=post action=/decision>\
                     <input type=hidden name=id value={id}>\
                     <button class=\"btn btn-danger btn-sm\" name=approve value=false>Deny</button></form>\
                     </span></li>",
                    reason = escape(reason)
                )
            })
            .collect();
        format!("<ul class=list>{rows}</ul>")
    };
    let n = pending.len();
    let body = format!(
        "<div class=card><h2>Pending approvals <span class=count>{n}</span></h2>\
         <p class=sub>Requests expire automatically. An unanswered request is denied.</p>{inner}</div>"
    );
    let html = page("/", &body, nav.egress);
    // Poll only the idle queue. Never replace a form while someone is reviewing it.
    if pending.is_empty() {
        return Html(html.replace("</head>", "<meta http-equiv=refresh content=4></head>"));
    }
    Html(html)
}

#[derive(Deserialize)]
struct Decision {
    id: u64,
    approve: bool,
}

async fn decision(State(state): State<AppState>, Form(d): Form<Decision>) -> Redirect {
    state.decide(d.id, d.approve);
    Redirect::to("/")
}

pub(crate) fn escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

// --- shared design system (self-contained: no external assets) ---

const LOGO: &str = include_str!("mark.svg");
const STYLE: &str = include_str!("console.css");

pub(crate) fn page(active: &str, body: &str, egress: bool) -> String {
    let title = match active {
        "/audit" => "Audit",
        "/egress" => "Egress",
        _ => "Approvals",
    };
    let tab = |href: &str, label: &str| {
        let current = if active == href {
            " aria-current=page"
        } else {
            ""
        };
        format!(r#"<a{current} href="{href}">{label}</a>"#)
    };
    let egress_tab = if egress {
        tab("/egress", "Egress")
    } else {
        String::new()
    };
    format!(
        r#"<!doctype html><html lang=en><head><meta charset=utf-8>
        <meta name=viewport content="width=device-width,initial-scale=1">
        <title>{title} · pasu</title><style>{STYLE}</style></head>
        <body><header><div class=bar>
        <div class=brand><span aria-hidden=true>{LOGO}</span>pasu</div>
        <nav aria-label="Workspace">{}{}{egress_tab}</nav>
        <a class=refresh href="{active}"><svg aria-hidden=true viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5"><path d="M14 7a6 6 0 1 0-.7 4M14 2v5H9"/></svg>Refresh</a>
        </div></header><main><div class=heading><h1>{title}</h1></div>{body}</main></body></html>"#,
        tab("/", "Approvals"),
        tab("/audit", "Audit")
    )
}

/// A verdict/action rendered as a coloured pill.
pub(crate) fn verdict_pill(v: &str) -> String {
    let cls = match v.to_ascii_lowercase().as_str() {
        "allow" => "pill-ok",
        "deny" => "pill-err",
        "ask" => "pill-warn",
        _ => "pill-warn",
    };
    format!("<span class=\"pill {cls}\">{}</span>", escape(v.trim()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn fails_closed_on_timeout() {
        let a = UiApprover::with_timeout(Duration::from_millis(30));
        assert!(!a.approve("no one will click").await);
    }

    #[tokio::test]
    async fn approve_decision_resolves_true() {
        let a = UiApprover::new();
        let state = a.state();
        let handle = {
            let a = a.clone();
            tokio::spawn(async move { a.approve("run deploy").await })
        };
        // Wait for the approval to be parked, then approve it.
        let id = loop {
            if let Some((id, _)) = state.list().first() {
                break *id;
            }
            tokio::task::yield_now().await;
        };
        assert!(state.decide(id, true));
        assert!(handle.await.unwrap());
    }

    #[tokio::test]
    async fn deny_decision_resolves_false() {
        let a = UiApprover::new();
        let state = a.state();
        let handle = {
            let a = a.clone();
            tokio::spawn(async move { a.approve("rm -rf").await })
        };
        let id = loop {
            if let Some((id, _)) = state.list().first() {
                break *id;
            }
            tokio::task::yield_now().await;
        };
        assert!(state.decide(id, false));
        assert!(!handle.await.unwrap());
    }

    #[tokio::test]
    async fn decide_unknown_id_is_false() {
        let a = UiApprover::new();
        assert!(!a.state().decide(999, true));
    }

    fn rec(subject: &str) -> pasu_core::AuditRecord {
        let ev = pasu_core::Event {
            kind: pasu_core::EventKind::Egress {
                host: subject.to_string(),
                port: 443,
            },
        };
        pasu_core::AuditRecord::new("egress", &ev, &pasu_core::Verdict::Allow)
    }

    #[test]
    fn audit_feed_keeps_only_recent_within_cap() {
        let feed = AuditFeed::new(2);
        feed.record(&rec("a"));
        feed.record(&rec("b"));
        feed.record(&rec("c"));
        let recent = feed.recent();
        assert_eq!(recent.len(), 2);
        // oldest ("a") dropped; keeps b, c in order.
        assert_eq!(recent[0].subject, "b:443");
        assert_eq!(recent[1].subject, "c:443");
    }

    #[test]
    fn audit_feed_shares_via_clone() {
        let feed = AuditFeed::new(8);
        let handle = feed.clone();
        feed.record(&rec("x"));
        // the clone sees the same buffer
        assert_eq!(handle.recent().len(), 1);
    }

    #[test]
    fn page_hides_egress_tab_unless_dashboard_is_mounted() {
        // No dashboard → no dead /egress link.
        assert!(!page("/", "body", false).contains("/egress"));
        // Dashboard mounted → the egress tab is rendered.
        assert!(page("/", "body", true).contains("href=\"/egress\""));
        // The always-present tabs stay regardless.
        assert!(page("/", "body", false).contains("href=\"/audit\""));
    }

    #[test]
    fn console_names_current_route_and_keeps_focus_during_review() {
        let html = page("/audit", "body", true);
        assert_eq!(html.matches("aria-current=").count(), 1);
        assert!(html.contains("<title>Audit · pasu</title>"));
        assert!(!html.contains("http-equiv=refresh"));
        assert!(!html.contains("<script"));
    }

    #[tokio::test]
    async fn only_the_idle_queue_refreshes_automatically() {
        let Html(html) = index(State(AppState::default()), Extension(Nav { egress: false })).await;
        assert!(html.contains("http-equiv=refresh"));
        let Html(html) =
            audit_index(State(AuditFeed::new(3)), Extension(Nav { egress: false })).await;
        assert!(html.contains("No decisions recorded"));
        assert!(!html.contains("http-equiv=refresh"));
    }

    #[tokio::test]
    async fn approvals_keep_both_choices_and_escape_reasons() {
        let state = AppState::default();
        let (_, _reply) = state.park("review <sample>");
        let Html(html) = index(State(state), Extension(Nav { egress: false })).await;
        assert!(html.contains("review &lt;sample&gt;"));
        assert!(html.contains("name=approve value=true"));
        assert!(html.contains("name=approve value=false"));
        assert!(html.contains("Pending approvals"));
        assert!(!html.contains("http-equiv=refresh"));
    }

    #[tokio::test]
    async fn audit_shows_recent_records_in_order_without_inventing_context() {
        let feed = AuditFeed::new(3);
        feed.record(&rec("first"));
        feed.record(&rec("<second>"));
        let Html(html) = audit_index(State(feed), Extension(Nav { egress: false })).await;
        assert!(html.contains("Recent decisions"));
        assert!(html.find("&lt;second&gt;").unwrap() < html.find(">first:443<").unwrap());
        assert!(html.contains("scope=col"));
    }
}
