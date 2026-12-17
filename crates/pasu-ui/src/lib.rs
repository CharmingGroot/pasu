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
pub mod approvers;
pub mod dashboard;
pub mod shutdown;
pub mod timeline;

pub use access::{Access, AccessError};
pub use approvers::{Actor, Approvers, ApproversError};

#[cfg(doctest)]
#[doc = include_str!("../README.md")]
struct ReadmeExamples;

use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::extract::{Form, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{Html, IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use axum::{Extension, Router};
use pasu_core::{
    ApprovalRequest, ApprovalResponse, Approver, AuditRecord, AuditSink, ResponseKind,
};
use serde::Deserialize;
use tokio::sync::oneshot;

/// Default time a pending approval waits before failing closed.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(120);

/// How long a sign-in as an approver lasts.
const SESSION_TTL: Duration = Duration::from_secs(12 * 60 * 60);
/// Sign-ins kept at once. The oldest is dropped beyond this.
const SESSION_CAP: usize = 64;
const SESSION_COOKIE: &str = "pasu_approver";
const SESSION_BYTES: usize = 32;

struct Pending {
    /// The guard's request key, or one made here for a caller that gave none.
    /// Unlike the queue number it is never reused after a restart.
    key: String,
    reason: String,
    tx: oneshot::Sender<ApprovalResponse>,
}

struct Session {
    id: String,
    actor: Actor,
    since: Instant,
}

struct Inner {
    pending: Mutex<HashMap<u64, Pending>>,
    next_id: AtomicU64,
    approvers: Approvers,
    sessions: Mutex<Vec<Session>>,
    /// Starts the keys of requests that arrive without one.
    instance: String,
}

/// Shared approval state. Cloneable handle; give one clone to the axum app and
/// keep one in the [`UiApprover`].
#[derive(Clone)]
pub struct AppState {
    inner: Arc<Inner>,
}

impl Default for AppState {
    fn default() -> Self {
        Self::new(Approvers::none())
    }
}

/// What became of an answer given through [`AppState::answer`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Answer {
    /// The request was waiting and now has this answer.
    Applied,
    /// No request with that key is waiting: it was answered, expired or
    /// cancelled, or it belongs to an earlier run.
    Unknown,
    /// The approver is no longer registered with the token they presented.
    /// The request is still waiting.
    NotCurrent,
}

/// A request waiting for an answer.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Waiting {
    /// Its place in this run's queue. Starts again at zero after a restart,
    /// so it does not identify a request.
    pub number: u64,
    /// The request key [`AppState::answer`] takes.
    pub request: String,
    /// Why the policy asks.
    pub reason: String,
}

impl AppState {
    fn new(approvers: Approvers) -> Self {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |since| since.as_nanos());
        Self {
            inner: Arc::new(Inner {
                pending: Mutex::new(HashMap::new()),
                next_id: AtomicU64::new(0),
                approvers,
                sessions: Mutex::new(Vec::new()),
                instance: format!("ui-{now:x}-{:x}", std::process::id()),
            }),
        }
    }

    fn park(
        &self,
        key: Option<&str>,
        reason: &str,
    ) -> (Parked, oneshot::Receiver<ApprovalResponse>) {
        let (tx, rx) = oneshot::channel();
        let id = self.inner.next_id.fetch_add(1, Ordering::Relaxed);
        let key = key.map_or_else(|| format!("{}-{id}", self.inner.instance), str::to_string);
        self.inner.pending.lock().unwrap().insert(
            id,
            Pending {
                key,
                reason: reason.to_string(),
                tx,
            },
        );
        (
            Parked {
                state: self.clone(),
                id,
            },
            rx,
        )
    }

    fn take(&self, key: &str) -> Option<Pending> {
        let mut pending = self.inner.pending.lock().unwrap();
        let id = pending
            .iter()
            .find_map(|(id, p)| (p.key == key).then_some(*id))?;
        pending.remove(&id)
    }

    /// Answer the waiting request `request` as `actor`.
    ///
    /// The approver's registration is checked again here, immediately before
    /// the answer is applied, and a request is answered at most once. A
    /// refused answer leaves the request waiting.
    pub fn answer(&self, request: &str, approve: bool, actor: &Actor) -> Answer {
        if !self.inner.approvers.current(actor) {
            return Answer::NotCurrent;
        }
        let Some(pending) = self.take(request) else {
            return Answer::Unknown;
        };
        let kind = if approve {
            ResponseKind::Approved
        } else {
            ResponseKind::Denied
        };
        match pending.tx.send(ApprovalResponse::new(kind).by(actor.id())) {
            Ok(()) => Answer::Applied,
            // The asker stopped waiting between the lookup and the send.
            Err(_) => Answer::Unknown,
        }
    }

    /// Resolve a pending approval by queue number, naming no approver.
    /// Returns `false` if the number is unknown.
    ///
    /// Nobody is identified on this path, so `true` is an approval by nobody:
    /// a guard that requires an identified approver, which is the default,
    /// denies it. Use [`AppState::answer`] with an [`Actor`] from
    /// [`Approvers::authenticate`] to approve.
    pub fn decide(&self, id: u64, approve: bool) -> bool {
        let pending = self.inner.pending.lock().unwrap().remove(&id);
        match pending {
            Some(p) => p.tx.send(ApprovalResponse::legacy(approve)).is_ok(),
            None => false,
        }
    }

    /// `(id, reason)` of every pending approval — for rendering.
    pub fn list(&self) -> Vec<(u64, String)> {
        self.waiting()
            .into_iter()
            .map(|w| (w.number, w.reason))
            .collect()
    }

    /// Every request waiting for an answer, oldest first.
    pub fn waiting(&self) -> Vec<Waiting> {
        let mut v: Vec<_> = self
            .inner
            .pending
            .lock()
            .unwrap()
            .iter()
            .map(|(id, p)| Waiting {
                number: *id,
                request: p.key.clone(),
                reason: p.reason.clone(),
            })
            .collect();
        v.sort_by_key(|w| w.number);
        v
    }

    /// Start a session for the holder of `token`. None when it is not
    /// registered or the OS gives no randomness.
    fn sign_in(&self, token: &str) -> Option<String> {
        let actor = self.inner.approvers.authenticate(token)?;
        let mut bytes = [0u8; SESSION_BYTES];
        getrandom::fill(&mut bytes).ok()?;
        let id = approvers::hex(&bytes);
        let mut sessions = self.inner.sessions.lock().unwrap();
        sessions.retain(|s| s.since.elapsed() < SESSION_TTL);
        if sessions.len() >= SESSION_CAP {
            sessions.remove(0);
        }
        sessions.push(Session {
            id: id.clone(),
            actor,
            since: Instant::now(),
        });
        Some(id)
    }

    fn sign_out(&self, session: &str) {
        self.inner
            .sessions
            .lock()
            .unwrap()
            .retain(|s| !approvers::constant_time_eq(s.id.as_bytes(), session.as_bytes()));
    }

    /// The approver signed in with `session`, while the session is in time
    /// and the approver is still registered.
    fn signed_in(&self, session: &str) -> Option<Actor> {
        let actor = {
            let mut sessions = self.inner.sessions.lock().unwrap();
            sessions.retain(|s| s.since.elapsed() < SESSION_TTL);
            sessions
                .iter()
                .find(|s| approvers::constant_time_eq(s.id.as_bytes(), session.as_bytes()))
                .map(|s| s.actor.clone())?
        };
        if self.inner.approvers.current(&actor) {
            return Some(actor);
        }
        self.sign_out(session);
        None
    }
}

/// Removes a request from the queue when its asker stops waiting, whether it
/// was answered, timed out or was dropped.
struct Parked {
    state: AppState,
    id: u64,
}

impl Drop for Parked {
    fn drop(&mut self) {
        self.state.inner.pending.lock().unwrap().remove(&self.id);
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
    /// An approver with nobody registered and the default timeout. Every
    /// `Ask` is refused at once until approvers are supplied with
    /// [`UiApprover::identified`].
    #[must_use]
    pub fn new() -> Self {
        Self::identified(Approvers::none(), DEFAULT_TIMEOUT)
    }

    /// Same as [`UiApprover::new`] with a custom wait before failing closed.
    #[must_use]
    pub fn with_timeout(timeout: Duration) -> Self {
        Self::identified(Approvers::none(), timeout)
    }

    /// Approver that parks `Ask` verdicts until one of `approvers` answers in
    /// a browser. An unanswered request expires after `timeout` and is
    /// denied.
    #[must_use]
    pub fn identified(approvers: Approvers, timeout: Duration) -> Self {
        Self {
            state: AppState::new(approvers),
            timeout,
        }
    }

    /// Clone of the shared state to hand to [`router`] / [`serve`].
    pub fn state(&self) -> AppState {
        self.state.clone()
    }

    fn ask(
        &self,
        key: Option<&str>,
        reason: &str,
    ) -> impl core::future::Future<Output = ApprovalResponse> + Send {
        // With nobody registered no answer could be accepted, so the request
        // is refused now instead of after the timeout.
        let parked = self
            .state
            .inner
            .approvers
            .configured()
            .then(|| self.state.park(key, reason));
        let timeout = self.timeout;
        async move {
            let Some((_parked, rx)) = parked else {
                return ApprovalResponse::new(ResponseKind::Error);
            };
            match tokio::time::timeout(timeout, rx).await {
                Ok(Ok(response)) => response,
                Ok(Err(_)) => ApprovalResponse::new(ResponseKind::Disconnected),
                Err(_) => ApprovalResponse::new(ResponseKind::Expired),
            }
        }
    }
}

impl Approver for UiApprover {
    fn approve(&self, reason: &str) -> impl core::future::Future<Output = bool> + Send {
        let answer = self.ask(None, reason);
        async move { answer.await.kind == ResponseKind::Approved }
    }

    fn respond(
        &self,
        request: &ApprovalRequest<'_>,
    ) -> impl core::future::Future<Output = ApprovalResponse> + Send {
        self.ask(Some(request.id), request.reason)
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
#[derive(Clone, Copy, Default)]
pub(crate) struct Nav {
    pub(crate) egress: bool,
    pub(crate) runs: bool,
}

/// The approval + audit routes (no egress dashboard).
fn routes(approvals: AppState, feed: AuditFeed) -> Router {
    Router::new()
        .route("/", get(index))
        .route("/decision", post(decision))
        .route("/approver", post(sign_in))
        .route("/approver/out", post(sign_out))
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
    router_with_views(approvals, feed, egress, None, access)
}

/// Router with the optional views: the egress dashboard (`/egress`) and the
/// read-only run timeline (`/runs`). Every route requires `access`.
pub fn router_with_views(
    approvals: AppState,
    feed: AuditFeed,
    egress: Option<dashboard::EgressUi>,
    timeline: Option<timeline::Timeline>,
    access: Access,
) -> Router {
    let nav = Nav {
        egress: egress.is_some(),
        runs: timeline.is_some(),
    };
    let mut combined = routes(approvals, feed);
    if let Some(ui) = egress {
        combined = combined.merge(dashboard::router(ui));
    }
    if let Some(timeline) = timeline {
        combined = combined.merge(timeline::router(timeline));
    }
    combined
        .layer(Extension(nav))
        .layer(axum::middleware::from_fn_with_state(
            access,
            access::require,
        ))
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
    serve_views(addr, approvals, feed, egress, None, access).await
}

/// Serve the UI with its optional views: the egress dashboard and the
/// read-only run timeline.
pub async fn serve_views(
    addr: std::net::SocketAddr,
    approvals: AppState,
    feed: AuditFeed,
    egress: Option<dashboard::EgressUi>,
    timeline: Option<timeline::Timeline>,
    access: Access,
) -> std::io::Result<()> {
    let listener = tokio::net::TcpListener::bind(addr).await?;
    // 종료 신호를 받으면 처리 중인 요청을 마친 뒤 닫는다. 승인 대기 중인
    // 요청이 응답 없이 끊기면 호출자 쪽에서 fail-closed 로 처리된다.
    axum::serve(
        listener,
        router_with_views(approvals, feed, egress, timeline, access),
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
    Html(page("/audit", &body, nav))
}

fn session_cookie(headers: &HeaderMap) -> Option<&str> {
    access::cookie(headers, SESSION_COOKIE)
}

fn approver(state: &AppState, headers: &HeaderMap) -> Option<Actor> {
    state.signed_in(session_cookie(headers)?)
}

const UNCONFIGURED: &str = "<div class=card><h2>Approvals are unavailable</h2>\
    <p class=sub>No approver is registered, so every request that needs approval is denied.</p>\
    <p>Create a credential with <code>pasu-proxy --issue-approver &lt;id&gt;</code>, add the \
    printed entry to an approvers file, and start the proxy with \
    <code>--approvers &lt;file&gt;</code>. Give the token to that approver only.</p></div>";

const SIGN_IN: &str = "<div class=card><h2>Sign in as an approver</h2>\
    <p class=sub>Opening this page does not let you answer. Enter the approver token \
    the operator issued to you.</p>\
    <form class=row-form method=post action=/approver>\
    <input type=password name=token autocomplete=off required aria-label=\"Approver token\">\
    <button class=\"btn btn-ok btn-sm\">Sign in</button></form></div>";

async fn index(
    State(state): State<AppState>,
    Extension(nav): Extension<Nav>,
    headers: HeaderMap,
) -> Html<String> {
    let configured = state.inner.approvers.configured();
    let actor = approver(&state, &headers);
    let pending = state.waiting();
    let inner = if pending.is_empty() {
        "<p class=empty>No requests are waiting for your approval.</p>".to_string()
    } else {
        let rows: String = pending
            .iter()
            .map(|w| {
                let (id, reason) = (w.number, &w.reason);
                let actions = if actor.is_some() {
                    let key = attribute(&w.request);
                    format!(
                        "<span class=actions>\
                         <form class=row-form method=post action=/decision>\
                         <input type=hidden name=id value=\"{key}\">\
                         <button class=\"btn btn-ok btn-sm\" name=approve value=true>Approve</button></form>\
                         <form class=row-form method=post action=/decision>\
                         <input type=hidden name=id value=\"{key}\">\
                         <button class=\"btn btn-danger btn-sm\" name=approve value=false>Deny</button></form>\
                         </span>"
                    )
                } else {
                    "<span class=muted>Sign in to answer</span>".to_string()
                };
                format!(
                    "<li class=row><span><span class=muted>#{id}</span> {reason}</span>{actions}</li>",
                    reason = escape(reason)
                )
            })
            .collect();
        format!("<ul class=list>{rows}</ul>")
    };
    let n = pending.len();
    let who = match (&actor, configured) {
        (Some(actor), _) => format!(
            "<div class=card><p>Answering as <span class=chip>{}</span></p>\
             <form class=row-form method=post action=/approver/out>\
             <button class=\"btn btn-sm\">Sign out</button></form></div>",
            escape(actor.id())
        ),
        (None, true) => SIGN_IN.to_string(),
        (None, false) => UNCONFIGURED.to_string(),
    };
    let body = format!(
        "{who}<div class=card><h2>Pending approvals <span class=count>{n}</span></h2>\
         <p class=sub>Requests expire automatically. An unanswered request is denied.</p>{inner}</div>"
    );
    let html = page("/", &body, nav);
    // Poll only the idle queue. Never replace a form while someone is
    // reviewing it or typing a token into it.
    if pending.is_empty() && (actor.is_some() || !configured) {
        return Html(html.replace("</head>", "<meta http-equiv=refresh content=4></head>"));
    }
    Html(html)
}

#[derive(Deserialize)]
struct Decision {
    /// The request key the form was rendered with.
    id: String,
    approve: bool,
}

fn notice(status: StatusCode, text: &'static str) -> Response {
    (
        status,
        [(header::CONTENT_TYPE, "text/plain; charset=utf-8")],
        text,
    )
        .into_response()
}

async fn decision(
    State(state): State<AppState>,
    headers: HeaderMap,
    Form(d): Form<Decision>,
) -> Response {
    // Checked before the queue is touched: a request nobody is entitled to
    // answer stays waiting.
    let Some(actor) = approver(&state, &headers) else {
        return notice(
            StatusCode::FORBIDDEN,
            "pasu-ui: sign in as an approver to answer; the request is still waiting",
        );
    };
    match state.answer(&d.id, d.approve, &actor) {
        Answer::Applied => Redirect::to("/").into_response(),
        Answer::Unknown => notice(
            StatusCode::CONFLICT,
            "pasu-ui: that request is no longer waiting; nothing was changed",
        ),
        Answer::NotCurrent => notice(
            StatusCode::FORBIDDEN,
            "pasu-ui: your approver registration is no longer valid; the request is still waiting",
        ),
    }
}

#[derive(Deserialize)]
struct SignIn {
    token: String,
}

async fn sign_in(State(state): State<AppState>, Form(form): Form<SignIn>) -> Response {
    let Some(session) = state.sign_in(form.token.trim()) else {
        return notice(
            StatusCode::UNAUTHORIZED,
            "pasu-ui: that approver token is not registered",
        );
    };
    let cookie = format!("{SESSION_COOKIE}={session}; HttpOnly; SameSite=Strict; Path=/");
    let Ok(cookie) = HeaderValue::from_str(&cookie) else {
        return notice(StatusCode::INTERNAL_SERVER_ERROR, "pasu-ui: sign-in failed");
    };
    let mut response = Redirect::to("/").into_response();
    response.headers_mut().insert(header::SET_COOKIE, cookie);
    response
}

async fn sign_out(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if let Some(session) = session_cookie(&headers) {
        state.sign_out(session);
    }
    let mut response = Redirect::to("/").into_response();
    response.headers_mut().insert(
        header::SET_COOKIE,
        HeaderValue::from_static("pasu_approver=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0"),
    );
    response
}

/// Text for a double-quoted attribute value.
fn attribute(s: &str) -> String {
    escape(s).replace('"', "&quot;")
}

pub(crate) fn escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

// --- shared design system (self-contained: no external assets) ---

const LOGO: &str = include_str!("mark.svg");
const STYLE: &str = include_str!("console.css");

pub(crate) fn page(active: &str, body: &str, nav: Nav) -> String {
    let title = match active {
        "/audit" => "Audit",
        "/egress" => "Egress",
        "/runs" => "Runs",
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
    let egress_tab = if nav.egress {
        tab("/egress", "Egress")
    } else {
        String::new()
    };
    let runs_tab = if nav.runs {
        tab("/runs", "Runs")
    } else {
        String::new()
    };
    format!(
        r#"<!doctype html><html lang=en><head><meta charset=utf-8>
        <meta name=viewport content="width=device-width,initial-scale=1">
        <title>{title} · pasu</title><style>{STYLE}</style></head>
        <body><header><div class=bar>
        <div class=brand><span aria-hidden=true>{LOGO}</span>pasu</div>
        <nav aria-label="Workspace">{}{}{runs_tab}{egress_tab}</nav>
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

    /// A registry with one approver per name, and each one's token.
    fn registered(names: &[&str]) -> (Approvers, Vec<String>) {
        let issued: Vec<_> = names.iter().map(|n| approvers::issue(n).unwrap()).collect();
        let entries: String = issued.iter().map(|c| c.entry.as_str()).collect();
        let registry = Approvers::from_yaml(&format!("approvers:\n{entries}")).unwrap();
        (registry, issued.into_iter().map(|c| c.token).collect())
    }

    async fn parked(state: &AppState) -> String {
        loop {
            if let Some(w) = state.waiting().into_iter().next() {
                return w.request;
            }
            tokio::task::yield_now().await;
        }
    }

    #[tokio::test]
    async fn an_unanswered_request_expires_and_leaves_the_queue() {
        let (approvers, _) = registered(&["alice"]);
        let a = UiApprover::identified(approvers, Duration::from_millis(30));
        let response = a.ask(Some("k-1"), "no one will click").await;
        assert_eq!(response, ApprovalResponse::new(ResponseKind::Expired));
        assert!(a.state().list().is_empty());
        assert!(!a.approve("legacy caller").await);
    }

    #[tokio::test]
    async fn nobody_registered_refuses_at_once_without_queueing() {
        let a = UiApprover::with_timeout(Duration::from_secs(600));
        let response = tokio::time::timeout(Duration::from_secs(5), a.ask(Some("k-1"), "pay"))
            .await
            .expect("refused without waiting");
        assert_eq!(response, ApprovalResponse::new(ResponseKind::Error));
        assert!(a.state().list().is_empty());
        assert!(!a.approve("pay").await);
    }

    #[tokio::test]
    async fn an_answer_names_its_approver_and_applies_once() {
        let (approvers, tokens) = registered(&["alice", "bob"]);
        let alice = approvers.authenticate(&tokens[0]).unwrap();
        let bob = approvers.authenticate(&tokens[1]).unwrap();
        for approve in [true, false] {
            let a = UiApprover::identified(approvers.clone(), DEFAULT_TIMEOUT);
            let state = a.state();
            let waiting = tokio::spawn({
                let a = a.clone();
                async move { a.ask(Some("k-1"), "run deploy").await }
            });
            assert_eq!(parked(&state).await, "k-1");
            assert_eq!(state.answer("k-0", approve, &alice), Answer::Unknown);
            assert_eq!(state.answer("k-1", approve, &alice), Answer::Applied);
            // The second answer finds nothing to change.
            assert_eq!(state.answer("k-1", !approve, &bob), Answer::Unknown);
            let kind = if approve {
                ResponseKind::Approved
            } else {
                ResponseKind::Denied
            };
            assert_eq!(
                waiting.await.unwrap(),
                ApprovalResponse::new(kind).by("alice")
            );
        }
    }

    #[tokio::test]
    async fn the_queue_number_path_names_nobody() {
        let (approvers, _) = registered(&["alice"]);
        let a = UiApprover::identified(approvers, DEFAULT_TIMEOUT);
        let state = a.state();
        let waiting = tokio::spawn({
            let a = a.clone();
            async move { a.ask(Some("k-1"), "run deploy").await }
        });
        parked(&state).await;
        let (id, _) = state.list()[0].clone();
        assert!(!state.decide(id + 1, true));
        assert!(state.decide(id, true));
        let response = waiting.await.unwrap();
        assert_eq!(response.kind, ResponseKind::Approved);
        assert_eq!(response.actor, None);
        assert!(!state.decide(id, true));
    }

    #[tokio::test]
    async fn an_asker_that_stops_waiting_leaves_nothing_to_answer() {
        let (approvers, tokens) = registered(&["alice"]);
        let alice = approvers.authenticate(&tokens[0]).unwrap();
        let a = UiApprover::identified(approvers, DEFAULT_TIMEOUT);
        let state = a.state();
        let waiting = tokio::spawn({
            let a = a.clone();
            async move { a.ask(Some("k-1"), "run deploy").await }
        });
        parked(&state).await;
        waiting.abort();
        let _ = waiting.await;
        assert!(state.list().is_empty());
        assert_eq!(state.answer("k-1", true, &alice), Answer::Unknown);
    }

    #[tokio::test]
    async fn requests_without_a_key_get_distinct_ones() {
        let (approvers, _) = registered(&["alice"]);
        let a = UiApprover::identified(approvers, DEFAULT_TIMEOUT);
        let state = a.state();
        let _first = state.park(None, "a");
        let _second = state.park(None, "b");
        let keys: Vec<_> = state.waiting().into_iter().map(|w| w.request).collect();
        assert_ne!(keys[0], keys[1]);
        let other = AppState::default();
        std::thread::sleep(Duration::from_millis(1));
        let _third = other.park(None, "c");
        assert_ne!(other.waiting()[0].request, keys[0]);
    }

    #[tokio::test]
    async fn a_revoked_approver_cannot_answer_and_the_request_keeps_waiting() {
        let dir = std::env::temp_dir().join(format!(
            "pasu-ui-revoke-{}-{}",
            std::process::id(),
            approvers::issue("x").unwrap().token
        ));
        std::fs::create_dir(&dir).unwrap();
        let path = dir.join("approvers.yaml");
        let (alice, bob) = (
            approvers::issue("alice").unwrap(),
            approvers::issue("bob").unwrap(),
        );
        let both = format!("approvers:\n{}{}", alice.entry, bob.entry);
        std::fs::write(&path, &both).unwrap();
        let registry = Approvers::from_path(&path).unwrap();
        let (alice, bob) = (
            registry.authenticate(&alice.token).unwrap(),
            registry.authenticate(&bob.token).unwrap(),
        );
        let a = UiApprover::identified(registry, DEFAULT_TIMEOUT);
        let state = a.state();
        let waiting = tokio::spawn({
            let a = a.clone();
            async move { a.ask(Some("k-1"), "run deploy").await }
        });
        parked(&state).await;

        // Alice authenticated earlier and is removed before she answers.
        std::fs::write(
            &path,
            format!(
                "approvers:\n{}",
                both.split("  - id: bob")
                    .nth(1)
                    .map(|b| format!("  - id: bob{b}"))
                    .unwrap()
            ),
        )
        .unwrap();
        assert_eq!(state.answer("k-1", true, &alice), Answer::NotCurrent);
        assert_eq!(state.list().len(), 1);
        assert_eq!(state.answer("k-1", true, &bob), Answer::Applied);
        assert_eq!(
            waiting.await.unwrap(),
            ApprovalResponse::new(ResponseKind::Approved).by("bob")
        );
        std::fs::remove_file(&path).unwrap();
        std::fs::remove_dir(&dir).unwrap();
    }

    #[test]
    fn a_session_ends_with_the_registration() {
        let dir = std::env::temp_dir().join(format!(
            "pasu-ui-session-{}-{}",
            std::process::id(),
            approvers::issue("x").unwrap().token
        ));
        std::fs::create_dir(&dir).unwrap();
        let path = dir.join("approvers.yaml");
        let alice = approvers::issue("alice").unwrap();
        std::fs::write(&path, format!("approvers:\n{}", alice.entry)).unwrap();
        let state = AppState::new(Approvers::from_path(&path).unwrap());

        assert!(state.sign_in("not-a-token").is_none());
        let session = state.sign_in(&alice.token).unwrap();
        assert_ne!(session, alice.token);
        assert_eq!(state.signed_in(&session).unwrap().id(), "alice");
        assert!(state.signed_in("").is_none());

        std::fs::write(&path, "approvers: []\n").unwrap();
        assert!(state.signed_in(&session).is_none(), "revoked approver");
        // Registering the same token again does not revive the old session.
        std::fs::write(&path, format!("approvers:\n{}", alice.entry)).unwrap();
        assert!(state.signed_in(&session).is_none());

        let session = state.sign_in(&alice.token).unwrap();
        state.sign_out(&session);
        assert!(state.signed_in(&session).is_none());
        std::fs::remove_file(&path).unwrap();
        std::fs::remove_dir(&dir).unwrap();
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
        assert!(!page("/", "body", Nav::default()).contains("/egress"));
        // Dashboard mounted → the egress tab is rendered.
        assert!(page(
            "/",
            "body",
            Nav {
                egress: true,
                runs: false
            }
        )
        .contains("href=\"/egress\""));
        // The always-present tabs stay regardless.
        assert!(page("/", "body", Nav::default()).contains("href=\"/audit\""));
    }

    #[test]
    fn console_names_current_route_and_keeps_focus_during_review() {
        let html = page(
            "/audit",
            "body",
            Nav {
                egress: true,
                runs: false,
            },
        );
        assert_eq!(html.matches("aria-current=").count(), 1);
        assert!(html.contains("<title>Audit · pasu</title>"));
        assert!(!html.contains("http-equiv=refresh"));
        assert!(!html.contains("<script"));
    }

    async fn approvals_page(state: &AppState, session: Option<&str>) -> String {
        let mut headers = HeaderMap::new();
        if let Some(session) = session {
            let cookie = format!("{SESSION_COOKIE}={session}");
            headers.insert(header::COOKIE, HeaderValue::from_str(&cookie).unwrap());
        }
        let Html(html) = index(State(state.clone()), Extension(Nav::default()), headers).await;
        html
    }

    #[tokio::test]
    async fn only_the_idle_queue_refreshes_automatically() {
        let html = approvals_page(&AppState::default(), None).await;
        assert!(html.contains("http-equiv=refresh"));
        let Html(html) = audit_index(State(AuditFeed::new(3)), Extension(Nav::default())).await;
        assert!(html.contains("No decisions recorded"));
        assert!(!html.contains("http-equiv=refresh"));
    }

    #[tokio::test]
    async fn with_nobody_registered_the_page_says_approval_is_unavailable() {
        let html = approvals_page(&AppState::default(), None).await;
        assert!(html.contains("Approvals are unavailable"));
        assert!(html.contains("--approvers"));
        assert!(!html.contains("name=token"));
    }

    #[tokio::test]
    async fn a_visitor_who_is_not_signed_in_sees_requests_and_no_answer_buttons() {
        let (approvers, _) = registered(&["alice"]);
        let state = AppState::new(approvers);
        let _waiting = state.park(Some("k-1"), "review <sample>");
        let html = approvals_page(&state, None).await;
        assert!(html.contains("review &lt;sample&gt;"));
        assert!(html.contains("type=password name=token"));
        assert!(!html.contains("name=approve"));
        // A refresh would clear a token being typed.
        assert!(!html.contains("http-equiv=refresh"));
        let idle = approvals_page(&AppState::new(registered(&["a"]).0), None).await;
        assert!(!idle.contains("http-equiv=refresh"));
    }

    #[tokio::test]
    async fn a_signed_in_approver_gets_both_choices_keyed_by_request() {
        let (approvers, tokens) = registered(&["alice"]);
        let state = AppState::new(approvers);
        let session = state.sign_in(&tokens[0]).unwrap();
        let _waiting = state.park(Some("k\"1<"), "review <sample>");
        let html = approvals_page(&state, Some(&session)).await;
        assert!(html.contains("review &lt;sample&gt;"));
        assert!(html.contains("name=approve value=true"));
        assert!(html.contains("name=approve value=false"));
        assert!(html.contains("name=id value=\"k&quot;1&lt;\""));
        assert!(html.contains("Answering as <span class=chip>alice</span>"));
        assert!(html.contains("Pending approvals"));
        assert!(!html.contains("http-equiv=refresh"));
        // Neither the token nor the session value is put on the page.
        assert!(!html.contains(&tokens[0]) && !html.contains(&session));
    }

    #[tokio::test]
    async fn audit_shows_recent_records_in_order_without_inventing_context() {
        let feed = AuditFeed::new(3);
        feed.record(&rec("first"));
        feed.record(&rec("<second>"));
        let Html(html) = audit_index(State(feed), Extension(Nav::default())).await;
        assert!(html.contains("Recent decisions"));
        assert!(html.find("&lt;second&gt;").unwrap() < html.find(">first:443<").unwrap());
        assert!(html.contains("scope=col"));
    }
}
