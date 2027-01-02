//! The HTTP interface: data only, no pages.
//!
//! A path names a resource and the method says what happens to it. Lists take
//! `after` and `limit`. Every error is `{"error": "..."}`, except below
//! `otlp`, where the answers are those of the protocol.

mod accounts;
mod connectors;

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use axum::body::{to_bytes, Bytes};
use axum::extract::rejection::BytesRejection;
use axum::extract::{DefaultBodyLimit, FromRequestParts, Path, Request, State};
use axum::http::request::Parts;
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, patch, post, put};
use axum::{Json, Router};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::json;
use tokio::sync::{Notify, Semaphore};

use crate::account::{Account, Gate};
use crate::asset::{AssetSource, Called, Inventory};
use crate::backup::Backups;
use crate::bus::{lock, Bus, PublishError};
use crate::event::{Event, Millis, Severity};
use crate::health::{Health, Outside, Work};
use crate::incident::{self, Actor, By, Incident, Step};
use crate::ingest::{self, accept, Refusal, Source};
use crate::log;
use crate::metrics::{Count, Look};
use crate::names::Names;
use crate::otlp::{self, Encoding, Signal, Unusable};
use crate::overview::{Overview, Period};
use crate::playbook::{Plan, Playbooks};
use crate::retain::Room;
use crate::retry::Lines;
use crate::run::{Decision, RunState};
use crate::search::Search;
use crate::setup::{Current, Setup};
use crate::store::{
    Error, Filter, Handled, IncidentFilter, Page, Restoration, Stepped, Store, Switch,
};
use crate::token::Token;

/// Raised when an older client can no longer read the answers.
pub const API_VERSION: u32 = 1;
const MAX_BODY: usize = 4 * 1024 * 1024;
const MAX_PAGE: usize = 500;
/// Events that the answer for one finding or incident has.
const MAX_FINDING_EVENTS: usize = 200;
/// Changes that the answer for one incident has.
const MAX_CHANGES: usize = 200;
/// Runs that the answer for one incident has.
const MAX_RUNS: usize = 20;
/// Assets that one answer has.
const MAX_ASSETS: usize = 2000;
/// How many assets the list says for what fails with them.
const MAX_COUNTED: usize = 50;
/// Open incidents that the answer for one asset has.
const MAX_ASSET_INCIDENTS: usize = 20;
const MAX_CONTACTS: usize = 20_000;
const MAX_INVOLVED: usize = 20_000;
/// How long a device or a contact counts that only events have shown.
const SEEN_WITHIN: Millis = 7 * 24 * 60 * 60 * 1000;
const RETRY_AFTER_SECONDS: &str = "5";

pub struct App {
    pub store: Arc<Mutex<Store>>,
    pub bus: Bus,
    pub current: Arc<Current>,
    /// Notified when a run has something to do.
    pub respond: Arc<Notify>,
    /// Notified when there are other rules.
    pub correlate: Arc<Notify>,
    pub token: Token,
    pub gate: Gate,
    pub health: Arc<Health>,
    pub lines: Arc<Lines>,
    pub backups: Arc<Backups>,
    pub started_at: Millis,
}

pub fn router(app: Arc<App>) -> Router {
    Router::new()
        .route("/healthz", get(|| async { "ok" }))
        .route("/readyz", get(ready))
        .route("/metrics", get(metrics))
        .route("/v1/version", get(version))
        .route("/v1/accounts", post(accounts::add))
        .route("/v1/accounts/{name}/password", put(accounts::set_password))
        .route("/v1/sessions", post(accounts::sign_in))
        .route("/v1/session", get(accounts::who).delete(accounts::sign_out))
        .route("/v1/connectors/{name}/records", post(ingest))
        .route("/v1/connectors/{name}/otlp/v1/logs", post(otlp_logs))
        .route("/v1/connectors/{name}/otlp/v1/traces", post(otlp_traces))
        .route("/v1/templates", get(connectors::templates))
        .route("/v1/drafts", post(connectors::draft))
        .route("/v1/connectors", post(connectors::add))
        .route(
            "/v1/connectors/{name}",
            get(connectors::one).delete(connectors::remove),
        )
        .route(
            "/v1/connectors/{name}/token",
            post(connectors::replace_token),
        )
        .route("/v1/connectors/{name}/checks", post(connectors::check))
        .route(
            "/v1/connectors/{name}/revisions",
            get(connectors::revisions).post(connectors::apply),
        )
        .route(
            "/v1/connectors/{name}/revisions/{number}",
            get(connectors::revision),
        )
        .route("/v1/setup", get(connectors::setup))
        .route("/v1/status", get(status))
        .route("/v1/storage", get(storage))
        .route("/v1/health", get(health))
        .route("/v1/alerts", get(alerts))
        .route("/v1/overview", get(overview))
        .route("/v1/events", get(events))
        .route("/v1/quarantine", get(quarantine))
        .route("/v1/flows", get(flows))
        .route("/v1/findings", get(findings))
        .route("/v1/findings/{number}", get(finding))
        .route("/v1/incidents", get(incidents))
        .route("/v1/incidents/groups", get(incident_groups))
        .route(
            "/v1/incidents/{number}",
            get(one_incident).patch(change_incident),
        )
        .route("/v1/incidents/{number}/runs", post(start_run))
        .route(
            "/v1/incidents/{number}/runs/{run}/steps/{step}",
            patch(decide_step),
        )
        .route("/v1/assets", get(assets))
        .route("/v1/assets/{number}", get(one_asset))
        .route("/v1/automation", get(automation).patch(switch_automation))
        .route("/v1/candidates", get(candidates))
        .fallback(|| async { Failure(StatusCode::NOT_FOUND, "no such resource") })
        .method_not_allowed_fallback(|| async {
            Failure(
                StatusCode::METHOD_NOT_ALLOWED,
                "the resource has no such method",
            )
        })
        .layer(DefaultBodyLimit::max(MAX_BODY))
        .with_state(app)
}

struct Failure(StatusCode, &'static str);

impl IntoResponse for Failure {
    fn into_response(self) -> Response {
        let mut response = (self.0, Json(json!({"error": self.1}))).into_response();
        retry_later(&mut response);
        response
    }
}

fn retry_later(response: &mut Response) {
    if response.status() == StatusCode::SERVICE_UNAVAILABLE {
        response.headers_mut().insert(
            header::RETRY_AFTER,
            header::HeaderValue::from_static(RETRY_AFTER_SECONDS),
        );
    }
}

const UNAUTHORIZED: Failure = Failure(StatusCode::UNAUTHORIZED, "missing or wrong token");
const TOO_LARGE: Failure = Failure(
    StatusCode::PAYLOAD_TOO_LARGE,
    "the body is too large or incomplete",
);
const UNAVAILABLE: Failure = Failure(StatusCode::SERVICE_UNAVAILABLE, "storage is unavailable");

/// Query parameters whose errors look like all others.
struct Query<T>(T);

impl<T, S> FromRequestParts<S> for Query<T>
where
    T: serde::de::DeserializeOwned,
    S: Send + Sync,
{
    type Rejection = Failure;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Failure> {
        axum::extract::Query::from_request_parts(parts, state)
            .await
            .map(|axum::extract::Query(value)| Self(value))
            .map_err(|_| Failure(StatusCode::BAD_REQUEST, "a query parameter is not valid"))
    }
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Order {
    #[default]
    Oldest,
    Newest,
    /// The most severe first. Only for incidents.
    Severity,
}

/// A list continues after the last number of a page, or before it when the
/// newest come first.
#[derive(Deserialize)]
struct List {
    #[serde(default)]
    order: Order,
    after: Option<i64>,
    before: Option<i64>,
    limit: Option<usize>,
    connector: Option<String>,
    kind: Option<String>,
    state: Option<incident::State>,
    /// One or several, with a comma between them, as are the next two.
    severity: Option<String>,
    verdict: Option<String>,
    /// The state of the last playbook, or `none`.
    run: Option<String>,
    /// The rule that found an incident last.
    rule: Option<String>,
    /// Only events since then, and only incidents that were not resolved before.
    period: Option<Period>,
    /// Only open incidents with an event since then. Resolved ones stay.
    active: Option<Period>,
    /// Words to find.
    q: Option<String>,
    /// Only events about the asset with this number, and only incidents with one.
    asset: Option<i64>,
}

impl List {
    fn page(&self) -> Result<Page, Failure> {
        let limit = self.limit.unwrap_or(MAX_PAGE).clamp(1, MAX_PAGE);
        match (&self.order, self.after, self.before) {
            (Order::Oldest, after, None) => Ok(Page::After(after.unwrap_or(0), limit)),
            (Order::Newest, None, before) => Ok(Page::Before(before, limit)),
            (Order::Severity, ..) => Err(Failure(
                StatusCode::BAD_REQUEST,
                "the most severe first is for incidents, without `after` and `before`",
            )),
            _ => Err(Failure(
                StatusCode::BAD_REQUEST,
                "`after` is for the oldest first, `before` for the newest first",
            )),
        }
    }

    /// Both read from the newest event back.
    fn search(&self, app: &App) -> Result<Option<Search>, Failure> {
        let narrowed = self.q.is_some() || self.period.is_some() || self.severity.is_some();
        if (narrowed || self.asset.is_some()) && matches!(self.order, Order::Oldest) {
            return Err(Failure(
                StatusCode::BAD_REQUEST,
                "`q`, `period`, `severity` and `asset` are not for the oldest first",
            ));
        }
        search(app, self.q.as_deref())
    }
}

async fn ready(State(app): State<Arc<App>>) -> Result<&'static str, Failure> {
    stored(&app, |store| store.check_writable())
        .await
        .map(|()| "ok")
}

async fn version() -> Json<serde_json::Value> {
    Json(json!({"api": API_VERSION, "server": env!("CARGO_PKG_VERSION")}))
}

async fn ingest(
    State(app): State<Arc<App>>,
    Path(name): Path<String>,
    headers: HeaderMap,
    body: Result<Bytes, BytesRejection>,
) -> Result<Response, Failure> {
    let source = sender(&app, &name, &headers)?;
    let bus = app.bus.clone();
    let body = body.map_err(|_| unreadable(&app, &name, TOO_LARGE))?;
    let result = blocking(move || accept(&source.connector, &bus, &body, log::now())).await?;
    match result {
        Ok(appended) => Ok(Json(appended).into_response()),
        Err(Refusal::Unreadable(reason)) => {
            log::error(
                "request refused",
                json!({"connector": name, "reason": reason}),
            );
            let answer = Failure(StatusCode::BAD_REQUEST, "the body cannot be read");
            Err(unreadable(&app, &name, answer))
        }
        Err(Refusal::Publish(error)) => Err(not_stored(&name, &error)),
    }
}

async fn otlp_logs(state: State<Arc<App>>, name: Path<String>, request: Request) -> Response {
    receive_otlp(Signal::Logs, state, name, request).await
}

async fn otlp_traces(state: State<Arc<App>>, name: Path<String>, request: Request) -> Response {
    receive_otlp(Signal::Traces, state, name, request).await
}

async fn receive_otlp(
    signal: Signal,
    State(app): State<Arc<App>>,
    Path(name): Path<String>,
    request: Request,
) -> Response {
    let encoding = Encoding::of(request.headers());
    // An answer to an unknown content type is written as the default one.
    let format = encoding.unwrap_or(Encoding::Protobuf);
    match store_otlp(signal, encoding, app, name, request).await {
        Ok(rejected) => format.success(signal, rejected),
        Err(Failure(status, message)) => {
            let mut response = format.failure(status, message);
            retry_later(&mut response);
            response
        }
    }
}

/// How many of the records are not stored, and never will be.
async fn store_otlp(
    signal: Signal,
    encoding: Option<Encoding>,
    app: Arc<App>,
    name: String,
    request: Request,
) -> Result<usize, Failure> {
    let (parts, body) = request.into_parts();
    // Before the body is read: it can be larger than that of other requests.
    let source = sender(&app, &name, &parts.headers)?;
    if !source.connector.takes_otlp() {
        return Err(Failure(
            StatusCode::NOT_FOUND,
            "the connector does not take OTLP",
        ));
    }
    let encoding = encoding.ok_or_else(|| {
        let message = "the content type must be application/x-protobuf or application/json";
        let answer = Failure(StatusCode::UNSUPPORTED_MEDIA_TYPE, message);
        unreadable(&app, &name, answer)
    })?;
    let body = to_bytes(body, otlp::MAX_BODY)
        .await
        .map_err(|_| unreadable(&app, &name, TOO_LARGE))?;
    // Reading a request takes many times its size in memory.
    static READING: Semaphore = Semaphore::const_new(1);
    let permit = READING.acquire().await.map_err(|_| UNAVAILABLE)?;
    let bus = app.bus.clone();
    let result = blocking(move || {
        let _permit = permit;
        let body = otlp::decompress(&parts.headers, body.into())?;
        let read = otlp::records(signal, encoding, &body)?;
        let stored = ingest::store(&source.connector, &bus, &body, read.records, log::now());
        Ok(stored.map(|appended| {
            let rejected = [(Count::Rejected, read.rejected)];
            bus.metrics().add(source.connector.name(), &rejected);
            read.rejected + appended.conflicts
        }))
    })
    .await?;
    let stored = result.map_err(|unusable| {
        let (status, reason) = match unusable {
            Unusable::TooLarge(reason) => (StatusCode::PAYLOAD_TOO_LARGE, reason),
            Unusable::Unreadable(reason) => (StatusCode::BAD_REQUEST, reason),
            Unusable::Unsupported(reason) => (StatusCode::UNSUPPORTED_MEDIA_TYPE, reason),
        };
        log::error(
            "request refused",
            json!({"connector": name, "reason": reason}),
        );
        unreadable(&app, &name, Failure(status, reason))
    })?;
    let rejected = stored.map_err(|error| not_stored(&name, &error))?;
    if rejected > 0 {
        log::error(
            "records refused",
            json!({"connector": name, "records": rejected}),
        );
    }
    Ok(rejected)
}

/// The connector that a request is for. An unknown one and a wrong token get
/// the same answer.
fn sender(app: &App, name: &str, headers: &HeaderMap) -> Result<Source, Failure> {
    let setup = app.current.get();
    let source = setup.sources.get(name);
    // A name that is not known is not counted: anyone can make up more of them.
    let source = source.ok_or(UNAUTHORIZED)?;
    if !bearer(headers).is_some_and(|secret| source.token.matches(secret)) {
        app.bus.metrics().one(name, Count::Unauthorized);
        return Err(UNAUTHORIZED);
    }
    Ok(source.clone())
}

/// Counts a request that is of no use however often it is sent.
fn unreadable(app: &App, connector: &str, answer: Failure) -> Failure {
    app.bus.metrics().one(connector, Count::Unreadable);
    answer
}

fn not_stored(connector: &str, error: &PublishError) -> Failure {
    match error {
        PublishError::Full => Failure(StatusCode::SERVICE_UNAVAILABLE, "too many records wait"),
        PublishError::NoRoom => Failure(StatusCode::SERVICE_UNAVAILABLE, "too little disk space"),
        PublishError::Store(error) => {
            log::error(
                "records not stored",
                json!({"connector": connector, "error": error.to_string()}),
            );
            UNAVAILABLE
        }
    }
}

/// For Prometheus. What the server counted is worth knowing also while the
/// database does not answer.
async fn metrics(State(app): State<Arc<App>>, headers: HeaderMap) -> Result<Response, Failure> {
    authorize(&app, &headers).await?;
    let consumer = app.bus.consumer();
    let now = log::now();
    let look = stored(&app, move |store| {
        Ok(Look {
            pending: store.pending(consumer)?,
            waiting: store.waiting(consumer, now)?,
            database: store.size()?,
        })
    });
    let look = look.await.ok();
    let setup = app.current.get();
    let connectors = setup.sources.keys().map(String::as_str);
    let room = app.bus.space().room();
    let text = app.bus.metrics().text(connectors, look.as_ref(), room, now);
    let form = "text/plain; version=0.0.4; charset=utf-8";
    Ok(([(header::CONTENT_TYPE, form)], text).into_response())
}

async fn status(State(app): State<Arc<App>>, headers: HeaderMap) -> Result<Response, Failure> {
    authorize(&app, &headers).await?;
    let consumer = app.bus.consumer();
    let counts = stored(&app, move |store| store.counts(consumer)).await?;
    let setup = app.current.get();
    let connectors: BTreeMap<_, _> = setup
        .sources
        .iter()
        .map(|(name, source)| (name, source.connector.version()))
        .collect();
    let correlation = setup.correlation.status();
    Ok(Json(json!({
        "counts": counts,
        "connectors": connectors,
        "correlation": {
            "as_of": correlation.as_of,
            "took_ms": correlation.took_ms,
            "candidates": correlation.candidates.len(),
            "skipped": correlation.skipped,
            "invalid_events": correlation.invalid_events.len(),
            "incomplete": correlation.incomplete,
        },
    }))
    .into_response())
}

#[derive(Deserialize)]
struct Since {
    #[serde(default)]
    period: Period,
}

#[derive(Serialize)]
struct Front<'a> {
    #[serde(flatten)]
    overview: Overview,
    names: &'a Names,
    automation: Automation,
    storage: Room,
    /// Kinds of work that stopped.
    stalled: Vec<Work>,
    /// Times that the database knows nothing of.
    restorations: Vec<Restoration>,
}

/// Whether each kind of work goes on. Answers without the database too, which
/// can be the reason why one does not.
async fn health(State(app): State<Arc<App>>, headers: HeaderMap) -> Result<Response, Failure> {
    authorize(&app, &headers).await?;
    let consumer = app.bus.consumer();
    let waiting = stored(&app, move |store| store.waiting(consumer, log::now())).await;
    Ok(Json(json!({
        "work": app.health.states(),
        "waiting_since": waiting.ok(),
        "heartbeat": app.health.signal(Outside::Heartbeat),
        "alerts": app.health.signal(Outside::Alerts),
    }))
    .into_response())
}

/// What needs a person, or needed one.
async fn alerts(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    Query(list): Query<List>,
) -> Result<Response, Failure> {
    authorize(&app, &headers).await?;
    let page = list.page()?;
    let rows = stored(&app, move |store| store.alerts(page)).await?;
    Ok(Json(rows).into_response())
}

/// The room there is, and how many records were removed or not taken.
async fn storage(State(app): State<Arc<App>>, headers: HeaderMap) -> Result<Response, Failure> {
    authorize(&app, &headers).await?;
    let (size, oldest, losses, restorations) = stored(&app, |store| {
        Ok((
            store.size()?,
            store.oldest_receipt()?,
            store.losses()?,
            store.restorations()?,
        ))
    })
    .await?;
    Ok(Json(json!({
        "room": app.bus.space().room(),
        "database": size,
        "oldest_received_at": oldest,
        "losses": losses,
        "backup": app.backups.status(),
        "restorations": restorations,
    }))
    .into_response())
}

/// Everything the first page of a client shows, in one answer.
async fn overview(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    Query(since): Query<Since>,
) -> Result<Response, Failure> {
    authorize(&app, &headers).await?;
    let now = log::now();
    let bars = since.period.bars(now);
    let (totals, switch, restorations) = stored(&app, move |store| {
        Ok((store.totals(bars)?, store.switch()?, store.restorations()?))
    })
    .await?;
    let setup = app.current.get();
    let overview = Overview::new(
        &setup.sources,
        &setup.correlation,
        &app.lines,
        totals,
        bars,
        now,
        app.started_at,
    );
    let front = Front {
        overview,
        names: &setup.known,
        automation: Automation::new(&setup, switch),
        storage: app.bus.space().room(),
        stalled: app.health.stalled(),
        restorations,
    };
    Ok(Json(front).into_response())
}

/// Results that a later event can still prevent, soonest decided first.
async fn candidates(State(app): State<Arc<App>>, headers: HeaderMap) -> Result<Response, Failure> {
    authorize(&app, &headers).await?;
    let mut candidates = app.current.get().correlation.status().candidates;
    candidates.truncate(MAX_PAGE);
    Ok(Json(candidates).into_response())
}

fn search(app: &App, text: Option<&str>) -> Result<Option<Search>, Failure> {
    let setup = app.current.get();
    let connectors: Vec<_> = setup.sources.keys().map(String::as_str).collect();
    Search::new(text.unwrap_or_default(), &setup.known, &connectors)
        .map_err(|reason| Failure(StatusCode::BAD_REQUEST, reason))
}

/// The values of a list with commas.
fn several<T: DeserializeOwned>(text: Option<&str>) -> Result<Vec<T>, Failure> {
    let values = text.unwrap_or_default().split(',');
    values
        .filter(|value| !value.is_empty())
        .map(|value| serde_json::from_value(json!(value)))
        .collect::<Result<_, _>>()
        .map_err(|_| Failure(StatusCode::BAD_REQUEST, "a filter has an unknown value"))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Found {
    #[serde(default)]
    period: Period,
    severity: Option<String>,
    q: Option<String>,
    asset: Option<i64>,
}

/// How many events of a period are found, by connector and kind.
async fn flows(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    Query(found): Query<Found>,
) -> Result<Response, Failure> {
    authorize(&app, &headers).await?;
    let bars = found.period.bars(log::now());
    let search = search(&app, found.q.as_deref())?;
    let severity: Vec<Severity> = several(found.severity.as_deref())?;
    let about = about(&app, found.asset).await?;
    let flows = stored(&app, move |store| {
        if search.is_none() && severity.is_empty() && about.is_none() {
            return Ok(store.totals(bars)?.flows);
        }
        store.flows(bars, search.as_ref(), &severity, about.as_ref())
    })
    .await?;
    Ok(Json(flows).into_response())
}

async fn events(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    Query(list): Query<List>,
) -> Result<Response, Failure> {
    authorize(&app, &headers).await?;
    let page = list.page()?;
    let filter = Filter {
        search: list.search(&app)?,
        severity: several(list.severity.as_deref())?,
        since: list.period.map(|period| period.bars(log::now()).since),
        connector: list.connector,
        kind: list.kind,
        about: about(&app, list.asset).await?,
    };
    let rows = stored(&app, move |store| store.events(page, &filter)).await?;
    Ok(Json(numbered(&rows)).into_response())
}

/// What events call the asset with this number.
async fn about(app: &Arc<App>, asset: Option<i64>) -> Result<Option<Called>, Failure> {
    Ok(match asset {
        Some(number) => Some(inventory(app).await?.called(number)),
        None => None,
    })
}

fn numbered(rows: &[(i64, Event)]) -> Vec<serde_json::Value> {
    rows.iter()
        .map(|(seq, event)| json!({"seq": seq, "event": event}))
        .collect()
}

async fn quarantine(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    Query(list): Query<List>,
) -> Result<Response, Failure> {
    authorize(&app, &headers).await?;
    let page = list.page()?;
    let rows = stored(&app, move |store| store.quarantined(page)).await?;
    Ok(Json(rows).into_response())
}

async fn findings(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    Query(list): Query<List>,
) -> Result<Response, Failure> {
    authorize(&app, &headers).await?;
    let page = list.page()?;
    let rows = stored(&app, move |store| store.findings(page)).await?;
    Ok(Json(rows).into_response())
}

/// One finding with its first events.
async fn finding(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    Path(number): Path<String>,
) -> Result<Response, Failure> {
    const UNKNOWN: Failure = Failure(StatusCode::NOT_FOUND, "no such finding");
    authorize(&app, &headers).await?;
    let number: i64 = number.parse().map_err(|_| UNKNOWN)?;
    let (finding, events) = stored(&app, move |store| {
        let one = store.findings(Page::After(number.saturating_sub(1), 1))?;
        let one = one.into_iter().find(|one| one.number == number);
        Ok((one, store.finding_events(number, MAX_FINDING_EVENTS)?))
    })
    .await?;
    let finding = finding.ok_or(UNKNOWN)?;
    Ok(Json(json!({"finding": finding, "events": numbered(&events)})).into_response())
}

async fn incidents(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    Query(list): Query<List>,
) -> Result<Response, Failure> {
    authorize(&app, &headers).await?;
    let worst_first = matches!(list.order, Order::Severity);
    let page = match worst_first {
        true if list.after.is_none() && list.before.is_none() => {
            Page::Before(None, list.limit.unwrap_or(MAX_PAGE).clamp(1, MAX_PAGE))
        }
        _ => list.page()?,
    };
    let wanted = IncidentFilter {
        search: list.search(&app)?,
        about: about(&app, list.asset).await?,
        worst_first,
        ..incident_filter(&list)?
    };
    let rows = stored(&app, move |store| store.incidents(page, &wanted)).await?;
    Ok(Json(rows).into_response())
}

/// All incidents that are wanted, by state and rule.
async fn incident_groups(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    Query(list): Query<List>,
) -> Result<Response, Failure> {
    authorize(&app, &headers).await?;
    let wanted = IncidentFilter {
        search: search(&app, list.q.as_deref())?,
        about: about(&app, list.asset).await?,
        ..incident_filter(&list)?
    };
    let groups = stored(&app, move |store| store.incident_groups(&wanted)).await?;
    Ok(Json(groups).into_response())
}

/// What a list of incidents is narrowed to, without the words.
fn incident_filter(list: &List) -> Result<IncidentFilter, Failure> {
    let since = |period: Option<Period>| period.map(|period| period.bars(log::now()).since);
    let runs = several::<String>(list.run.as_deref())?;
    let runs = runs.iter().map(|run| match run.as_str() {
        "none" => Ok(vec![None]),
        state => Ok(several(Some(state))?.into_iter().map(Some).collect()),
    });
    Ok(IncidentFilter {
        state: list.state,
        severity: several(list.severity.as_deref())?,
        verdicts: several(list.verdict.as_deref())?,
        kinds: several(list.kind.as_deref())?,
        runs: runs.collect::<Result<Vec<Vec<_>>, Failure>>()?.concat(),
        rule: list.rule.clone(),
        resolved_since: since(list.period),
        active_since: since(list.active),
        ..IncidentFilter::default()
    })
}

const NO_INCIDENT: Failure = Failure(StatusCode::NOT_FOUND, "no such incident");

/// One incident with its first events, what was done and what can be done.
async fn one_incident(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    Path(number): Path<String>,
) -> Result<Response, Failure> {
    authorize(&app, &headers).await?;
    let number: i64 = number.parse().map_err(|_| NO_INCIDENT)?;
    let current = Arc::clone(&app.current);
    let answer = stored(&app, move |store| {
        let playbooks = &current.get().playbooks;
        let Some(incident) = store.incident(number)? else {
            return Ok(None);
        };
        Ok(Some(json!({
            "events": numbered(&store.incident_events(number, MAX_FINDING_EVENTS)?),
            "changes": store.incident_changes(number, MAX_CHANGES)?,
            "plans": plans(playbooks, store, &incident)?,
            "runs": store.runs(number, MAX_RUNS)?,
            "held": store.held(number)?,
            "undos": store.undos(number, playbooks, MAX_RUNS)?,
            "incident": incident,
        })))
    })
    .await?;
    Ok(Json(answer.ok_or(NO_INCIDENT)?).into_response())
}

/// None while a playbook is at work, and after the end.
fn plans(playbooks: &Playbooks, store: &Store, incident: &Incident) -> Result<Vec<Plan>, Error> {
    let at_work = incident
        .run
        .as_ref()
        .is_some_and(|run| matches!(run.state, RunState::Running | RunState::Watching));
    if at_work || incident.state == incident::State::Resolved {
        return Ok(Vec::new());
    }
    let facts = store.facts(incident.number, playbooks.targets())?;
    Ok(playbooks.plans(incident, &facts))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Approval {
    /// The playbook to start, or the run to take back. One of the two.
    playbook: Option<String>,
    undoes: Option<i64>,
    /// The id of the plan that the person saw.
    plan: String,
}

const NOT_READY: Failure = Failure(StatusCode::CONFLICT, "one of the steps cannot be done");

/// Starts a playbook, or takes back a run, if the plan is still the one that
/// was approved.
async fn start_run(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    Path(number): Path<String>,
    body: Bytes,
) -> Result<Response, Failure> {
    let caller = caller(&app, &headers).await?;
    let number: i64 = number.parse().map_err(|_| NO_INCIDENT)?;
    let (approval, note): (Approval, _) = read_noted(&body)?;
    let by = caller.by(note);
    let current = Arc::clone(&app.current);
    // One lock over all of it: nothing changes between the check and the start.
    let started = stored(&app, move |store| {
        let playbooks = &current.get().playbooks;
        let Some(incident) = store.incident(number)? else {
            return Ok(Err(NO_INCIDENT));
        };
        let handled = match (approval.playbook, approval.undoes) {
            (Some(playbook), None) => {
                let plans = plans(playbooks, store, &incident)?;
                let plan = plans.iter().find(|plan| plan.playbook == playbook);
                let Some(plan) = plan.filter(|plan| plan.id == approval.plan) else {
                    return Ok(Err(CHANGED));
                };
                if !plan.is_ready() {
                    return Ok(Err(NOT_READY));
                }
                store.start_run(number, plan, &by, log::now())?
            }
            (None, Some(run)) => {
                let undos = store.undos(number, playbooks, MAX_RUNS)?;
                let undo = undos.iter().find(|undo| undo.run == run);
                let Some(undo) = undo.filter(|undo| undo.id == approval.plan) else {
                    return Ok(Err(CHANGED));
                };
                if !undo.is_ready() {
                    return Ok(Err(NOT_READY));
                }
                store.start_undo(number, undo, &by, log::now())?;
                Handled::Done
            }
            _ => {
                return Ok(Err(Failure(
                    StatusCode::BAD_REQUEST,
                    "name either a playbook or a run to undo",
                )))
            }
        };
        let run = store.runs(number, 1)?.pop();
        Ok(done(handled).map(|()| run))
    })
    .await??;
    app.respond.notify_one();
    Ok((StatusCode::CREATED, Json(started)).into_response())
}

async fn decide_step(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    Path((number, run, step)): Path<(String, String, String)>,
    body: Bytes,
) -> Result<Response, Failure> {
    let caller = caller(&app, &headers).await?;
    let place = |text: String| text.parse::<i64>().map_err(|_| NO_STEP);
    let (number, run, step) = (place(number)?, place(run)?, place(step)?);
    let (decision, note): (Decision, _) = read_noted(&body)?;
    let by = caller.by(note);
    decision
        .check()
        .map_err(|reason| Failure(StatusCode::BAD_REQUEST, reason))?;
    let run = stored(&app, move |store| {
        let handled = store.decide_step(number, run, step, decision, &by, log::now())?;
        let run = store.runs(number, 1)?.pop();
        Ok(done(handled).map(|()| run))
    })
    .await??;
    app.respond.notify_one();
    Ok(Json(run).into_response())
}

/// Playbooks that start without a person, and whether they may now.
#[derive(Serialize)]
struct Automation {
    #[serde(flatten)]
    switch: Switch,
    playbooks: Vec<String>,
}

impl Automation {
    fn new(setup: &Setup, switch: Switch) -> Self {
        let playbooks = setup.playbooks.automatic();
        let playbooks = playbooks.into_iter().map(|one| one.name).collect();
        Self { switch, playbooks }
    }
}

async fn automation(State(app): State<Arc<App>>, headers: HeaderMap) -> Result<Response, Failure> {
    authorize(&app, &headers).await?;
    let switch = stored(&app, |store| store.switch()).await?;
    Ok(Json(Automation::new(&app.current.get(), switch)).into_response())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Wanted {
    stopped: bool,
}

async fn switch_automation(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, Failure> {
    let by = caller(&app, &headers).await?.by(None);
    let Wanted { stopped } = read_body(&body)?;
    let switch = stored(&app, move |store| {
        store.set_switch(stopped, &by, log::now())
    })
    .await?;
    log::info("automatic playbooks", json!({"stopped": stopped}));
    Ok(Json(Automation::new(&app.current.get(), switch)).into_response())
}

/// The assets as they are now.
async fn inventory(app: &Arc<App>) -> Result<Inventory, Failure> {
    let now = log::now();
    let since = now.saturating_sub(SEEN_WITHIN);
    let (records, contacts, involved, last) = stored(app, move |store| {
        Ok((
            store.asset_records(since)?,
            store.contacts(since, MAX_CONTACTS)?,
            store.involved(MAX_INVOLVED)?,
            store.receptions()?,
        ))
    })
    .await?;
    let setup = app.current.get();
    let sources = setup.sources.iter().filter_map(|(name, source)| {
        let last = last.get(name).copied();
        Some(AssetSource {
            connector: name.clone(),
            covers: source.connector.assets()?.covers.clone(),
            last_received_at: last,
            silent: source.is_silent(last, app.started_at, now),
            assets: 0,
        })
    });
    let sources = sources.collect();
    blocking(move || Inventory::new(records, sources, &contacts, &involved)).await
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Wish {
    q: Option<String>,
}

/// The assets that matter most, with what links them, in one answer.
async fn assets(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    Query(wish): Query<Wish>,
) -> Result<Response, Failure> {
    authorize(&app, &headers).await?;
    let search = search(&app, wish.q.as_deref())?;
    let mut all = inventory(&app).await?;
    let (all, total) = blocking(move || {
        all.count_affected(MAX_COUNTED);
        if let Some(search) = search {
            all.keep(&search);
        }
        let total = all.first(MAX_ASSETS);
        (all, total)
    })
    .await?;
    Ok(Json(json!({
        "total": total,
        "sources": all.sources,
        "assets": all.assets,
        "links": all.links,
        "incomplete": all.incomplete,
    }))
    .into_response())
}

/// One asset with what each source says of it and what fails with it.
async fn one_asset(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    Path(number): Path<String>,
) -> Result<Response, Failure> {
    const UNKNOWN: Failure = Failure(StatusCode::NOT_FOUND, "no such asset");
    authorize(&app, &headers).await?;
    let number: i64 = number.parse().map_err(|_| UNKNOWN)?;
    let all = inventory(&app).await?;
    let watches = app.current.get().correlation.status().watches;
    let (all, rules) = blocking(move || {
        let rules = all.watched(number, &watches);
        (all, rules)
    })
    .await?;
    let (asset, records) = all.asset(number).ok_or(UNKNOWN)?;
    let mut newest = asset.incidents.clone();
    newest.sort_unstable_by(|a, b| b.cmp(a));
    newest.truncate(MAX_ASSET_INCIDENTS);
    let incidents = stored(&app, move |store| {
        let found = newest.into_iter().map(|one| store.incident(one));
        Ok(found
            .collect::<Result<Vec<_>, _>>()?
            .into_iter()
            .flatten()
            .collect::<Vec<_>>())
    })
    .await?;
    Ok(Json(json!({
        "asset": asset,
        "records": records,
        "affected": all.affected(number),
        "rules": rules,
        "incidents": incidents,
    }))
    .into_response())
}

const NO_STEP: Failure = Failure(StatusCode::NOT_FOUND, "no such step");
const CHANGED: Failure = Failure(
    StatusCode::CONFLICT,
    "the incident or the playbook is not as it was",
);

fn done(handled: Handled) -> Result<(), Failure> {
    match handled {
        Handled::Done => Ok(()),
        Handled::Elsewhere => Err(CHANGED),
        Handled::Unknown => Err(NO_STEP),
    }
}

const UNREADABLE: Failure = Failure(StatusCode::BAD_REQUEST, "the body cannot be read");

fn read_body<T: DeserializeOwned>(body: &Bytes) -> Result<T, Failure> {
    serde_json::from_slice(body).map_err(|_| UNREADABLE)
}

/// A body that can also say why in `note`.
fn read_noted<T: DeserializeOwned>(body: &Bytes) -> Result<(T, Option<String>), Failure> {
    let mut fields: serde_json::Map<String, serde_json::Value> = read_body(body)?;
    let note: Option<String> = match fields.remove("note") {
        Some(note) => read(note)?,
        None => None,
    };
    let note = incident::note(note.as_deref().unwrap_or_default())
        .map_err(|reason| Failure(StatusCode::BAD_REQUEST, reason))?;
    Ok((read(fields.into())?, note))
}

fn read<T: DeserializeOwned>(value: serde_json::Value) -> Result<T, Failure> {
    serde_json::from_value(value).map_err(|_| UNREADABLE)
}

async fn change_incident(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    Path(number): Path<String>,
    body: Bytes,
) -> Result<Response, Failure> {
    let caller = caller(&app, &headers).await?;
    let number: i64 = number.parse().map_err(|_| NO_INCIDENT)?;
    let (step, note): (Step, _) = read_noted(&body)?;
    let by = caller.by(note);
    step.check()
        .map_err(|reason| Failure(StatusCode::BAD_REQUEST, reason))?;
    let now = log::now();
    match stored(&app, move |store| store.step(number, step, &by, now)).await? {
        Stepped::Done(incident) => Ok(Json(incident).into_response()),
        Stepped::Elsewhere => Err(Failure(
            StatusCode::CONFLICT,
            "the incident is in another state",
        )),
        Stepped::Unknown => Err(NO_INCIDENT),
    }
}

/// Who asks. Both can read and change everything.
enum Caller {
    /// A program, with the API token.
    Token,
    Account(Account),
}

impl Caller {
    fn by(self, note: Option<String>) -> By {
        let (actor, name) = match self {
            Self::Token => (Actor::Program, None),
            Self::Account(account) => (Actor::Person, Some(account.name)),
        };
        By { actor, name, note }
    }
}

async fn caller(app: &Arc<App>, headers: &HeaderMap) -> Result<Caller, Failure> {
    let secret = bearer(headers).ok_or(UNAUTHORIZED)?;
    if app.token.matches(secret) {
        return Ok(Caller::Token);
    }
    let token = Token::new(secret).map_err(|_| UNAUTHORIZED)?;
    let now = log::now();
    let account = stored(app, move |store| store.session(&token, now)).await?;
    account.map(Caller::Account).ok_or(UNAUTHORIZED)
}

async fn authorize(app: &Arc<App>, headers: &HeaderMap) -> Result<(), Failure> {
    caller(app, headers).await.map(|_| ())
}

fn bearer(headers: &HeaderMap) -> Option<&str> {
    headers
        .get(header::AUTHORIZATION)?
        .to_str()
        .ok()?
        .strip_prefix("Bearer ")
}

async fn stored<T, F>(app: &Arc<App>, work: F) -> Result<T, Failure>
where
    T: Send + 'static,
    F: FnOnce(&mut Store) -> Result<T, Error> + Send + 'static,
{
    let store = Arc::clone(&app.store);
    blocking(move || work(&mut lock(&store)))
        .await?
        .map_err(|error| {
            log::error("storage failed", json!({"error": error.to_string()}));
            UNAVAILABLE
        })
}

async fn blocking<T, F>(work: F) -> Result<T, Failure>
where
    T: Send + 'static,
    F: FnOnce() -> T + Send + 'static,
{
    tokio::task::spawn_blocking(work)
        .await
        .map_err(|_| Failure(StatusCode::INTERNAL_SERVER_ERROR, "the request failed"))
}
