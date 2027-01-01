//! What the server works with, and changes of it.

use std::collections::BTreeMap;

use super::{
    authorize, blocking, caller, header, json, log, read_body, read_noted, stored, App, Arc, Bytes,
    Deserialize, Failure, HeaderMap, IntoResponse, Json, Path, Response, State, StatusCode,
    UNAVAILABLE,
};
use crate::change::{self, New, Refused, Wanted};
use crate::normalize::{draft as drafting, Connector};
use crate::shipped;
use crate::token::Token;

/// Revisions that a list has.
const MAX_REVISIONS: usize = 100;
const NO_CONNECTOR: Failure = Failure(StatusCode::NOT_FOUND, "no such connector");

fn connector(app: &App, name: &str) -> Result<Arc<Connector>, Failure> {
    let setup = app.current.get();
    let source = setup.sources.get(name).ok_or(NO_CONNECTOR)?;
    Ok(Arc::clone(&source.connector))
}

/// Where a sender puts its records.
fn path(connector: &Connector) -> String {
    let end = if connector.takes_otlp() {
        "otlp"
    } else {
        "records"
    };
    format!("/v1/connectors/{}/{end}", connector.name())
}

/// The bundles that a connector can be added from, with their texts.
pub(super) async fn templates(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
) -> Result<Response, Failure> {
    authorize(&app, &headers).await?;
    let one = |connector: &Connector| {
        json!({
            "id": connector.name(),
            "group": connector.group(),
            "version": connector.version(),
            "assets": connector.assets().is_some(),
            "kinds": connector.kinds(),
            "path": path(connector),
            "names": connector.names(),
            "files": connector.files().texts(),
        })
    };
    // The first time, all of them are read.
    let all = blocking(move || shipped::connectors().iter().map(one).collect::<Vec<_>>());
    Ok(Json(all.await?).into_response())
}

/// Writes a bundle from records that somebody has at hand. Nothing is stored.
pub(super) async fn draft(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, Failure> {
    authorize(&app, &headers).await?;
    let wanted: drafting::Wanted = read_body(&body)?;
    let drafted = blocking(move || {
        let setup = app.current.get();
        let named = setup.names.kinds.iter();
        let named = named
            .map(|(id, label)| (id.clone(), label.name.clone()))
            .collect();
        drafting::draft(wanted, &named, log::now())
    })
    .await?;
    Ok(match drafted {
        Ok(draft) => Json(draft).into_response(),
        Err(error) => {
            let body = Json(json!({"error": "unreadable sample", "reason": error.reason}));
            (StatusCode::UNPROCESSABLE_ENTITY, body).into_response()
        }
    })
}

/// Everything but the texts, in one answer.
pub(super) async fn setup(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
) -> Result<Response, Failure> {
    authorize(&app, &headers).await?;
    let current = Arc::clone(&app.current);
    // Under the lock, so that the revisions are those of the setup.
    let (setup, mut revisions) = stored(&app, move |store| {
        Ok((current.get(), store.newest_revisions()?))
    })
    .await?;
    let connectors: Vec<_> = setup
        .sources
        .iter()
        .map(|(name, source)| {
            let connector = &source.connector;
            json!({
                "id": name,
                "group": connector.group(),
                "version": connector.version(),
                "assets": connector.assets().is_some(),
                "kinds": connector.kinds(),
                "actions": connector.actions().keys().collect::<Vec<_>>(),
                "added": source.added,
                "path": path(connector),
                "has_address": source.actions.is_some(),
                "files": connector.files().texts().keys().collect::<Vec<_>>(),
                "revision": revisions.remove(name),
                "passed_over": setup.passed_over.contains(name),
            })
        })
        .collect();
    let rules: Vec<_> = setup
        .correlation
        .rules()
        .into_iter()
        .map(|rule| {
            json!({"id": rule.name, "file": rule.file, "reads": rule.reads, "creates": rule.creates})
        })
        .collect();
    Ok(Json(json!({
        "connectors": connectors,
        "rules": rules,
        "playbooks": setup.playbooks.infos(),
        "names": setup.names,
        "warnings": setup.warnings,
    }))
    .into_response())
}

/// The bundle in use, with its texts.
pub(super) async fn one(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    Path(name): Path<String>,
) -> Result<Response, Failure> {
    authorize(&app, &headers).await?;
    connector(&app, &name)?;
    let found = stored(&app, move |store| store.revision(&name)).await?;
    let (revision, files) = found.ok_or(NO_CONNECTOR)?;
    Ok(Json(json!({"revision": revision, "files": files})).into_response())
}

pub(super) async fn revisions(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    Path(name): Path<String>,
) -> Result<Response, Failure> {
    authorize(&app, &headers).await?;
    connector(&app, &name)?;
    let found = stored(&app, move |store| store.revisions(&name, MAX_REVISIONS)).await?;
    Ok(Json(found).into_response())
}

pub(super) async fn revision(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    Path((name, number)): Path<(String, String)>,
) -> Result<Response, Failure> {
    const UNKNOWN: Failure = Failure(StatusCode::NOT_FOUND, "no such revision");
    authorize(&app, &headers).await?;
    connector(&app, &name)?;
    let number: i64 = number.parse().map_err(|_| UNKNOWN)?;
    let found = stored(&app, move |store| store.revision_numbered(&name, number)).await?;
    let (revision, files) = found.ok_or(UNKNOWN)?;
    Ok(Json(json!({"revision": revision, "files": files})).into_response())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Draft {
    files: BTreeMap<String, String>,
}

/// Says what a changed bundle would do, or that of a connector which is not
/// there yet. Nothing is stored.
pub(super) async fn check(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    Path(name): Path<String>,
    body: Bytes,
) -> Result<Response, Failure> {
    authorize(&app, &headers).await?;
    let Draft { files } = read_body(&body)?;
    let checked = blocking(move || {
        let setup = app.current.get();
        change::check(&setup, &app.store, &name, files)
    })
    .await?;
    let check = checked.map_err(|error| {
        log::error("storage failed", json!({"error": error.to_string()}));
        UNAVAILABLE
    })?;
    Ok(Json(check).into_response())
}

/// Stores a changed bundle and uses it from now on.
pub(super) async fn apply(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    Path(name): Path<String>,
    body: Bytes,
) -> Result<Response, Failure> {
    let caller = caller(&app, &headers).await?;
    let (wanted, note): (Wanted, _) = read_noted(&body)?;
    let by = caller.by(note);
    let connector = name.clone();
    let to = Arc::clone(&app);
    let applied =
        blocking(move || change::apply(&to.current, &to.store, &name, wanted, &by, log::now()))
            .await?;
    let revision = match applied {
        Ok(revision) => revision,
        Err(error) => return refused(error),
    };
    log::info(
        "bundle changed",
        json!({"connector": connector, "revision": revision.number, "files": revision.changed}),
    );
    in_use(&app);
    let place = format!("/v1/connectors/{connector}/revisions/{}", revision.number);
    Ok(created(place, revision))
}

/// What waits for rules and playbooks looks at the new ones.
fn in_use(app: &App) {
    app.correlate.notify_one();
    app.respond.notify_one();
}

fn created(place: String, body: impl serde::Serialize) -> Response {
    let headers = [(header::LOCATION, place)];
    (StatusCode::CREATED, headers, Json(body)).into_response()
}

fn refused(error: Refused) -> Result<Response, Failure> {
    let conflict = |reason| Err(Failure(StatusCode::CONFLICT, reason));
    let (status, body) = match error {
        Refused::Problems(problems) => (
            StatusCode::UNPROCESSABLE_ENTITY,
            json!({"error": "the bundle cannot be used", "problems": problems}),
        ),
        Refused::Automatic(playbooks) => (
            StatusCode::CONFLICT,
            json!({"error": "playbooks would start without a person", "automatic": playbooks}),
        ),
        Refused::Changed => return conflict("the bundle was changed by somebody else"),
        Refused::Taken => return conflict("a connector has this name"),
        Refused::Configured => return conflict("the connector is in the configuration file"),
        Refused::Unknown => return Err(NO_CONNECTOR),
        Refused::Store(error) => {
            log::error("storage failed", json!({"error": error.to_string()}));
            return Err(UNAVAILABLE);
        }
    };
    Ok((status, Json(body)).into_response())
}

fn new_token() -> Result<(String, Token), Failure> {
    Token::random().map_err(|error| {
        log::error("no random numbers", json!({"error": error}));
        Failure(StatusCode::INTERNAL_SERVER_ERROR, "the request failed")
    })
}

/// Adds a connector. Only this answer has its token.
pub(super) async fn add(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, Failure> {
    let caller = caller(&app, &headers).await?;
    let (wanted, note): (New, _) = read_noted(&body)?;
    let by = caller.by(note);
    let (secret, token) = new_token()?;
    let to = Arc::clone(&app);
    let added =
        blocking(move || change::add(&to.current, &to.store, wanted, &token, &by, log::now()));
    let (name, revision) = match added.await? {
        Ok(added) => added,
        Err(error) => return refused(error),
    };
    log::info("a connector was added", json!({"connector": name}));
    in_use(&app);
    let place = format!("/v1/connectors/{name}");
    let body = json!({"id": name, "revision": revision, "token": secret});
    Ok(created(place, body))
}

/// Gives an added connector another token. Only this answer has it.
pub(super) async fn replace_token(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    Path(name): Path<String>,
) -> Result<Response, Failure> {
    authorize(&app, &headers).await?;
    let (secret, token) = new_token()?;
    let connector = name.clone();
    let replaced = blocking(move || change::replace_token(&app.current, &app.store, &name, &token));
    if let Err(error) = replaced.await? {
        return refused(error);
    }
    log::info(
        "the token of a connector was replaced",
        json!({"connector": connector}),
    );
    Ok((StatusCode::CREATED, Json(json!({"token": secret}))).into_response())
}

pub(super) async fn remove(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    Path(name): Path<String>,
) -> Result<Response, Failure> {
    let by = caller(&app, &headers).await?.by(None);
    let (to, connector) = (Arc::clone(&app), name.clone());
    let removed = blocking(move || change::remove(&to.current, &to.store, &name, &by, log::now()));
    if let Err(error) = removed.await? {
        return refused(error);
    }
    log::info("a connector was removed", json!({"connector": connector}));
    in_use(&app);
    Ok(StatusCode::NO_CONTENT.into_response())
}
