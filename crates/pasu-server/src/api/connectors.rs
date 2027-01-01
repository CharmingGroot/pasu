//! What the server works with, and changes of it.

use std::collections::BTreeMap;

use super::{
    authorize, blocking, caller, header, json, log, read_body, read_noted, stored, App, Arc, Bytes,
    Deserialize, Failure, HeaderMap, IntoResponse, Json, Path, Response, State, StatusCode,
    UNAVAILABLE,
};
use crate::change::{self, Refused, Wanted};
use crate::normalize::Connector;

/// Revisions that a list has.
const MAX_REVISIONS: usize = 100;
const NO_CONNECTOR: Failure = Failure(StatusCode::NOT_FOUND, "no such connector");

fn connector(app: &App, name: &str) -> Result<Arc<Connector>, Failure> {
    let setup = app.current.get();
    let source = setup.sources.get(name).ok_or(NO_CONNECTOR)?;
    Ok(Arc::clone(&source.connector))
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

/// Says what a changed bundle would do. Nothing is stored.
pub(super) async fn check(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    Path(name): Path<String>,
    body: Bytes,
) -> Result<Response, Failure> {
    authorize(&app, &headers).await?;
    connector(&app, &name)?;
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
    connector(&app, &name)?;
    let (wanted, note): (Wanted, _) = read_noted(&body)?;
    let by = caller.by(note);
    let connector = name.clone();
    let to = Arc::clone(&app);
    let applied =
        blocking(move || change::apply(&to.current, &to.store, &name, wanted, &by, log::now()))
            .await?;
    let refused = |status, body: serde_json::Value| Ok((status, Json(body)).into_response());
    match applied {
        Ok(revision) => {
            log::info(
                "bundle changed",
                json!({"connector": connector, "revision": revision.number,
                    "files": revision.changed}),
            );
            app.correlate.notify_one();
            app.respond.notify_one();
            let place = format!("/v1/connectors/{connector}/revisions/{}", revision.number);
            let headers = [(header::LOCATION, place)];
            Ok((StatusCode::CREATED, headers, Json(revision)).into_response())
        }
        Err(Refused::Problems(problems)) => refused(
            StatusCode::UNPROCESSABLE_ENTITY,
            json!({"error": "the bundle cannot be used", "problems": problems}),
        ),
        Err(Refused::Automatic(playbooks)) => refused(
            StatusCode::CONFLICT,
            json!({"error": "playbooks would start without a person", "automatic": playbooks}),
        ),
        Err(Refused::Changed) => Err(Failure(
            StatusCode::CONFLICT,
            "the bundle was changed by somebody else",
        )),
        Err(Refused::Store(error)) => {
            log::error("storage failed", json!({"error": error.to_string()}));
            Err(UNAVAILABLE)
        }
    }
}
