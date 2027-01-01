//! Signing in and out. The API token makes accounts and replaces a forgotten
//! password.

use super::{
    authorize, bearer, blocking, caller, log, read_body, stored, App, Arc, Bytes, Caller, Failure,
    HeaderMap, IntoResponse, Json, Path, Response, State, StatusCode, UNAUTHORIZED,
};
use crate::account::{self, check_password, Account};
use crate::token::Token;
use axum::http::header;
use serde::{Deserialize, Serialize};
use serde_json::json;

const NOT_THE_TOKEN: Failure = Failure(StatusCode::FORBIDDEN, "this needs the API token");
const WRONG: Failure = Failure(StatusCode::UNAUTHORIZED, "wrong name or password");
/// Not 401: the session goes on.
const WRONG_PASSWORD: Failure = Failure(StatusCode::FORBIDDEN, "wrong password");
const MEANWHILE: Failure = Failure(StatusCode::CONFLICT, "the password changed meanwhile");
const TOO_MANY: Failure = Failure(StatusCode::TOO_MANY_REQUESTS, "too many failures");

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Credentials {
    name: String,
    password: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct NewPassword {
    /// The one until now, from a person who is signed in.
    current: Option<String>,
    password: String,
}

fn valid<T>(answer: Result<T, &'static str>) -> Result<T, Failure> {
    answer.map_err(|reason| Failure(StatusCode::BAD_REQUEST, reason))
}

async fn hash(app: &App, password: String) -> Result<String, Failure> {
    let _one = app.gate.hashing.acquire().await;
    blocking(move || account::hash(&password))
        .await?
        .map_err(|error| {
            log::error("hashing failed", json!({"error": error}));
            Failure(StatusCode::INTERNAL_SERVER_ERROR, "the request failed")
        })
}

/// The account that has this name and password, with the hash.
async fn known(
    app: &Arc<App>,
    name: &str,
    password: String,
) -> Result<Result<(Account, String), Failure>, Failure> {
    if !app.gate.try_once(name, log::now()) {
        return Ok(Err(TOO_MANY));
    }
    let wanted = name.to_owned();
    let found = stored(app, move |store| store.account(&wanted)).await?;
    let hash = found.as_ref().map(|(_, hash)| hash.clone());
    let _one = app.gate.hashing.acquire().await;
    let right = blocking(move || account::verify(&password, hash.as_deref())).await?;
    match found {
        Some(found) if right => {
            app.gate.passed(name);
            Ok(Ok(found))
        }
        _ => {
            // Not the name: a password is easily typed in its place.
            log::info("a sign-in failed", json!({}));
            Ok(Err(WRONG))
        }
    }
}

fn refused(failure: Failure) -> Response {
    let wait = failure.0 == StatusCode::TOO_MANY_REQUESTS;
    let mut response = failure.into_response();
    if wait {
        let seconds = header::HeaderValue::from(account::WAIT / 1000);
        response.headers_mut().insert(header::RETRY_AFTER, seconds);
    }
    response
}

pub(super) async fn add(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, Failure> {
    let Caller::Token = caller(&app, &headers).await? else {
        return Err(NOT_THE_TOKEN);
    };
    let Credentials { name, password } = read_body(&body)?;
    let name = valid(account::name(&name))?.to_owned();
    valid(check_password(&password))?;
    let hash = hash(&app, password).await?;
    let now = log::now();
    let added = stored(&app, move |store| store.add_account(&name, &hash, now)).await?;
    let added = added.ok_or(Failure(StatusCode::CONFLICT, "the name is taken"))?;
    log::info("an account was added", json!({"account": added.number}));
    Ok((StatusCode::CREATED, Json(added)).into_response())
}

/// A person replaces the own password, the API token any.
pub(super) async fn set_password(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    Path(name): Path<String>,
    body: Bytes,
) -> Result<Response, Failure> {
    let caller = caller(&app, &headers).await?;
    let NewPassword { current, password } = read_body(&body)?;
    valid(check_password(&password))?;
    let (account, before, keep) = match caller {
        Caller::Token => {
            let found = stored(&app, move |store| store.account(&name)).await?;
            let unknown = Failure(StatusCode::NOT_FOUND, "no such account");
            let (account, before) = found.ok_or(unknown)?;
            (account, before, None)
        }
        Caller::Account(own) => {
            if !own.name.eq_ignore_ascii_case(&name) {
                return Err(NOT_THE_TOKEN);
            }
            let current = current.ok_or(WRONG_PASSWORD)?;
            let (account, before) = match known(&app, &own.name, current).await? {
                Ok(found) => found,
                Err(failure) if failure.0 == StatusCode::UNAUTHORIZED => {
                    return Err(WRONG_PASSWORD)
                }
                Err(failure) => return Ok(refused(failure)),
            };
            (account, before, token(&headers))
        }
    };
    let hash = hash(&app, password).await?;
    let number = account.number;
    let changed = stored(&app, move |store| {
        store.set_password(number, &before, &hash, keep.as_ref())
    });
    if !changed.await? {
        return Err(MEANWHILE);
    }
    app.gate.passed(&account.name);
    log::info("a password was replaced", json!({"account": number}));
    Ok(Json(account).into_response())
}

/// Whose session this is.
pub(super) async fn who(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
) -> Result<Response, Failure> {
    match caller(&app, &headers).await? {
        Caller::Account(account) => Ok(Json(json!({"account": account})).into_response()),
        Caller::Token => Err(Failure(StatusCode::NOT_FOUND, "the token has no session")),
    }
}

pub(super) async fn sign_in(State(app): State<Arc<App>>, body: Bytes) -> Result<Response, Failure> {
    #[derive(Serialize)]
    struct Opened {
        token: String,
        account: Account,
    }
    let Credentials { name, password } = read_body(&body)?;
    if !stored(&app, |store| store.has_accounts()).await? {
        return Err(Failure(StatusCode::CONFLICT, "there is no account yet"));
    }
    // Neither can be right, and a long one would take long.
    let (Ok(name), true) = (account::name(&name), account::possible(&password)) else {
        return Err(WRONG);
    };
    let (account, hash) = match known(&app, name, password).await? {
        Ok(found) => found,
        Err(failure) => return Ok(refused(failure)),
    };
    let (secret, token) = Token::random().map_err(|error| {
        log::error("no random numbers", json!({"error": error}));
        Failure(StatusCode::INTERNAL_SERVER_ERROR, "the request failed")
    })?;
    let (number, now) = (account.number, log::now());
    let opened = stored(&app, move |store| {
        store.open_session(number, &hash, &token, now)
    });
    if !opened.await? {
        return Err(WRONG);
    }
    log::info("signed in", json!({"account": number}));
    let opened = Opened {
        token: secret,
        account,
    };
    Ok((StatusCode::CREATED, Json(opened)).into_response())
}

pub(super) async fn sign_out(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
) -> Result<StatusCode, Failure> {
    authorize(&app, &headers).await?;
    let token = token(&headers).ok_or(UNAUTHORIZED)?;
    stored(&app, move |store| store.end_session(&token)).await?;
    Ok(StatusCode::NO_CONTENT)
}

fn token(headers: &HeaderMap) -> Option<Token> {
    Token::new(bearer(headers)?).ok()
}
