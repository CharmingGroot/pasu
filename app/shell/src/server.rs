//! Requests to a pasu-server. The page never has the token of the session and
//! cannot name an address: it asks for a [`Resource`].

use std::time::Duration;

use serde::{Deserialize, Serialize};
use tauri::Url;
use ureq::http::Response;
use ureq::typestate::WithBody;
use ureq::{Agent, Body, RequestBuilder};

/// The version of the answers that this app reads.
const API_VERSION: u64 = 1;
const TIMEOUT: Duration = Duration::from_secs(10);
const MAX_ANSWER: u64 = 32 * 1024 * 1024;

/// What the page can ask for.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "snake_case", tag = "of", deny_unknown_fields)]
pub enum Resource {
    Overview {
        period: Period,
    },
    /// Newest first.
    Events {
        connector: Option<String>,
        kind: Option<String>,
        period: Period,
        /// Several with a comma between them.
        severity: Option<String>,
        /// Words to find.
        q: Option<String>,
        /// The number of the asset that they are about.
        asset: Option<String>,
        before: Option<i64>,
        limit: u32,
    },
    Incidents {
        state: Option<State>,
        /// Several with a comma between them, as in the next three.
        severity: Option<String>,
        kind: Option<String>,
        /// States of the last playbook, or `none`.
        run: Option<String>,
        verdict: Option<String>,
        /// Words to find.
        q: Option<String>,
        /// The rule that they go by.
        rule: Option<String>,
        /// Leaves out those that were resolved before.
        period: Option<Period>,
        /// Leaves out open ones without an event since then.
        active: Option<Period>,
        /// The number of the asset that an event of them is about.
        asset: Option<String>,
        /// The most severe first instead of the newest, without `before`.
        worst_first: bool,
        before: Option<i64>,
        limit: u32,
    },
    /// All incidents by state and rule, without those resolved before the period.
    Groups {
        /// As for a list of them.
        severity: Option<String>,
        kind: Option<String>,
        run: Option<String>,
        verdict: Option<String>,
        q: Option<String>,
        asset: Option<String>,
        period: Period,
        active: Option<Period>,
    },
    /// How many events of a period are found.
    Flows {
        period: Period,
        severity: Option<String>,
        q: Option<String>,
        asset: Option<String>,
    },
    Incident {
        number: i64,
    },
    Assets {
        /// Words to find.
        q: Option<String>,
    },
    Asset {
        number: i64,
    },
    /// What all bundles together are.
    Setup,
    Storage,
    /// The bundles that a connector can be added from.
    Templates,
    /// The bundle of a connector, with its texts.
    Bundle {
        connector: String,
    },
    /// The newest first.
    Revisions {
        connector: String,
    },
    Revision {
        connector: String,
        number: i64,
    },
}

/// The texts of a bundle by their paths.
pub type Files = std::collections::BTreeMap<String, String>;

/// Replaces the bundle of a connector, if `base` is still in use.
#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Bundle {
    pub base: i64,
    pub files: Files,
    /// The playbooks that the page showed to start without a person.
    pub automatic: Vec<String>,
    /// Why, if the person said so. An older server does not know it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

/// A connector to add. Its name is in its files.
#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Added {
    pub files: Files,
    /// The playbooks that the page showed to start without a person.
    pub automatic: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

/// Records to write a connector from.
#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Sample {
    pub name: String,
    pub title: String,
    pub sample: String,
    pub offset: String,
    /// What somebody decided about them. The server reads it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub choices: Option<serde_json::Value>,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum State {
    Waiting,
    Running,
    Resolved,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    TruePositive,
    FalsePositive,
    Undecided,
}

/// Changes the state of an incident.
#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Step {
    pub from: State,
    pub state: State,
    pub verdict: Option<Verdict>,
    /// Why, if the person said so. An older server does not know it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

/// Starts a playbook, if it is still the one that the page showed.
#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Approval {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub playbook: Option<String>,
    /// The run to take back.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub undoes: Option<i64>,
    pub plan: String,
    /// Why, if the person said so. An older server does not know it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum StepState {
    Pending,
    Sending,
    Done,
    Failed,
    Unknown,
}

/// Says what becomes of a step of a playbook.
#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Decision {
    pub from: StepState,
    pub state: StepState,
    /// Why, if the person said so. An older server does not know it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

#[derive(Clone, Copy, Debug, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Period {
    Hour,
    Day,
    Week,
}

impl Period {
    fn query(self) -> (&'static str, String) {
        ("period", self.name().to_owned())
    }

    fn name(self) -> &'static str {
        match self {
            Self::Hour => "hour",
            Self::Day => "day",
            Self::Week => "week",
        }
    }
}

/// Why there is no answer. The page shows what a user can do about it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Problem {
    /// Not connected to a server yet.
    NotConnected,
    /// No address of a server, or one that would send the token unencrypted.
    Address,
    Unreachable,
    /// The session has ended.
    Session,
    /// The server does not know the API token.
    Token,
    /// Wrong name or password.
    Credentials,
    /// The password that is replaced is another one.
    Password,
    /// The name or the password is too long or too short.
    Limits,
    /// Too many wrong passwords. It takes a moment until the next one counts.
    Wait,
    /// The server has no account yet.
    NoAccount,
    /// No account has this name.
    UnknownName,
    /// Another account has this name.
    NameTaken,
    /// No records that a connector can be written from.
    Sample,
    /// The server is older than this app can read.
    OldServer,
    /// The app is older than the server supports.
    OldApp,
    /// The incident is in another state than the page showed.
    Changed,
    /// The keychain did not give or take the token.
    Keychain,
    /// Any other answer.
    Failed,
}

pub struct Server {
    base: Url,
    name: String,
    token: String,
    agent: Agent,
}

/// What a person types to sign in.
#[derive(Deserialize, Serialize)]
pub struct Credentials {
    pub name: String,
    pub password: String,
}

type Answer = (u16, String);

/// Those of the values that there are, by their names in an address.
fn given<const N: usize>(
    values: [(&'static str, Option<String>); N],
) -> impl Iterator<Item = (&'static str, String)> {
    let values = values.into_iter();
    values.filter_map(|(name, some)| Some((name, some?)))
}

impl Server {
    /// A server that a person is signed in to, without contacting it.
    pub fn new(address: &str, name: &str, token: &str) -> Result<Self, Problem> {
        Ok(Self {
            name: name.to_owned(),
            token: valid(token).ok_or(Problem::Session)?.to_owned(),
            ..Self::at(address)?
        })
    }

    /// Reads an address without contacting the server.
    pub fn at(address: &str) -> Result<Self, Problem> {
        let mut base = Url::parse(address.trim()).map_err(|_| Problem::Address)?;
        let local = is_loopback(&base);
        let encrypted = base.scheme() == "https";
        if !(encrypted || base.scheme() == "http" && local)
            || !base.username().is_empty()
            || base.password().is_some()
        {
            return Err(Problem::Address);
        }
        base.set_query(None);
        base.set_fragment(None);
        if !base.path().ends_with('/') {
            base.set_path(&format!("{}/", base.path()));
        }
        let mut config = Agent::config_builder()
            .http_status_as_error(false)
            // A redirect could send the token to another place.
            .max_redirects(0)
            .timeout_global(Some(TIMEOUT));
        if local {
            config = config.proxy(None);
        }
        Ok(Self {
            base,
            name: String::new(),
            token: String::new(),
            agent: config.build().new_agent(),
        })
    }

    pub fn address(&self) -> &str {
        self.base.as_str().trim_end_matches('/')
    }

    pub fn token(&self) -> &str {
        &self.token
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    /// Checks that the server answers and that this app can read its answers.
    pub fn check(&self) -> Result<(), Problem> {
        #[derive(Deserialize)]
        struct Version {
            api: u64,
        }
        let version: Version =
            serde_json::from_str(&self.get("v1/version", &[])?).map_err(|_| Problem::Failed)?;
        match version.api.cmp(&API_VERSION) {
            std::cmp::Ordering::Less => Err(Problem::OldServer),
            std::cmp::Ordering::Greater => Err(Problem::OldApp),
            std::cmp::Ordering::Equal => Ok(()),
        }
    }

    pub fn sign_in(self, credentials: &Credentials) -> Result<Self, Problem> {
        #[derive(Deserialize)]
        struct Account {
            name: String,
        }
        #[derive(Deserialize)]
        struct Opened {
            token: String,
            account: Account,
        }
        let url = self.url("v1/sessions")?;
        let request = self.agent.post(url.as_str());
        let answer = match exchange(request, None, credentials)? {
            (201, answer) => answer,
            (401, _) => return Err(Problem::Credentials),
            // A server from before there were accounts.
            (404, _) => return Err(Problem::OldServer),
            (409, _) => return Err(Problem::NoAccount),
            (429, _) => return Err(Problem::Wait),
            _ => return Err(Problem::Failed),
        };
        let opened: Opened = serde_json::from_str(&answer).map_err(|_| Problem::Failed)?;
        let token = valid(&opened.token).ok_or(Problem::Failed)?.to_owned();
        Ok(Self {
            name: opened.account.name,
            token,
            ..self
        })
    }

    pub fn sign_out(&self) -> Result<(), Problem> {
        let url = self.url("v1/session")?;
        let request = self.agent.delete(url.as_str());
        let request = request.header("Authorization", format!("Bearer {}", self.token));
        request.call().map_err(|_| Problem::Unreachable).map(|_| ())
    }

    /// Makes an account, which takes the API token of the server.
    pub fn add_account(&self, api: &str, credentials: &Credentials) -> Result<(), Problem> {
        let api = valid(api).ok_or(Problem::Token)?;
        let url = self.url("v1/accounts")?;
        match exchange(self.agent.post(url.as_str()), Some(api), credentials)?.0 {
            201 => Ok(()),
            400 => Err(Problem::Limits),
            401 | 403 => Err(Problem::Token),
            404 => Err(Problem::OldServer),
            409 => Err(Problem::NameTaken),
            _ => Err(Problem::Failed),
        }
    }

    /// Replaces a forgotten password, which takes the API token too.
    pub fn reset_password(&self, api: &str, credentials: &Credentials) -> Result<(), Problem> {
        #[derive(Serialize)]
        struct New<'a> {
            password: &'a str,
        }
        let api = valid(api).ok_or(Problem::Token)?;
        let url = self.password(&credentials.name)?;
        let new = New {
            password: &credentials.password,
        };
        match exchange(self.agent.put(url.as_str()), Some(api), &new)?.0 {
            200 => Ok(()),
            400 => Err(Problem::Limits),
            401 | 403 => Err(Problem::Token),
            404 => Err(Problem::UnknownName),
            409 => Err(Problem::Changed),
            _ => Err(Problem::Failed),
        }
    }

    /// Replaces the password of who is signed in.
    pub fn change_password(&self, current: &str, password: &str) -> Result<(), Problem> {
        #[derive(Serialize)]
        struct New<'a> {
            current: &'a str,
            password: &'a str,
        }
        let url = self.password(&self.name)?;
        let new = New { current, password };
        match exchange(self.agent.put(url.as_str()), Some(&self.token), &new)?.0 {
            200 => Ok(()),
            400 => Err(Problem::Limits),
            401 => Err(Problem::Session),
            403 => Err(Problem::Password),
            409 => Err(Problem::Changed),
            429 => Err(Problem::Wait),
            _ => Err(Problem::Failed),
        }
    }

    fn password(&self, name: &str) -> Result<Url, Problem> {
        self.below("v1/accounts", name.trim(), &["password"])
    }

    /// The answer as the server wrote it.
    pub fn read(&self, resource: Resource) -> Result<String, Problem> {
        let newest = ("order", "newest".to_owned());
        match resource {
            Resource::Overview { period } => self.get("v1/overview", &[period.query()]),
            Resource::Flows {
                period,
                severity,
                q,
                asset,
            } => {
                let mut query = vec![period.query()];
                query.extend(severity.map(|some| ("severity", some)));
                query.extend(q.map(|words| ("q", words)));
                query.extend(asset.map(|number| ("asset", number)));
                self.get("v1/flows", &query)
            }
            Resource::Events {
                connector,
                kind,
                period,
                severity,
                q,
                asset,
                before,
                limit,
            } => {
                let mut query = vec![newest, ("limit", limit.to_string()), period.query()];
                query.extend(severity.map(|some| ("severity", some)));
                query.extend(q.map(|words| ("q", words)));
                query.extend(asset.map(|number| ("asset", number)));
                query.extend(connector.map(|name| ("connector", name)));
                query.extend(kind.map(|name| ("kind", name)));
                query.extend(before.map(|number| ("before", number.to_string())));
                self.get("v1/events", &query)
            }
            Resource::Incidents {
                state,
                severity,
                kind,
                run,
                verdict,
                q,
                rule,
                period,
                active,
                asset,
                worst_first,
                before,
                limit,
            } => {
                let order = match worst_first {
                    true => ("order", "severity".to_owned()),
                    false => newest,
                };
                let mut query = vec![order, ("limit", limit.to_string())];
                query.extend(given([
                    ("severity", severity),
                    ("kind", kind),
                    ("run", run),
                    ("verdict", verdict),
                    ("q", q),
                    ("rule", rule),
                    ("asset", asset),
                ]));
                query.extend(period.map(Period::query));
                query.extend(active.map(|one| ("active", one.name().to_owned())));
                query.extend(state.map(|state| {
                    let name = match state {
                        State::Waiting => "waiting",
                        State::Running => "running",
                        State::Resolved => "resolved",
                    };
                    ("state", name.to_owned())
                }));
                query.extend(before.map(|number| ("before", number.to_string())));
                self.get("v1/incidents", &query)
            }
            Resource::Groups {
                severity,
                kind,
                run,
                verdict,
                q,
                asset,
                period,
                active,
            } => {
                let mut query = vec![period.query()];
                query.extend(active.map(|one| ("active", one.name().to_owned())));
                query.extend(given([
                    ("severity", severity),
                    ("kind", kind),
                    ("run", run),
                    ("verdict", verdict),
                    ("q", q),
                    ("asset", asset),
                ]));
                self.get("v1/incidents/groups", &query)
            }
            Resource::Incident { number } => self.get(&format!("v1/incidents/{number}"), &[]),
            Resource::Assets { q } => {
                let query: Vec<_> = q.map(|q| ("q", q)).into_iter().collect();
                self.get("v1/assets", &query)
            }
            Resource::Asset { number } => self.get(&format!("v1/assets/{number}"), &[]),
            Resource::Setup => self.get("v1/setup", &[]),
            Resource::Storage => self.get("v1/storage", &[]),
            Resource::Templates => self.get("v1/templates", &[]),
            Resource::Bundle { connector } => self.ask(self.bundle(&connector, &[])?),
            Resource::Revisions { connector } => self.ask(self.bundle(&connector, &["revisions"])?),
            Resource::Revision { connector, number } => {
                self.ask(self.bundle(&connector, &["revisions", &number.to_string()])?)
            }
        }
    }

    /// The alerts of the server, the newest first.
    pub fn newest_alerts(&self, limit: usize) -> Result<String, Problem> {
        let query = [("order", "newest".to_owned()), ("limit", limit.to_string())];
        let mut url = self.url("v1/alerts")?;
        url.query_pairs_mut().extend_pairs(query);
        let request = self.agent.get(url.as_str());
        let answer = request
            .header("Authorization", format!("Bearer {}", self.token))
            .call()
            .map_err(|_| Problem::Unreachable)
            .and_then(received)?;
        match answer {
            (404, _) => Err(Problem::OldServer),
            answer => answered(answer),
        }
    }

    pub fn change(&self, number: i64, step: &Step) -> Result<(), Problem> {
        let url = self.url(&format!("v1/incidents/{number}"))?;
        self.send(self.agent.patch(url.as_str()), step)
    }

    pub fn automate(&self, stopped: bool) -> Result<(), Problem> {
        #[derive(Serialize)]
        struct Switch {
            stopped: bool,
        }
        let url = self.url("v1/automation")?;
        self.send(self.agent.patch(url.as_str()), &Switch { stopped })
    }

    pub fn start(&self, number: i64, approval: &Approval) -> Result<(), Problem> {
        let url = self.url(&format!("v1/incidents/{number}/runs"))?;
        self.send(self.agent.post(url.as_str()), approval)
    }

    pub fn decide(
        &self,
        number: i64,
        run: i64,
        step: i64,
        decision: &Decision,
    ) -> Result<(), Problem> {
        let url = self.url(&format!("v1/incidents/{number}/runs/{run}/steps/{step}"))?;
        self.send(self.agent.patch(url.as_str()), decision)
    }

    /// Says what is wrong with a changed bundle, or what it would do.
    pub fn check_bundle(&self, connector: &str, files: &Files) -> Result<String, Problem> {
        #[derive(Serialize)]
        struct Draft<'a> {
            files: &'a Files,
        }
        let url = self.bundle(connector, &["checks"])?;
        self.answer(self.agent.post(url.as_str()), &Draft { files })
    }

    pub fn apply_bundle(&self, connector: &str, bundle: &Bundle) -> Result<(), Problem> {
        let url = self.bundle(connector, &["revisions"])?;
        self.send(self.agent.post(url.as_str()), bundle)
    }

    /// Writes a connector from records. Nothing is added yet.
    pub fn draft(&self, sample: &Sample) -> Result<String, Problem> {
        let url = self.url("v1/drafts")?;
        match exchange(self.agent.post(url.as_str()), Some(&self.token), sample)? {
            (404 | 405, _) => Err(Problem::OldServer),
            (413 | 422, _) => Err(Problem::Sample),
            answer => answered(answer),
        }
    }

    /// Adds a connector. The answer has the token of its sender.
    pub fn add_connector(&self, added: &Added) -> Result<String, Problem> {
        let url = self.url("v1/connectors")?;
        self.answer(self.agent.post(url.as_str()), added)
            .map_err(|problem| match problem {
                Problem::Changed => Problem::NameTaken,
                other => other,
            })
    }

    /// Gives an added connector another token, which the answer has.
    pub fn replace_token(&self, connector: &str) -> Result<String, Problem> {
        let url = self.bundle(connector, &["token"])?;
        self.answer(self.agent.post(url.as_str()), &())
    }

    pub fn remove_connector(&self, connector: &str) -> Result<(), Problem> {
        let url = self.bundle(connector, &[])?;
        self.agent
            .delete(url.as_str())
            .header("Authorization", format!("Bearer {}", self.token))
            .call()
            .map_err(|_| Problem::Unreachable)
            .and_then(received)
            .and_then(answered)
            .map(|_| ())
    }

    /// An address below a connector. The name stays one part of the path.
    fn bundle(&self, connector: &str, rest: &[&str]) -> Result<Url, Problem> {
        self.below("v1/connectors", connector, rest)
    }

    fn below(&self, path: &str, name: &str, rest: &[&str]) -> Result<Url, Problem> {
        if name.bytes().all(|byte| byte == b'.') {
            return Err(Problem::Failed);
        }
        let mut url = self.url(path)?;
        url.path_segments_mut()
            .map_err(|()| Problem::Failed)?
            .push(name)
            .extend(rest);
        Ok(url)
    }

    fn url(&self, path: &str) -> Result<Url, Problem> {
        self.base.join(path).map_err(|_| Problem::Failed)
    }

    fn send(
        &self,
        request: RequestBuilder<WithBody>,
        body: &impl Serialize,
    ) -> Result<(), Problem> {
        self.answer(request, body).map(|_| ())
    }

    fn answer(
        &self,
        request: RequestBuilder<WithBody>,
        body: &impl Serialize,
    ) -> Result<String, Problem> {
        exchange(request, Some(&self.token), body).and_then(answered)
    }

    fn get(&self, path: &str, query: &[(&str, String)]) -> Result<String, Problem> {
        let mut url = self.url(path)?;
        if !query.is_empty() {
            url.query_pairs_mut().extend_pairs(query);
        }
        self.ask(url)
    }

    fn ask(&self, url: Url) -> Result<String, Problem> {
        self.agent
            .get(url.as_str())
            .header("Authorization", format!("Bearer {}", self.token))
            .call()
            .map_err(|_| Problem::Unreachable)
            .and_then(received)
            .and_then(answered)
    }
}

/// A token that fits into a header.
fn valid(token: &str) -> Option<&str> {
    let token = token.trim();
    let fits = !token.is_empty() && token.bytes().all(|byte| byte.is_ascii_graphic());
    fits.then_some(token)
}

fn exchange(
    mut request: RequestBuilder<WithBody>,
    token: Option<&str>,
    body: &impl Serialize,
) -> Result<Answer, Problem> {
    let body = serde_json::to_string(body).map_err(|_| Problem::Failed)?;
    if let Some(token) = token {
        request = request.header("Authorization", format!("Bearer {token}"));
    }
    request
        .header("Content-Type", "application/json")
        .send(body)
        .map_err(|_| Problem::Unreachable)
        .and_then(received)
}

fn received(mut response: Response<Body>) -> Result<Answer, Problem> {
    let status = response.status().as_u16();
    let body = response.body_mut().with_config().limit(MAX_ANSWER);
    let body = body.read_to_string().map_err(|_| Problem::Unreachable)?;
    Ok((status, body))
}

fn answered((status, body): Answer) -> Result<String, Problem> {
    match status {
        200 | 201 | 204 => Ok(body),
        401 => Err(Problem::Session),
        409 => Err(Problem::Changed),
        _ => Err(Problem::Failed),
    }
}

fn is_loopback(url: &Url) -> bool {
    let Some(host) = url.host_str() else {
        return false;
    };
    let address = host.trim_start_matches('[').trim_end_matches(']');
    host == "localhost"
        || address
            .parse::<std::net::IpAddr>()
            .is_ok_and(|address| address.is_loopback())
}

#[cfg(test)]
pub mod tests {
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::thread::JoinHandle;

    use super::*;

    /// Answers one request after another and returns what it was asked.
    pub fn answer(answers: Vec<&'static str>) -> (String, JoinHandle<Vec<String>>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = format!("http://{}", listener.local_addr().unwrap());
        let asked = std::thread::spawn(move || {
            answers
                .into_iter()
                .map(|answer| {
                    let (mut stream, _) = listener.accept().unwrap();
                    let mut request = Vec::new();
                    let mut byte = [0];
                    while !request.ends_with(b"\r\n\r\n") {
                        stream.read_exact(&mut byte).unwrap();
                        request.push(byte[0]);
                    }
                    let head = String::from_utf8_lossy(&request).to_ascii_lowercase();
                    let length = head.split_once("content-length: ");
                    let length = length.map_or(0, |(_, rest)| {
                        rest.lines().next().unwrap().parse().unwrap()
                    });
                    let mut sent = vec![0; length];
                    stream.read_exact(&mut sent).unwrap();
                    request.append(&mut sent);
                    let (status, body) = answer.split_once(' ').unwrap();
                    write!(
                        stream,
                        "HTTP/1.1 {status} x\r\nLocation: /elsewhere\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}",
                        body.len()
                    )
                    .unwrap();
                    String::from_utf8(request).unwrap()
                })
                .collect()
        });
        (address, asked)
    }

    #[test]
    fn a_token_is_sent_encrypted_or_not_at_all_to_other_hosts() {
        for address in [
            "https://pasu.example",
            "http://127.0.0.1:8787",
            "http://localhost:8787/",
            "http://[::1]:8787",
        ] {
            assert!(Server::new(address, "a", "t").is_ok(), "{address}");
        }
        for address in [
            "http://pasu.example",
            "http://127.0.0.1.example",
            "http://localhost.example",
            "https://user:secret@pasu.example",
            "file:///etc/passwd",
            "pasu.example",
            "",
        ] {
            assert_eq!(
                Server::at(address).err(),
                Some(Problem::Address),
                "{address}"
            );
        }
        for token in ["", " ", "a b", "a\r\nX: y"] {
            assert_eq!(
                Server::new("https://pasu.example", "a", token).err(),
                Some(Problem::Session)
            );
        }
    }

    #[test]
    fn a_resource_becomes_one_address_and_text_stays_text() {
        let (address, asked) = answer(vec!["200 []", "200 {}", "200 []", "200 {}", "200 []"]);
        let server = Server::new(&address, "a", " token\n").unwrap();
        let events = Resource::Events {
            connector: Some("a&kind=b".into()),
            kind: Some(String::new()),
            period: Period::Week,
            severity: Some("high,low".into()),
            q: Some("10% 로".into()),
            asset: Some("4".into()),
            before: Some(7),
            limit: 50,
        };
        assert_eq!(server.read(events).unwrap(), "[]");
        server.read(Resource::Incident { number: 3 }).unwrap();
        let incidents = Resource::Incidents {
            state: Some(State::Waiting),
            severity: None,
            kind: Some("a,b".into()),
            run: Some("none".into()),
            verdict: None,
            q: None,
            rule: Some("r 1".into()),
            period: Some(Period::Hour),
            active: None,
            asset: Some("4".into()),
            worst_first: true,
            before: None,
            limit: 9,
        };
        server.read(incidents).unwrap();
        let assets = Resource::Assets {
            q: Some("a b".into()),
        };
        server.read(assets).unwrap();
        let groups = Resource::Groups {
            severity: Some("high".into()),
            kind: None,
            run: None,
            verdict: None,
            q: None,
            asset: Some("4".into()),
            period: Period::Day,
            active: Some(Period::Week),
        };
        server.read(groups).unwrap();
        let asked = asked.join().unwrap();
        assert!(asked[0].starts_with(
            "GET /v1/events?order=newest&limit=50&period=week&severity=high%2Clow&q=10%25+%EB%A1%9C&asset=4&connector=a%26kind%3Db&kind=&before=7 "
        ));
        assert!(asked[0]
            .to_ascii_lowercase()
            .contains("authorization: bearer token\r\n"));
        assert!(asked[1].starts_with("GET /v1/incidents/3 "));
        assert!(asked[2].starts_with(
            "GET /v1/incidents?order=severity&limit=9&kind=a%2Cb&run=none&rule=r+1&asset=4&period=hour&state=waiting "
        ));
        assert!(asked[3].starts_with("GET /v1/assets?q=a+b "));
        assert!(asked[4]
            .starts_with("GET /v1/incidents/groups?period=day&active=week&severity=high&asset=4 "));
    }

    #[test]
    fn a_connector_is_drafted() {
        let (address, asked) = answer(vec!["200 {}", "422 {}", "404 {}"]);
        let server = Server::new(&address, "a", "t").unwrap();
        let sample = Sample {
            name: "b".into(),
            title: "비".into(),
            sample: "{}".into(),
            offset: "+09:00".into(),
            choices: None,
        };
        assert!(server.draft(&sample).is_ok());
        assert_eq!(server.draft(&sample), Err(Problem::Sample));
        assert_eq!(server.draft(&sample), Err(Problem::OldServer));
        let asked = asked.join().unwrap();
        assert!(asked[0].starts_with("POST /v1/drafts "));
        let sent = r#"{"name":"b","title":"비","sample":"{}","offset":"+09:00"}"#;
        assert!(asked[0].ends_with(sent));
    }

    #[test]
    fn a_connector_is_added_and_removed() {
        let (address, asked) = answer(vec![
            "201 {}", "409 {}", "201 {}", "409 {}", "204 ", "404 {}",
        ]);
        let server = Server::new(&address, "a", "t").unwrap();
        let added = Added {
            files: [("connector.yaml".to_owned(), "name: b".to_owned())].into(),
            automatic: vec!["b-c".into()],
            note: None,
        };
        assert!(server.add_connector(&added).is_ok());
        assert_eq!(server.add_connector(&added), Err(Problem::NameTaken));
        assert!(server.replace_token("b").is_ok());
        assert_eq!(server.replace_token("b"), Err(Problem::Changed));
        assert!(server.remove_connector("b").is_ok());
        assert_eq!(server.remove_connector("../b"), Err(Problem::Failed));
        let asked = asked.join().unwrap();
        assert!(asked[0].starts_with("POST /v1/connectors "));
        assert!(asked[0].ends_with(r#"{"files":{"connector.yaml":"name: b"},"automatic":["b-c"]}"#));
        assert!(asked[2].starts_with("POST /v1/connectors/b/token "));
        assert!(asked[4].starts_with("DELETE /v1/connectors/b "));
        assert!(asked[5].starts_with("DELETE /v1/connectors/..%2Fb "));
    }

    #[test]
    fn a_change_names_the_state_it_starts_from() {
        let (address, asked) = answer(vec!["200 {}", "409 {}"]);
        let server = Server::new(&address, "a", "t").unwrap();
        let step = Step {
            from: State::Running,
            state: State::Resolved,
            verdict: Some(Verdict::FalsePositive),
            note: Some("왜".into()),
        };
        assert_eq!(server.change(3, &step), Ok(()));
        assert_eq!(server.change(3, &step), Err(Problem::Changed));
        let asked = asked.join().unwrap();
        assert!(asked[0].starts_with("PATCH /v1/incidents/3 "));
        assert!(asked[0].ends_with(
            r#"{"from":"running","state":"resolved","verdict":"false_positive","note":"왜"}"#
        ));
    }

    #[test]
    fn a_playbook_is_started_as_it_was_shown() {
        let (address, asked) = answer(vec!["201 {}", "200 {}", "409 {}", "200 {}"]);
        let server = Server::new(&address, "a", "t").unwrap();
        let approval = Approval {
            playbook: Some("box-stop".into()),
            undoes: None,
            plan: "0a".into(),
            note: None,
        };
        let decision = Decision {
            from: StepState::Unknown,
            state: StepState::Done,
            note: None,
        };
        assert_eq!(server.start(3, &approval), Ok(()));
        assert_eq!(server.decide(3, 5, 1, &decision), Ok(()));
        assert_eq!(server.start(3, &approval), Err(Problem::Changed));
        assert_eq!(server.automate(true), Ok(()));
        let asked = asked.join().unwrap();
        assert!(asked[3].starts_with("PATCH /v1/automation "));
        assert!(asked[3].ends_with(r#"{"stopped":true}"#));
        assert!(asked[0].starts_with("POST /v1/incidents/3/runs "));
        assert!(asked[0].ends_with(r#"{"playbook":"box-stop","plan":"0a"}"#));
        assert!(asked[1].starts_with("PATCH /v1/incidents/3/runs/5/steps/1 "));
        assert!(asked[1].ends_with(r#"{"from":"unknown","state":"done"}"#));
    }

    #[test]
    fn a_bundle_is_checked_and_replaced_under_the_name_of_its_connector() {
        let (address, asked) = answer(vec!["200 {}", "200 {}", "201 {}", "422 {}"]);
        let server = Server::new(&address, "a", "t").unwrap();
        let connector = || "a/../b?c".to_owned();
        let revision = Resource::Revision {
            connector: connector(),
            number: 4,
        };
        server.read(revision).unwrap();
        let files = Files::from([("rules/a.yaml".to_owned(), "x".to_owned())]);
        assert_eq!(server.check_bundle("box", &files).unwrap(), "{}");
        let bundle = Bundle {
            base: 4,
            files,
            automatic: vec!["p".into()],
            note: None,
        };
        assert_eq!(server.apply_bundle("box", &bundle), Ok(()));
        assert_eq!(server.apply_bundle("box", &bundle), Err(Problem::Failed));
        assert_eq!(server.apply_bundle("..", &bundle), Err(Problem::Failed));
        let asked = asked.join().unwrap();
        assert!(asked[0].starts_with("GET /v1/connectors/a%2F..%2Fb%3Fc/revisions/4 "));
        assert!(asked[1].starts_with("POST /v1/connectors/box/checks "));
        assert!(asked[1].ends_with(r#"{"files":{"rules/a.yaml":"x"}}"#));
        assert!(asked[2].starts_with("POST /v1/connectors/box/revisions "));
        assert!(asked[2].ends_with(r#"{"base":4,"files":{"rules/a.yaml":"x"},"automatic":["p"]}"#));
    }

    fn credentials() -> Credentials {
        Credentials {
            name: "김/a".into(),
            password: "a password".into(),
        }
    }

    #[test]
    fn a_session_is_opened_used_and_ended() {
        let opened = r#"201 {"token":"secret","account":{"number":1,"name":"Kim"}}"#;
        let (address, asked) = answer(vec![opened, "200 []", "200 {}", "204 "]);
        let server = Server::at(&address).unwrap().sign_in(&credentials());
        let server = server.unwrap();
        assert_eq!((server.name(), server.token()), ("Kim", "secret"));
        server.read(Resource::Setup).unwrap();
        assert_eq!(server.change_password("one", "two"), Ok(()));
        assert_eq!(server.sign_out(), Ok(()));
        let asked = asked.join().unwrap();
        assert!(asked[0].starts_with("POST /v1/sessions "));
        assert!(!asked[0].to_ascii_lowercase().contains("authorization"));
        assert!(asked[0].ends_with(r#"{"name":"김/a","password":"a password"}"#));
        assert!(asked[2].starts_with("PUT /v1/accounts/Kim/password "));
        assert!(asked[2].ends_with(r#"{"current":"one","password":"two"}"#));
        assert!(asked[3].starts_with("DELETE /v1/session "));
        for one in &asked[1..] {
            let one = one.to_ascii_lowercase();
            assert!(one.contains("authorization: bearer secret\r\n"));
        }
    }

    #[test]
    fn an_account_takes_the_api_token() {
        let (address, asked) = answer(vec!["201 {}", "200 {}"]);
        let server = Server::at(&address).unwrap();
        assert_eq!(server.add_account(" api\n", &credentials()), Ok(()));
        assert_eq!(server.reset_password("api", &credentials()), Ok(()));
        assert_eq!(server.add_account("", &credentials()), Err(Problem::Token));
        let asked = asked.join().unwrap();
        assert!(asked[0].starts_with("POST /v1/accounts "));
        assert!(asked[1].starts_with("PUT /v1/accounts/%EA%B9%80%2Fa/password "));
        assert!(asked[1].ends_with(r#"{"password":"a password"}"#));
        for one in asked {
            let one = one.to_ascii_lowercase();
            assert!(one.contains("authorization: bearer api\r\n"));
        }
    }

    #[test]
    fn a_refused_sign_in_says_why() {
        for (status, expected) in [
            ("401 {}", Problem::Credentials),
            ("404 {}", Problem::OldServer),
            ("409 {}", Problem::NoAccount),
            ("429 {}", Problem::Wait),
            ("201 {}", Problem::Failed),
        ] {
            let (address, asked) = answer(vec![status]);
            let server = Server::at(&address).unwrap();
            assert_eq!(server.sign_in(&credentials()).err(), Some(expected));
            asked.join().unwrap();
        }
        let (address, asked) = answer(vec!["401 {}", "403 {}"]);
        let server = Server::new(&address, "a", "t").unwrap();
        assert_eq!(server.read(Resource::Setup), Err(Problem::Session));
        assert_eq!(server.change_password("a", "b"), Err(Problem::Password));
        asked.join().unwrap();
    }

    #[test]
    fn each_problem_is_told_apart() {
        for (answers, expected) in [
            (vec!["200 {\"api\":1}"], Ok(())),
            (vec!["200 {\"api\":0}"], Err(Problem::OldServer)),
            (vec!["200 {\"api\":2}"], Err(Problem::OldApp)),
            (vec!["200 a page"], Err(Problem::Failed)),
            (vec!["302 "], Err(Problem::Failed)),
        ] {
            let (address, asked) = answer(answers);
            assert_eq!(Server::at(&address).unwrap().check(), expected);
            asked.join().unwrap();
        }
        let closed = TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap();
        let server = Server::at(&format!("http://{closed}")).unwrap();
        assert_eq!(server.check(), Err(Problem::Unreachable));
    }
}
