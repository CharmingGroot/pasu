//! Requests to a pasu-server. The page never has the token and cannot name an
//! address: it asks for a [`Resource`].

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
        before: Option<i64>,
        limit: u32,
    },
    /// Newest first.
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
        before: Option<i64>,
        limit: u32,
    },
    /// How many events of a period are found.
    Flows {
        period: Period,
        severity: Option<String>,
        q: Option<String>,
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
        let name = match self {
            Self::Hour => "hour",
            Self::Day => "day",
            Self::Week => "week",
        };
        ("period", name.to_owned())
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
    /// The server does not know the token.
    Token,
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
    token: String,
    agent: Agent,
}

impl Server {
    /// Reads an address and a token without contacting the server.
    pub fn new(address: &str, token: &str) -> Result<Self, Problem> {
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
        let token = token.trim();
        if token.is_empty() || !token.bytes().all(|byte| byte.is_ascii_graphic()) {
            return Err(Problem::Token);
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
            token: token.to_owned(),
            agent: config.build().new_agent(),
        })
    }

    pub fn address(&self) -> &str {
        self.base.as_str().trim_end_matches('/')
    }

    pub fn token(&self) -> &str {
        &self.token
    }

    /// Checks that the server answers, that this app can read its answers and
    /// that it knows the token.
    pub fn check(&self) -> Result<(), Problem> {
        #[derive(Deserialize)]
        struct Version {
            api: u64,
        }
        let version: Version =
            serde_json::from_str(&self.get("v1/version", &[])?).map_err(|_| Problem::Failed)?;
        match version.api.cmp(&API_VERSION) {
            std::cmp::Ordering::Less => return Err(Problem::OldServer),
            std::cmp::Ordering::Greater => return Err(Problem::OldApp),
            std::cmp::Ordering::Equal => {}
        }
        self.get("v1/status", &[]).map(|_| ())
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
            } => {
                let mut query = vec![period.query()];
                query.extend(severity.map(|some| ("severity", some)));
                query.extend(q.map(|words| ("q", words)));
                self.get("v1/flows", &query)
            }
            Resource::Events {
                connector,
                kind,
                period,
                severity,
                q,
                before,
                limit,
            } => {
                let mut query = vec![newest, ("limit", limit.to_string()), period.query()];
                query.extend(severity.map(|some| ("severity", some)));
                query.extend(q.map(|words| ("q", words)));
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
                before,
                limit,
            } => {
                let mut query = vec![newest, ("limit", limit.to_string())];
                let narrow = [
                    ("severity", severity),
                    ("kind", kind),
                    ("run", run),
                    ("verdict", verdict),
                    ("q", q),
                ];
                query.extend(
                    narrow
                        .into_iter()
                        .filter_map(|(name, some)| Some((name, some?))),
                );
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
            Resource::Incident { number } => self.get(&format!("v1/incidents/{number}"), &[]),
            Resource::Assets { q } => {
                let query: Vec<_> = q.map(|q| ("q", q)).into_iter().collect();
                self.get("v1/assets", &query)
            }
            Resource::Asset { number } => self.get(&format!("v1/assets/{number}"), &[]),
            Resource::Setup => self.get("v1/setup", &[]),
            Resource::Bundle { connector } => self.ask(self.bundle(&connector, &[])?),
            Resource::Revisions { connector } => self.ask(self.bundle(&connector, &["revisions"])?),
            Resource::Revision { connector, number } => {
                self.ask(self.bundle(&connector, &["revisions", &number.to_string()])?)
            }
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

    /// An address below a connector. The name stays one part of the path.
    fn bundle(&self, connector: &str, rest: &[&str]) -> Result<Url, Problem> {
        if connector.is_empty() || connector.bytes().all(|byte| byte == b'.') {
            return Err(Problem::Failed);
        }
        let mut url = self.url("v1/connectors")?;
        url.path_segments_mut()
            .map_err(|()| Problem::Failed)?
            .push(connector)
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
        let body = serde_json::to_string(body).map_err(|_| Problem::Failed)?;
        request
            .header("Authorization", format!("Bearer {}", self.token))
            .header("Content-Type", "application/json")
            .send(body)
            .map_err(|_| Problem::Unreachable)
            .and_then(answered)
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
            .and_then(answered)
    }
}

fn answered(mut response: Response<Body>) -> Result<String, Problem> {
    match response.status().as_u16() {
        200 | 201 => response
            .body_mut()
            .with_config()
            .limit(MAX_ANSWER)
            .read_to_string()
            .map_err(|_| Problem::Unreachable),
        401 => Err(Problem::Token),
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
mod tests {
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::thread::JoinHandle;

    use super::*;

    /// Answers one request after another and returns what it was asked.
    fn answer(answers: Vec<&'static str>) -> (String, JoinHandle<Vec<String>>) {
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
            assert!(Server::new(address, "t").is_ok(), "{address}");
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
                Server::new(address, "t").err(),
                Some(Problem::Address),
                "{address}"
            );
        }
        for token in ["", " ", "a b", "a\r\nX: y"] {
            assert_eq!(
                Server::new("https://pasu.example", token).err(),
                Some(Problem::Token)
            );
        }
    }

    #[test]
    fn a_resource_becomes_one_address_and_text_stays_text() {
        let (address, asked) = answer(vec!["200 []", "200 {}", "200 []", "200 {}"]);
        let server = Server::new(&address, " token\n").unwrap();
        let events = Resource::Events {
            connector: Some("a&kind=b".into()),
            kind: Some(String::new()),
            period: Period::Week,
            severity: Some("high,low".into()),
            q: Some("10% 로".into()),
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
            before: None,
            limit: 9,
        };
        server.read(incidents).unwrap();
        let assets = Resource::Assets {
            q: Some("a b".into()),
        };
        server.read(assets).unwrap();
        let asked = asked.join().unwrap();
        assert!(asked[0].starts_with(
            "GET /v1/events?order=newest&limit=50&period=week&severity=high%2Clow&q=10%25+%EB%A1%9C&connector=a%26kind%3Db&kind=&before=7 "
        ));
        assert!(asked[0]
            .to_ascii_lowercase()
            .contains("authorization: bearer token\r\n"));
        assert!(asked[1].starts_with("GET /v1/incidents/3 "));
        assert!(asked[2].starts_with(
            "GET /v1/incidents?order=newest&limit=9&kind=a%2Cb&run=none&state=waiting "
        ));
        assert!(asked[3].starts_with("GET /v1/assets?q=a+b "));
    }

    #[test]
    fn a_change_names_the_state_it_starts_from() {
        let (address, asked) = answer(vec!["200 {}", "409 {}"]);
        let server = Server::new(&address, "t").unwrap();
        let step = Step {
            from: State::Running,
            state: State::Resolved,
            verdict: Some(Verdict::FalsePositive),
        };
        assert_eq!(server.change(3, &step), Ok(()));
        assert_eq!(server.change(3, &step), Err(Problem::Changed));
        let asked = asked.join().unwrap();
        assert!(asked[0].starts_with("PATCH /v1/incidents/3 "));
        assert!(asked[0]
            .ends_with(r#"{"from":"running","state":"resolved","verdict":"false_positive"}"#));
    }

    #[test]
    fn a_playbook_is_started_as_it_was_shown() {
        let (address, asked) = answer(vec!["201 {}", "200 {}", "409 {}", "200 {}"]);
        let server = Server::new(&address, "t").unwrap();
        let approval = Approval {
            playbook: Some("box-stop".into()),
            undoes: None,
            plan: "0a".into(),
        };
        let decision = Decision {
            from: StepState::Unknown,
            state: StepState::Done,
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
        let server = Server::new(&address, "t").unwrap();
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

    #[test]
    fn each_problem_is_told_apart() {
        for (answers, expected) in [
            (vec!["200 {\"api\":1}", "200 {}"], Ok(())),
            (vec!["200 {\"api\":1}", "401 {}"], Err(Problem::Token)),
            (vec!["200 {\"api\":0}"], Err(Problem::OldServer)),
            (vec!["200 {\"api\":2}"], Err(Problem::OldApp)),
            (vec!["200 a page"], Err(Problem::Failed)),
            (vec!["302 "], Err(Problem::Failed)),
        ] {
            let (address, asked) = answer(answers);
            assert_eq!(Server::new(&address, "t").unwrap().check(), expected);
            asked.join().unwrap();
        }
        let closed = TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap();
        let server = Server::new(&format!("http://{closed}"), "t").unwrap();
        assert_eq!(server.check(), Err(Problem::Unreachable));
    }
}
