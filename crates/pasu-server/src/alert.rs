//! What a person has to look at although nobody has the screen open.
//!
//! Every few seconds the server lists what needs a person now and compares it
//! with the alerts it has stored. So one alert lasts as long as its reason,
//! and a restart makes no new ones.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use reqwest::Client;
use serde::{Deserialize, Serialize};
use serde_json::json;
use tokio::sync::watch;

use crate::backup::Backups;
use crate::bus::lock;
use crate::event::{Millis, Severity};
use crate::health::{Health, Outside, Work};
use crate::log;
use crate::retain::{Level, Space};
use crate::setup::Current;
use crate::store::{Error, Store};
use crate::webhook::{self, Answer, Endpoint};

const TICK: Duration = Duration::from_secs(5);
/// An incident that is as new as this can still get a playbook that starts
/// without a person.
const SETTLED_AFTER: Millis = 10 * 1000;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    /// A severe incident waits, and no playbook fits.
    Incident,
    /// An incident waits, and a playbook could be started.
    Approval,
    /// A playbook cannot go on without a person.
    Step,
    /// A connector sends nothing any more.
    Connector,
    /// A kind of work of the server stopped.
    Work,
    /// The disk has little room.
    Storage,
    /// There is no new copy of the database.
    Backup,
}

/// Something that needs a person now.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Need {
    /// The same for as long as it is the same need.
    pub key: String,
    pub kind: Kind,
    pub severity: Severity,
    pub incident: Option<i64>,
    /// The connector, the work, the level of the room or why there is no copy.
    pub subject: Option<String>,
}

impl Need {
    fn of_server(kind: Kind, subject: String, severity: Severity) -> Result<Self, Error> {
        Ok(Self {
            key: format!("{}/{subject}", word(&kind)?),
            kind,
            severity,
            incident: None,
            subject: Some(subject),
        })
    }
}

/// A need as it is stored.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Alert {
    pub number: i64,
    pub kind: Kind,
    pub severity: Severity,
    pub incident: Option<i64>,
    pub subject: Option<String>,
    pub opened_at: Millis,
    pub resolved_at: Option<Millis>,
    /// When the message with it arrived outside.
    pub sent_at: Option<Millis>,
    /// Why the message did not arrive yet.
    pub error: Option<String>,
}

/// One request for alerts that came close together.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Message {
    pub number: i64,
    /// The same for every attempt.
    pub id: String,
    pub body: String,
}

fn word(value: &impl Serialize) -> Result<String, Error> {
    let value = serde_json::to_value(value)?;
    Ok(value.as_str().unwrap_or_default().to_owned())
}

pub struct Alerter {
    pub store: Arc<Mutex<Store>>,
    pub current: Arc<Current>,
    pub space: Arc<Space>,
    pub health: Arc<Health>,
    pub backups: Arc<Backups>,
    /// Without it, alerts are stored only.
    pub endpoint: Option<Endpoint>,
    pub client: Client,
    pub started_at: Millis,
}

impl Alerter {
    /// Stores what changed, and returns a message that has to be sent now.
    ///
    /// When incidents cannot be read, the rest still counts: that is when work
    /// stops, and someone has to learn of it.
    fn look(&self, now: Millis) -> Result<(Option<Message>, Option<Error>), Error> {
        let setup = self.current.get();
        let mut store = lock(&self.store);
        let settled = now.saturating_sub(SETTLED_AFTER);
        let (mut needs, unread) = match store.needs(&setup.playbooks, settled) {
            Ok(needs) => (needs, None),
            Err(error) => (Vec::new(), Some(error)),
        };
        let last = store.receptions()?;
        for (name, source) in &setup.sources {
            let need = Need::of_server(Kind::Connector, name.clone(), Severity::High)?;
            // A restart is no sign that a connector sends again.
            let since = if store.is_alerted(&need.key)? {
                0
            } else {
                self.started_at
            };
            if source.is_silent(last.get(name).copied(), since, now) {
                needs.push(need);
            }
        }
        for work in self.health.stalled() {
            needs.push(Need::of_server(
                Kind::Work,
                word(&work)?,
                Severity::Critical,
            )?);
        }
        let level = self.space.room().level;
        let severity = match level {
            Level::Enough => None,
            Level::Low => Some(Severity::Medium),
            Level::Clearing => Some(Severity::High),
            Level::Refusing => Some(Severity::Critical),
        };
        if let Some(severity) = severity {
            needs.push(Need::of_server(Kind::Storage, word(&level)?, severity)?);
        }
        if let Some(reason) = self.backups.problem(now) {
            needs.push(Need::of_server(
                Kind::Backup,
                word(&reason)?,
                Severity::High,
            )?);
        }
        let opened = store.note_alerts(&needs, unread.is_none(), now)?;
        if opened > 0 {
            log::info("alerts", json!({"opened": opened}));
        }
        let message = match self.endpoint {
            Some(_) => store.next_message(now)?,
            None => None,
        };
        Ok((message, unread))
    }

    async fn blocking<T, F>(self: &Arc<Self>, work: F) -> Result<T, String>
    where
        T: Send + 'static,
        F: FnOnce(&Self) -> Result<T, Error> + Send + 'static,
    {
        let own = Arc::clone(self);
        match tokio::task::spawn_blocking(move || work(&own)).await {
            Ok(done) => done.map_err(|error| error.to_string()),
            Err(_) => Err("the step panicked".to_owned()),
        }
    }

    /// One look, and at most one request. What is not known to have arrived is
    /// sent again: the receiver leaves out an id that it has seen.
    pub async fn step(self: &Arc<Self>, now: Millis) -> Result<(), String> {
        let (message, unread) = self.blocking(move |own| own.look(now)).await?;
        if let (Some(message), Some(endpoint)) = (message, &self.endpoint) {
            self.send(message, endpoint, now).await?;
        }
        unread.map_or(Ok(()), |error| Err(error.to_string()))
    }

    async fn send(
        self: &Arc<Self>,
        message: Message,
        endpoint: &Endpoint,
        now: Millis,
    ) -> Result<(), String> {
        let Message { number, id, body } = message;
        let result = match webhook::send(&self.client, endpoint, &id, body, now).await {
            Answer::Done => Ok(()),
            Answer::Later(reason, _) | Answer::Refused(reason) | Answer::Unknown(reason) => {
                Err(reason)
            }
        };
        self.health.report(Outside::Alerts, result);
        self.blocking(move |own| lock(&own.store).finish_message(number, result, now))
            .await
    }
}

/// Runs until `stop` changes. An address without an answer holds back other
/// alerts only.
pub async fn run(alerter: Arc<Alerter>, mut stop: watch::Receiver<bool>) {
    let health = Arc::clone(&alerter.health);
    if alerter.endpoint.is_some() {
        health.expect(Outside::Alerts);
    }
    while !*stop.borrow() {
        health.begin(Work::Alerts);
        let done = tokio::select! {
            done = alerter.step(log::now()) => done,
            _ = stop.changed() => return,
        };
        match done {
            Ok(()) => health.done(Work::Alerts, TICK),
            Err(error) => {
                log::error("alerts wait", json!({"error": error}));
                health.failed(Work::Alerts, error);
            }
        }
        tokio::select! {
            () = tokio::time::sleep(TICK) => {}
            _ = stop.changed() => {}
        }
    }
}
