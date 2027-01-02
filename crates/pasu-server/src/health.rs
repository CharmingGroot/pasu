//! Whether the work behind the requests goes on, and a signal to an outside
//! address while it does.
//!
//! Every loop says when it will be done with its next step at the latest. It
//! also takes steps when there is nothing to do, so a server without records
//! is not one that stopped.

use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use reqwest::{Client, Url};
use serde::Serialize;
use serde_json::json;
use tokio::sync::watch;

use crate::event::Millis;
use crate::log;
use crate::webhook::{address, Reason};

/// How much later than expected a step may be done.
const LIMIT: Duration = Duration::from_secs(2 * 60);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Work {
    Normalization,
    Correlation,
    Playbooks,
    Retention,
    Alerts,
}

const ALL: [Work; 5] = [
    Work::Normalization,
    Work::Correlation,
    Work::Playbooks,
    Work::Retention,
    Work::Alerts,
];

#[derive(Clone, Debug)]
struct Pulse {
    /// When a step has to be done at the latest, without [`LIMIT`].
    due: Instant,
    done_at: Option<Millis>,
    /// Why steps fail, since the last one that did not.
    error: Option<String>,
}

/// One kind of work, as a client sees it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct State {
    pub work: Work,
    pub stalled: bool,
    /// The end of the last step that did not fail.
    pub done_at: Option<Millis>,
    pub error: Option<String>,
}

/// What the server sends to an address in its configuration, so that someone
/// learns of it without the screen.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outside {
    /// Says that all work goes on.
    Heartbeat,
    Alerts,
}

/// What became of the last requests to one address.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct Signal {
    pub sent_at: Option<Millis>,
    /// Why the last one did not arrive.
    pub error: Option<String>,
}

pub struct Health {
    limit: Duration,
    pulses: Mutex<[Pulse; ALL.len()]>,
    /// By [`Outside`]. `None` without an address.
    signals: Mutex<[Option<Signal>; 2]>,
}

impl Default for Health {
    fn default() -> Self {
        Self::new(LIMIT)
    }
}

pub(crate) fn open<T>(value: &Mutex<T>) -> MutexGuard<'_, T> {
    value.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Health {
    #[must_use]
    pub fn new(limit: Duration) -> Self {
        let pulse = Pulse {
            due: Instant::now(),
            done_at: None,
            error: None,
        };
        Self {
            limit,
            pulses: Mutex::new(ALL.map(|_| pulse.clone())),
            signals: Mutex::default(),
        }
    }

    fn with(&self, work: Work, change: impl FnOnce(&mut Pulse)) {
        change(&mut open(&self.pulses)[work as usize]);
    }

    /// A step begins. From here on it must not take longer than the limit.
    pub fn begin(&self, work: Work) {
        self.with(work, |pulse| pulse.due = pulse.due.min(Instant::now()));
    }

    /// A step is done, and the next one begins after `pause` at the latest.
    pub fn done(&self, work: Work, pause: Duration) {
        self.with(work, |pulse| {
            *pulse = Pulse {
                due: Instant::now() + pause,
                done_at: Some(log::now()),
                error: None,
            };
        });
    }

    pub fn failed(&self, work: Work, error: String) {
        self.with(work, |pulse| {
            pulse.due = pulse.due.min(Instant::now());
            pulse.error = Some(error);
        });
    }

    #[must_use]
    pub fn states(&self) -> Vec<State> {
        let pulses = open(&self.pulses).clone();
        let one = |(work, pulse): (Work, Pulse)| State {
            work,
            stalled: pulse.due.elapsed() > self.limit,
            done_at: pulse.done_at,
            error: pulse.error,
        };
        ALL.into_iter().zip(pulses).map(one).collect()
    }

    #[must_use]
    pub fn stalled(&self) -> Vec<Work> {
        let states = self.states().into_iter();
        states
            .filter(|one| one.stalled)
            .map(|one| one.work)
            .collect()
    }

    /// Whether all work goes on. Not before each kind was done once: a server
    /// that fails soon after every start does not work.
    fn is_well(&self) -> bool {
        let mut states = self.states().into_iter();
        states.all(|one| !one.stalled && one.done_at.is_some())
    }

    #[must_use]
    pub fn signal(&self, to: Outside) -> Option<Signal> {
        open(&self.signals)[to as usize].clone()
    }

    /// There is an address.
    pub(crate) fn expect(&self, to: Outside) {
        open(&self.signals)[to as usize].get_or_insert_default();
    }

    /// A request was answered, or not. Only the first of several that were not
    /// is logged.
    pub(crate) fn report(&self, to: Outside, result: Result<(), Reason>) {
        let mut signals = open(&self.signals);
        let signal = signals[to as usize].get_or_insert_default();
        match result {
            Ok(()) => {
                *signal = Signal {
                    sent_at: Some(log::now()),
                    error: None,
                };
            }
            Err(reason) => {
                let reason = reason.to_string();
                if signal.error.is_none() {
                    let what = format!("{to:?}").to_lowercase();
                    log::error("not sent", json!({"what": what, "reason": reason}));
                }
                signal.error = Some(reason);
            }
        }
    }
}

/// Where the signals go. The address is a secret: whoever knows it can say
/// that the server works.
#[derive(Clone)]
pub struct Heartbeat {
    url: Url,
    pub every: Duration,
}

impl std::fmt::Debug for Heartbeat {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Heartbeat(every {:?})", self.every)
    }
}

impl Heartbeat {
    pub fn new(url: &str, every: Duration) -> Result<Self, String> {
        let url = address(url)?;
        Ok(Self { url, every })
    }

    pub fn from_file(path: &Path, every: Duration) -> Result<Self, String> {
        let text = std::fs::read_to_string(path)
            .map_err(|error| format!("{}: {error}", path.display()))?;
        Self::new(text.trim(), every).map_err(|error| format!("{}: {error}", path.display()))
    }
}

async fn send(client: &Client, url: &Url) -> Result<(), Reason> {
    match client.get(url.clone()).send().await {
        Ok(response) if response.status().is_success() => Ok(()),
        Ok(response) => Err(Reason::Status(response.status().as_u16())),
        // The text of the error has the address.
        Err(error) if error.is_connect() => Err(Reason::Unreachable),
        Err(_) => Err(Reason::NoAnswer),
    }
}

/// Sends a signal again and again while all work goes on, until `stop`
/// changes. Nothing waits for it.
pub async fn run(
    health: Arc<Health>,
    heartbeat: Heartbeat,
    client: Client,
    mut stop: watch::Receiver<bool>,
) {
    health.expect(Outside::Heartbeat);
    while !*stop.borrow() {
        tokio::select! {
            () = tokio::time::sleep(heartbeat.every) => {}
            _ = stop.changed() => return,
        }
        if !health.is_well() {
            continue;
        }
        let answer = tokio::select! {
            answer = send(&client, &heartbeat.url) => answer,
            _ = stop.changed() => return,
        };
        health.report(Outside::Heartbeat, answer);
    }
}
