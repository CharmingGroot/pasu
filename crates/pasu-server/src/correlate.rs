//! Evaluates the rules over the stored events and stores what they find.
//!
//! The engine remembers nothing between two evaluations. Each one reads the
//! events of the last period again and compares its results with the stored
//! ones, so a crash or a repeated evaluation adds no second finding.

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use serde::Serialize;
use serde_json::json;
use tokio::sync::{watch, Notify};

use crate::bus::lock;
use crate::detect::{divide, Candidate, Detector, Match, RuleError, RuleInfo, WINDOW_MARGIN};
use crate::event::{Event, Millis};
use crate::log;
use crate::setup::Current;
use crate::store::{Change, Error, Store};

/// Events of one evaluation. All of them are held in memory.
const MAX_EVENTS: usize = 100_000;
/// An event that arrives later than this is stored but finds nothing old.
const MAX_DELAY: Millis = 24 * 60 * 60 * 1000;
/// An evaluation without new events. The margin of the window is longer.
const IDLE: Millis = WINDOW_MARGIN / 2;
const SHORTEST_PAUSE: Duration = Duration::from_secs(1);
/// The pause is this many times as long as the evaluation before it.
const PAUSE_FACTOR: u32 = 4;
const RETRY: Duration = Duration::from_secs(10);

pub struct Correlation {
    detector: Detector,
    /// Every kind that a rule reads.
    kinds: Vec<String>,
    lateness: Millis,
    status: Mutex<Status>,
}

/// What the last evaluation left open.
#[derive(Clone, Debug, Default, Serialize)]
pub struct Status {
    /// How long the evaluation took, with reading and storing.
    pub took_ms: u64,
    /// Until when the absence of an event is decided.
    pub as_of: Option<Millis>,
    pub candidates: Vec<Candidate>,
    /// For each rule, the entities that [`Detector::waiting`] counts.
    pub waiting: BTreeMap<String, usize>,
    /// Rules that were not evaluated, with the reason.
    pub skipped: Vec<(String, String)>,
    pub invalid_events: Vec<String>,
    /// Why the last evaluation did not cover all events it should have.
    pub incomplete: Option<String>,
}

#[derive(Debug)]
pub enum Failure {
    Store(Error),
    Rules(RuleError),
}

impl std::fmt::Display for Failure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Store(error) => error.fmt(f),
            Self::Rules(error) => error.fmt(f),
        }
    }
}

impl From<Error> for Failure {
    fn from(error: Error) -> Self {
        Self::Store(error)
    }
}

impl Correlation {
    #[must_use]
    pub fn new(detector: Detector, lateness_seconds: u32) -> Self {
        let kinds = [detector.kinds(), detector.created_kinds()].concat();
        Self {
            detector,
            kinds,
            lateness: Millis::from(lateness_seconds) * 1000,
            status: Mutex::default(),
        }
    }

    #[must_use]
    pub fn rules(&self) -> Vec<RuleInfo> {
        self.detector.rules()
    }

    #[must_use]
    pub fn status(&self) -> Status {
        self.status
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Evaluates once and returns the number of new findings.
    pub fn step(&self, store: &Mutex<Store>, now: Millis) -> Result<usize, Failure> {
        let started = Instant::now();
        let result = self.evaluate(store, now);
        let mut status = self.status.lock().unwrap_or_else(PoisonError::into_inner);
        match result {
            Ok((new, next)) => {
                *status = next;
                status.took_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
                Ok(new)
            }
            Err(error) => {
                status.incomplete = Some(error.to_string());
                Err(error)
            }
        }
    }

    fn evaluate(&self, store: &Mutex<Store>, now: Millis) -> Result<(usize, Status), Failure> {
        let as_of = now.saturating_sub(self.lateness);
        let input = self.read(&lock(store), as_of)?;
        let evaluation = self
            .detector
            .evaluate_window(&input.events, input.from, as_of)
            .map_err(Failure::Rules)?;

        let mut store = lock(store);
        let previous = store.open_findings(input.from)?;
        let (numbers, matches): (Vec<i64>, Vec<Match>) = previous.into_iter().unzip();
        let division = divide(&matches, &evaluation);

        let mut changes: Vec<Change> = division
            .new
            .into_iter()
            .map(|matches| Change {
                matches,
                ..Change::default()
            })
            .collect();
        let new = changes.len();
        let mut continued: BTreeMap<usize, Change> = BTreeMap::new();
        for one in division.continued {
            let change = continued.entry(one.previous).or_default();
            change.number = Some(numbers[one.previous]);
            change.merged = one.merged.iter().map(|&index| numbers[index]).collect();
            change.matches.push(one.current);
        }
        changes.extend(continued.into_values());
        let times: HashMap<&str, Millis> = input
            .events
            .iter()
            .map(|event| (event.id.as_str(), event.occurred_at))
            .collect();
        for change in &mut changes {
            let events = change.matches.iter().flat_map(|one| &one.events);
            let times = events.filter_map(|id| times.get(id.as_str()).copied());
            change.last_at = times.max().unwrap_or(as_of);
        }
        store.save_findings(&changes, as_of, input.seq, now)?;
        drop(store);
        let matches = [matches, evaluation.matches].concat();
        let waiting = self.detector.waiting(&input.events, &matches, as_of);

        Ok((
            new,
            Status {
                took_ms: 0,
                as_of: Some(as_of),
                candidates: evaluation.candidates,
                waiting,
                skipped: evaluation.skipped,
                invalid_events: evaluation.invalid_events,
                incomplete: input.incomplete,
            },
        ))
    }

    fn read(&self, store: &Store, as_of: Millis) -> Result<Input, Error> {
        let window = self.detector.window();
        let last = store.evaluated()?;
        let seq = store.last_event()?;
        // Nothing was ever left out before the first evaluation.
        let mut from = last.as_of.map_or(Millis::MIN, |last| last.min(as_of));
        if let Some(oldest) = store.oldest_event_after(last.seq, &self.kinds)? {
            from = from.min(oldest.max(as_of.saturating_sub(MAX_DELAY)));
        }
        let from = from.saturating_sub(window);
        if let Some(events) = store.window(&self.kinds, from, MAX_EVENTS)? {
            return Ok(Input {
                events,
                from,
                seq,
                incomplete: None,
            });
        }
        let from = as_of.saturating_sub(window);
        match store.window(&self.kinds, from, MAX_EVENTS)? {
            Some(events) => Ok(Input {
                events,
                from,
                seq,
                incomplete: Some("late events were left out: there are too many".into()),
            }),
            None => Err(Error::TooManyEvents(MAX_EVENTS)),
        }
    }

    /// How long nothing can change without a new event.
    fn quiet(&self, now: Millis) -> Duration {
        let status = self.status();
        let next = status.candidates.iter().map(|one| one.until).min();
        let next = next.map_or(IDLE, |until| {
            until.saturating_add(self.lateness).saturating_sub(now)
        });
        Duration::from_millis(u64::try_from(next.clamp(0, IDLE)).unwrap_or(0))
    }
}

struct Input {
    events: Vec<Event>,
    from: Millis,
    seq: i64,
    incomplete: Option<String>,
}

/// Runs until `stop` changes: after new events or other rules, when a
/// candidate is decided, and at least every [`IDLE`].
pub async fn run(
    current: Arc<Current>,
    store: Arc<Mutex<Store>>,
    normalized: Arc<Notify>,
    mut stop: watch::Receiver<bool>,
) {
    while !*stop.borrow() {
        let started = Instant::now();
        let setup = current.get();
        let (work, with) = (Arc::clone(&setup), Arc::clone(&store));
        let step = move || work.correlation.step(&with, log::now());
        let done = tokio::task::spawn_blocking(step).await;
        let failure = match done {
            Ok(Ok(new)) => {
                if new > 0 {
                    log::info("found", json!({"findings": new}));
                }
                None
            }
            Ok(Err(error)) => Some(error.to_string()),
            Err(_) => Some("the evaluation panicked".to_owned()),
        };
        let pause = if let Some(error) = &failure {
            log::error("correlation waits", json!({"error": error}));
            RETRY
        } else {
            SHORTEST_PAUSE.max(started.elapsed().saturating_mul(PAUSE_FACTOR))
        };
        tokio::select! {
            () = tokio::time::sleep(pause) => {}
            _ = stop.changed() => return,
        }
        if failure.is_none() {
            tokio::select! {
                () = normalized.notified() => {}
                () = tokio::time::sleep(setup.correlation.quiet(log::now())) => {}
                _ = stop.changed() => return,
            }
        }
    }
}
