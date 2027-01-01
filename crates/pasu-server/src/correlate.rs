//! Evaluates the rules over the stored events and stores what they find.
//!
//! The engine remembers nothing between two evaluations. Each one reads the
//! events of the last period again and compares its results with the stored
//! ones, so a crash or a repeated evaluation adds no second finding.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use serde::Serialize;
use serde_json::json;
use tokio::sync::{watch, Notify};

use crate::bus::lock;
use crate::detect::{divide, Candidate, Detector, Match, Open, RuleError, RuleInfo, WINDOW_MARGIN};
use crate::event::{Event, Millis, Subject};
use crate::health::{Health, Work};
use crate::log;
use crate::setup::Current;
use crate::store::{Change, Error, Store};

/// Events of one evaluation. All of them are held in memory.
const MAX_EVENTS: usize = 100_000;
/// An event that arrives later than this is stored but finds nothing old.
const MAX_DELAY: Millis = 24 * 60 * 60 * 1000;
/// An evaluation without new events. The margin of the window is longer.
const IDLE: Millis = WINDOW_MARGIN / 2;
const IDLE_PAUSE: Duration = Duration::from_millis(IDLE.unsigned_abs());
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
    /// For each rule, the number of entities with something in
    /// [`Detector::open`].
    pub waiting: BTreeMap<String, usize>,
    /// The same by what the events are about.
    #[serde(skip)]
    pub watches: Arc<Vec<Watch>>,
    /// Rules that were not evaluated, with the reason.
    pub skipped: Vec<(String, String)>,
    pub invalid_events: Vec<String>,
    /// Why the last evaluation did not cover all events it should have.
    pub incomplete: Option<String>,
}

/// Events that a rule waits with, and that are about the same things.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Watch {
    pub rule: String,
    pub kind: String,
    /// Fields of the subject with their values, such as `host` and `web-01`.
    pub about: BTreeSet<(&'static str, String)>,
    pub events: usize,
    /// When the last of them stops to count.
    pub until: Millis,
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

    /// How long before the last evaluation an event can still be read.
    #[must_use]
    pub fn reach(&self) -> Millis {
        let window = self.detector.window();
        window
            .saturating_add(MAX_DELAY)
            .saturating_add(self.lateness)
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
        let open = self.detector.open(&input.events, &matches, as_of);
        let mut entities: BTreeMap<&str, HashSet<&str>> = BTreeMap::new();
        for one in &open {
            entities.entry(one.rule).or_default().insert(&one.entity);
        }
        let waiting = entities.into_iter();
        let waiting = waiting.map(|(rule, entities)| (rule.to_owned(), entities.len()));

        Ok((
            new,
            Status {
                took_ms: 0,
                as_of: Some(as_of),
                candidates: evaluation.candidates,
                waiting: waiting.collect(),
                watches: Arc::new(watches(&input.events, &open, self.lateness)),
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

fn watches(events: &[Event], open: &[Open<'_>], lateness: Millis) -> Vec<Watch> {
    let wanted: HashSet<&str> = open
        .iter()
        .flat_map(|one| one.events)
        .map(String::as_str)
        .collect();
    let subjects = events.iter().filter(|one| wanted.contains(one.id.as_str()));
    let subjects: HashMap<&str, &Subject> = subjects
        .map(|event| (event.id.as_str(), &event.subject))
        .collect();
    let mut watches: HashMap<_, (usize, Millis)> = HashMap::new();
    for one in open {
        let subjects = one.events.iter().filter_map(|id| subjects.get(id.as_str()));
        let about: BTreeSet<_> = subjects.flat_map(|subject| subject.assets()).collect();
        let (events, until) = watches.entry((one.rule, one.kind, about)).or_default();
        *events += 1;
        *until = one.until.saturating_add(lateness).max(*until);
    }
    watches
        .into_iter()
        .map(|((rule, kind, about), (events, until))| Watch {
            rule: rule.to_owned(),
            kind: kind.to_owned(),
            about: about
                .into_iter()
                .map(|(field, value)| (field, value.to_owned()))
                .collect(),
            events,
            until,
        })
        .collect()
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
    health: Arc<Health>,
    mut stop: watch::Receiver<bool>,
) {
    while !*stop.borrow() {
        health.begin(Work::Correlation);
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
            health.failed(Work::Correlation, error.clone());
            RETRY
        } else {
            let pause = SHORTEST_PAUSE.max(started.elapsed().saturating_mul(PAUSE_FACTOR));
            health.done(Work::Correlation, pause + IDLE_PAUSE);
            pause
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
