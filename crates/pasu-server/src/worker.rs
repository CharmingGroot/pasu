//! Moves stored records through normalization.

use std::collections::BTreeMap;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::Arc;
use std::time::Duration;

use serde_json::json;
use tokio::sync::{watch, Notify};

use crate::bus::Bus;
use crate::event::{Millis, Outcome, Raw};
use crate::health::{Health, Work};
use crate::ingest::Source;
use crate::log;
use crate::normalize::Connector;
use crate::setup::Current;
use crate::store::Error;

const BATCH: usize = 256;
const RETRY: Duration = Duration::from_secs(1);
/// A step without a new record, to see that the database answers.
const IDLE: Duration = Duration::from_secs(30);
/// How far the clock of a source may be ahead.
const MAX_AHEAD: Millis = 5 * 60 * 1000;

/// Runs until `stop` changes. What is not finished by then is read again at
/// the next start. `normalized` is notified after every batch.
pub async fn normalize(
    bus: Bus,
    current: Arc<Current>,
    normalized: Arc<Notify>,
    health: Arc<Health>,
    mut stop: watch::Receiver<bool>,
) {
    while !*stop.borrow() {
        health.begin(Work::Normalization);
        let (work, setup) = (bus.clone(), current.get());
        let done = tokio::task::spawn_blocking(move || step(&work, &setup.sources)).await;
        let error = match done {
            Ok(Ok(0)) => None,
            Ok(Ok(_)) => {
                health.done(Work::Normalization, Duration::ZERO);
                normalized.notify_one();
                continue;
            }
            Ok(Err(error)) => Some(error.to_string()),
            Err(_) => Some("the step panicked".to_owned()),
        };
        let has_failed = error.is_some();
        if let Some(error) = error {
            log::error("normalization waits", json!({"error": error}));
            health.failed(Work::Normalization, error);
        } else {
            health.done(Work::Normalization, IDLE);
        }
        tokio::select! {
            () = tokio::time::sleep(if has_failed { RETRY } else { IDLE }) => {}
            () = bus.published(), if !has_failed => {}
            _ = stop.changed() => {}
        }
    }
}

/// Normalizes one batch and returns its size.
pub fn step(bus: &Bus, sources: &BTreeMap<String, Source>) -> Result<usize, Error> {
    let outcomes: Vec<_> = bus
        .read(BATCH)?
        .into_iter()
        .map(|(seq, raw)| {
            let outcome = match sources.get(&raw.connector) {
                Some(source) => outcome(&source.connector, &raw),
                None => Outcome::Quarantined {
                    reason: "the connector is not configured".into(),
                },
            };
            (seq, outcome)
        })
        .collect();
    bus.finish(&outcomes)?;
    Ok(outcomes.len())
}

/// A record that cannot be processed must not stop the ones behind it.
pub(crate) fn outcome(connector: &Connector, raw: &Raw) -> Outcome {
    let outcome = catch_unwind(AssertUnwindSafe(|| connector.normalize(raw)));
    match outcome {
        Ok(outcome) => with_plausible_time(outcome),
        Err(_) => Outcome::Quarantined {
            reason: "normalization failed unexpectedly".into(),
        },
    }
}

/// An event cannot occur after its receipt. Such a time, often one in another
/// time zone, would stay in the period of every evaluation.
fn with_plausible_time(mut outcome: Outcome) -> Outcome {
    if let Outcome::Event(event) = &mut outcome {
        if event.occurred_at > event.received_at.saturating_add(MAX_AHEAD) {
            event.occurred_at = event.received_at;
            event.has_own_time = false;
            event.unread_fields.push("occurred_at".into());
        }
    }
    outcome
}
