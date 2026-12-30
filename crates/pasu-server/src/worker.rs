//! Moves stored records through normalization.

use std::collections::BTreeMap;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::Arc;
use std::time::Duration;

use serde_json::json;
use tokio::sync::{watch, Notify};

use crate::bus::Bus;
use crate::event::{Millis, Outcome, Raw};
use crate::ingest::Source;
use crate::log;
use crate::store::Error;

const BATCH: usize = 256;
const RETRY: Duration = Duration::from_secs(1);
/// How far the clock of a source may be ahead.
const MAX_AHEAD: Millis = 5 * 60 * 1000;

/// Runs until `stop` changes. What is not finished by then is read again at
/// the next start. `normalized` is notified after every batch.
pub async fn normalize(
    bus: Bus,
    sources: Arc<BTreeMap<String, Source>>,
    normalized: Arc<Notify>,
    mut stop: watch::Receiver<bool>,
) {
    while !*stop.borrow() {
        let (work, with) = (bus.clone(), Arc::clone(&sources));
        let done = tokio::task::spawn_blocking(move || step(&work, &with)).await;
        let pause = match done {
            Ok(Ok(0)) => None,
            Ok(Ok(_)) => {
                normalized.notify_one();
                continue;
            }
            Ok(Err(error)) => {
                log::error("normalization waits", json!({"error": error.to_string()}));
                Some(RETRY)
            }
            Err(_) => {
                log::error("normalization waits", json!({"error": "the step panicked"}));
                Some(RETRY)
            }
        };
        tokio::select! {
            () = wait(&bus, pause) => {}
            _ = stop.changed() => {}
        }
    }
}

async fn wait(bus: &Bus, pause: Option<Duration>) {
    match pause {
        Some(pause) => tokio::time::sleep(pause).await,
        None => bus.published().await,
    }
}

/// Normalizes one batch and returns its size.
pub fn step(bus: &Bus, sources: &BTreeMap<String, Source>) -> Result<usize, Error> {
    let outcomes: Vec<_> = bus
        .read(BATCH)?
        .into_iter()
        .map(|(seq, raw)| (seq, outcome(sources, &raw)))
        .collect();
    bus.finish(&outcomes)?;
    Ok(outcomes.len())
}

/// A record that cannot be processed must not stop the ones behind it.
fn outcome(sources: &BTreeMap<String, Source>, raw: &Raw) -> Outcome {
    let Some(source) = sources.get(&raw.connector) else {
        return Outcome::Quarantined {
            reason: "the connector is not configured".into(),
        };
    };
    let outcome = catch_unwind(AssertUnwindSafe(|| source.connector.normalize(raw)));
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
