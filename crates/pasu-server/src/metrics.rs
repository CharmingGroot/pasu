//! What the server counted since its start, as text that Prometheus reads.
//!
//! Series differ by connector and result only. Their number does not grow with
//! the events, and nobody who is named in one can be read from them.

use std::collections::{BTreeMap, VecDeque};
use std::fmt::{Display, Write};
use std::sync::Mutex;
use std::time::Duration;

use crate::event::Millis;
use crate::health::open;
use crate::retain::Room;
use crate::store::{Size, Waiting};

/// Batches of events whose evaluation is awaited. Later ones are added to the
/// last of them, which makes their delay longer than it was, not shorter.
const MAX_BATCHES: usize = 4096;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Count {
    Accepted,
    Unauthorized,
    Unreadable,
    /// Too many records wait.
    Full,
    NoRoom,
    NotStored,

    Stored,
    Duplicate,
    /// Another record has the same id.
    Conflict,
    /// Cannot be stored, while others of the request can.
    Rejected,

    Event,
    Asset,
    Quarantined,

    Attempt,
    StepDone,
    StepFailed,
    StepUnknown,
}

struct Family {
    name: &'static str,
    help: &'static str,
    /// An empty name is no label.
    results: &'static [(Count, &'static str)],
}

const FAMILIES: [Family; 5] = [
    Family {
        name: "pasu_server_requests_total",
        help: "Requests with records, by what became of them.",
        results: &[
            (Count::Accepted, "accepted"),
            (Count::Unauthorized, "unauthorized"),
            (Count::Unreadable, "unreadable"),
            (Count::Full, "full"),
            (Count::NoRoom, "no_room"),
            (Count::NotStored, "not_stored"),
        ],
    },
    Family {
        name: "pasu_server_records_total",
        help: "Records of accepted requests.",
        results: &[
            (Count::Stored, "stored"),
            (Count::Duplicate, "duplicate"),
            (Count::Conflict, "conflict"),
            (Count::Rejected, "rejected"),
        ],
    },
    Family {
        name: "pasu_server_normalized_records_total",
        help: "Stored records, by what normalization made of them.",
        results: &[
            (Count::Event, "event"),
            (Count::Asset, "asset"),
            (Count::Quarantined, "quarantined"),
        ],
    },
    Family {
        name: "pasu_server_playbook_attempts_total",
        help: "Times that a step of a playbook was sent.",
        results: &[(Count::Attempt, "")],
    },
    Family {
        name: "pasu_server_playbook_steps_total",
        help: "Steps of playbooks that are over, each counted once.",
        results: &[
            (Count::StepDone, "done"),
            (Count::StepFailed, "failed"),
            (Count::StepUnknown, "unknown"),
        ],
    },
];

const fn ms(number: u64) -> Duration {
    Duration::from_millis(number)
}

/// Has the ten seconds within which events are to be classified.
const DELAYS: &[Duration] = &[
    ms(50),
    ms(100),
    ms(250),
    ms(500),
    ms(1000),
    ms(2500),
    ms(5000),
    ms(10_000),
    ms(30_000),
    ms(60_000),
    ms(300_000),
    ms(1_800_000),
];
const LOCK_WAITS: &[Duration] = &[
    ms(1),
    ms(5),
    ms(10),
    ms(25),
    ms(50),
    ms(100),
    ms(250),
    ms(500),
    ms(1000),
    ms(5000),
];

#[derive(Clone)]
struct Histogram {
    bounds: &'static [Duration],
    /// One for each bound, without those of the bounds before.
    counts: Vec<u64>,
    count: u64,
    sum: Duration,
}

impl Histogram {
    fn new(bounds: &'static [Duration]) -> Self {
        Self {
            bounds,
            counts: vec![0; bounds.len()],
            count: 0,
            sum: Duration::ZERO,
        }
    }

    fn add(&mut self, value: Duration, times: u32) {
        let index = self.bounds.partition_point(|bound| *bound < value);
        if let Some(count) = self.counts.get_mut(index) {
            *count += u64::from(times);
        }
        self.count += u64::from(times);
        self.sum = self.sum.saturating_add(value.saturating_mul(times));
    }

    fn write(&self, name: &str, help: &str, to: &mut String) {
        head(to, name, help, "histogram");
        let mut below = 0;
        for (bound, count) in self.bounds.iter().zip(&self.counts) {
            below += count;
            // `10.0`, not `10`: Prometheus 3 stores it so, whatever is sent.
            let bound = bound.as_secs_f64();
            line(to, format_args!("{name}_bucket{{le=\"{bound:?}\"}}"), below);
        }
        let all = self.count;
        line(to, format_args!("{name}_bucket{{le=\"+Inf\"}}"), all);
        line(to, format_args!("{name}_sum"), self.sum.as_secs_f64());
        line(to, format_args!("{name}_count"), all);
    }
}

/// Events that were stored together and are not evaluated yet.
#[derive(Clone)]
struct Batch {
    last: i64,
    stored_at: Millis,
    events: u32,
}

#[derive(Clone)]
struct State {
    connectors: BTreeMap<String, BTreeMap<Count, u64>>,
    classified: Histogram,
    correlated: Histogram,
    lock_waits: Histogram,
    batches: VecDeque<Batch>,
}

/// Filled where something is done, after it is stored.
pub struct Metrics(Mutex<State>);

impl Default for Metrics {
    fn default() -> Self {
        Self(Mutex::new(State {
            connectors: BTreeMap::new(),
            classified: Histogram::new(DELAYS),
            correlated: Histogram::new(DELAYS),
            lock_waits: Histogram::new(LOCK_WAITS),
            batches: VecDeque::new(),
        }))
    }
}

/// What is not counted but read from the database when someone asks.
pub struct Look {
    pub pending: i64,
    pub waiting: Waiting,
    pub database: Size,
}

fn between(from: Millis, to: Millis) -> Duration {
    Duration::from_millis(to.saturating_sub(from).max(0).unsigned_abs())
}

impl Metrics {
    /// `connector` has to be one that the server has or had, not a name that a
    /// request brought.
    pub fn add(&self, connector: &str, counts: &[(Count, usize)]) {
        let mut state = open(&self.0);
        if !state.connectors.contains_key(connector) {
            state
                .connectors
                .insert(connector.to_owned(), BTreeMap::new());
        }
        let Some(known) = state.connectors.get_mut(connector) else {
            return;
        };
        for (count, times) in counts {
            *known.entry(*count).or_default() += u64::try_from(*times).unwrap_or(u64::MAX);
        }
    }

    pub(crate) fn one(&self, connector: &str, count: Count) {
        self.add(connector, &[(count, 1)]);
    }

    pub(crate) fn locked(&self, after: Duration) {
        open(&self.0).lock_waits.add(after, 1);
    }

    /// Events were stored, each with its number and the time of its receipt.
    pub(crate) fn classified(&self, events: &[(i64, Millis)], now: Millis) {
        let Some(last) = events.iter().map(|(seq, _)| *seq).max() else {
            return;
        };
        let mut state = open(&self.0);
        for (_, received_at) in events {
            state.classified.add(between(*received_at, now), 1);
        }
        let events = u32::try_from(events.len()).unwrap_or(u32::MAX);
        let is_full = state.batches.len() >= MAX_BATCHES;
        match state.batches.back_mut() {
            Some(batch) if is_full => {
                batch.last = last;
                batch.events = batch.events.saturating_add(events);
            }
            _ => state.batches.push_back(Batch {
                last,
                stored_at: now,
                events,
            }),
        }
    }

    /// The rules were evaluated with all events up to the number `last`.
    pub(crate) fn correlated(&self, last: i64, now: Millis) {
        let mut state = open(&self.0);
        while let Some(batch) = state.batches.pop_front() {
            if batch.last > last {
                state.batches.push_front(batch);
                break;
            }
            let delay = between(batch.stored_at, now);
            state.correlated.add(delay, batch.events);
        }
    }

    /// Everything as text. Each connector has all its series from the start: a
    /// series that begins with its first failure would hide that one.
    #[must_use]
    pub fn text<'a>(
        &self,
        connectors: impl Iterator<Item = &'a str> + Clone,
        look: Option<&Look>,
        room: Room,
        now: Millis,
    ) -> String {
        let state = open(&self.0).clone();
        let mut text = String::new();
        for family in FAMILIES {
            head(&mut text, family.name, family.help, "counter");
            for connector in connectors.clone() {
                let counts = state.connectors.get(connector);
                for (count, result) in family.results {
                    let value = counts.and_then(|counts| counts.get(count)).unwrap_or(&0);
                    let mut labels = format!("connector=\"{connector}\"");
                    if !result.is_empty() {
                        let _ = write!(labels, ",result=\"{result}\"");
                    }
                    line(
                        &mut text,
                        format_args!("{}{{{labels}}}", family.name),
                        value,
                    );
                }
            }
        }
        state.classified.write(
            "pasu_server_classification_delay_seconds",
            "From the receipt of a record until its event is stored with its kind.",
            &mut text,
        );
        state.correlated.write(
            "pasu_server_correlation_delay_seconds",
            "From then until the rules were evaluated with the event.",
            &mut text,
        );
        state.lock_waits.write(
            "pasu_server_store_lock_wait_seconds",
            "How long work waited until other work left the database.",
            &mut text,
        );
        if let Some(look) = look {
            look.write(now, &mut text);
        }
        let free = "Room for records: free on the disk and reusable in the database.";
        gauge(&mut text, "pasu_server_room_bytes", free, room.free_bytes);
        let disk = "Size of the disk that has the database.";
        gauge(&mut text, "pasu_server_disk_bytes", disk, room.disk_bytes);
        text
    }
}

impl Look {
    fn write(&self, now: Millis, to: &mut String) {
        let pending = "Stored records that are not normalized yet.";
        gauge(
            to,
            "pasu_server_pending_records",
            pending,
            Some(self.pending),
        );
        let waits = [
            (
                "pasu_server_normalization_wait_seconds",
                "Since the receipt of the oldest record that is not normalized.",
                self.waiting.normalization,
            ),
            (
                "pasu_server_correlation_wait_seconds",
                "Since the receipt of the oldest event that is not evaluated.",
                self.waiting.correlation,
            ),
            (
                "pasu_server_playbook_wait_seconds",
                "Since the oldest step could have been sent.",
                self.waiting.playbooks,
            ),
        ];
        for (name, help, since) in waits {
            let wait = since.map_or(Duration::ZERO, |since| between(since, now));
            gauge(to, name, help, Some(wait.as_secs_f64()));
        }
        let size = "Size of the database.";
        gauge(
            to,
            "pasu_server_database_bytes",
            size,
            Some(self.database.bytes),
        );
        let reusable = "The part of the database that new records will use again.";
        let bytes = Some(self.database.reusable_bytes);
        gauge(to, "pasu_server_database_reusable_bytes", reusable, bytes);
    }
}

fn head(to: &mut String, name: &str, help: &str, kind: &str) {
    let _ = writeln!(to, "# HELP {name} {help}\n# TYPE {name} {kind}");
}

fn line(to: &mut String, series: impl Display, value: impl Display) {
    let _ = writeln!(to, "{series} {value}");
}

/// Nothing at all where the value is not known.
fn gauge(to: &mut String, name: &str, help: &str, value: Option<impl Display>) {
    if let Some(value) = value {
        head(to, name, help, "gauge");
        line(to, name, value);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn text(metrics: &Metrics) -> String {
        metrics.text(["a"].into_iter(), None, Room::default(), 0)
    }

    fn has(text: &str, line: &str) {
        assert!(text.lines().any(|one| one == line), "{line}\n{text}");
    }

    #[test]
    fn a_bucket_counts_the_values_up_to_its_bound() {
        let metrics = Metrics::default();
        metrics.classified(&[(1, 10_000), (2, 9_999), (3, 0)], 20_000);
        let text = text(&metrics);
        let name = "pasu_server_classification_delay_seconds";
        has(&text, &format!("{name}_bucket{{le=\"5.0\"}} 0"));
        has(&text, &format!("{name}_bucket{{le=\"10.0\"}} 1"));
        has(&text, &format!("{name}_bucket{{le=\"30.0\"}} 3"));
        has(&text, &format!("{name}_bucket{{le=\"+Inf\"}} 3"));
        has(&text, &format!("{name}_sum 40.001"));
        has(&text, &format!("{name}_count 3"));
    }

    #[test]
    fn a_value_above_all_bounds_is_counted() {
        let metrics = Metrics::default();
        metrics.locked(ms(60_000));
        let text = text(&metrics);
        let name = "pasu_server_store_lock_wait_seconds";
        has(&text, &format!("{name}_bucket{{le=\"5.0\"}} 0"));
        has(&text, &format!("{name}_bucket{{le=\"+Inf\"}} 1"));
    }

    #[test]
    fn the_delay_of_an_event_ends_with_the_evaluation_that_had_it() {
        let metrics = Metrics::default();
        metrics.classified(&[(1, 0), (2, 0)], 0);
        metrics.classified(&[(5, 0)], 1000);
        let name = "pasu_server_correlation_delay_seconds";
        metrics.correlated(4, 2000);
        has(&text(&metrics), &format!("{name}_sum 4"));
        metrics.correlated(5, 3000);
        metrics.correlated(5, 9000);
        has(&text(&metrics), &format!("{name}_sum 6"));
        has(&text(&metrics), &format!("{name}_count 3"));
    }

    #[test]
    fn events_are_counted_however_long_no_rule_was_evaluated() {
        let metrics = Metrics::default();
        let batches = i64::try_from(MAX_BATCHES).unwrap() + 10;
        for last in 1..=batches {
            metrics.classified(&[(last, 0)], 0);
        }
        assert_eq!(open(&metrics.0).batches.len(), MAX_BATCHES);
        metrics.correlated(batches, 0);
        let name = "pasu_server_correlation_delay_seconds";
        has(&text(&metrics), &format!("{name}_count {batches}"));
    }

    #[test]
    fn a_connector_has_its_series_before_anything_happens_and_no_other_has_any() {
        let metrics = Metrics::default();
        metrics.one("removed", Count::Full);
        let text = text(&metrics);
        has(
            &text,
            "pasu_server_requests_total{connector=\"a\",result=\"full\"} 0",
        );
        has(
            &text,
            "pasu_server_playbook_attempts_total{connector=\"a\"} 0",
        );
        assert!(!text.contains("removed"));
    }
}
