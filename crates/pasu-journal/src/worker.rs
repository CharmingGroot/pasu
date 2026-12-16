//! Single-producer handoff for validated observations. Monitor counters outside
//! the journal so failed writes remain observable even when SQLite is down.
use super::{Error, Journal, Write};
use pasu_events::{Event, Kind};
use std::{
    sync::{
        atomic::{AtomicU64, Ordering::Relaxed},
        mpsc::{sync_channel, SyncSender, TrySendError},
        Arc,
    },
    thread::{self, JoinHandle},
};

const MAX_QUEUE: usize = 4096;

#[derive(Debug, PartialEq, Eq)]
pub enum Submit {
    Queued,
    Full,
    Stopped,
    Invalid,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Stats {
    /// Records written, gap marks included.
    pub stored: u64,
    /// How many of the stored records are gap marks. A gap mark stands for
    /// lost records and is not one of the records a caller observed.
    pub gaps: u64,
    pub duplicates: u64,
    pub failed: u64,
    pub dropped: u64,
}

impl Stats {
    pub fn coverage_unknown(&self) -> bool {
        self.failed != 0 || self.dropped != 0
    }
}

#[derive(Default)]
struct Counters {
    stored: AtomicU64,
    gaps: AtomicU64,
    duplicates: AtomicU64,
    failed: AtomicU64,
    dropped: AtomicU64,
}

pub struct Worker {
    tx: SyncSender<Event>,
    thread: JoinHandle<Journal>,
    counters: Arc<Counters>,
}

impl Journal {
    pub fn worker(mut self, capacity: usize) -> Result<Worker, Error> {
        if !(1..=MAX_QUEUE).contains(&capacity) {
            return Err(Error::InvalidLimit);
        }
        let (tx, rx) = sync_channel(capacity);
        let counters = Arc::new(Counters::default());
        let metrics = Arc::clone(&counters);
        let thread = thread::Builder::new()
            .name("pasu-journal".into())
            .spawn(move || {
                for event in rx {
                    let counter = match self.append(&event) {
                        Ok(Write::Stored(_)) => {
                            if event.kind == Kind::Gap {
                                metrics.gaps.fetch_add(1, Relaxed);
                            }
                            &metrics.stored
                        }
                        Ok(Write::Duplicate(_)) => &metrics.duplicates,
                        Err(_) => &metrics.failed,
                    };
                    counter.fetch_add(1, Relaxed);
                }
                self
            })
            .map_err(Error::Spawn)?;
        Ok(Worker {
            tx,
            thread,
            counters,
        })
    }
}

impl Worker {
    /// Never waits for database access. Queued records are not yet durable.
    pub fn submit(&self, event: Event) -> Submit {
        if event.validate().is_err() || event.source.starts_with(super::import::PREFIX) {
            self.counters.dropped.fetch_add(1, Relaxed);
            return Submit::Invalid;
        }
        let state = match self.tx.try_send(event) {
            Ok(()) => return Submit::Queued,
            Err(TrySendError::Full(_)) => Submit::Full,
            Err(TrySendError::Disconnected(_)) => Submit::Stopped,
        };
        self.counters.dropped.fetch_add(1, Relaxed);
        state
    }

    /// Approximate during execution. Call finish for final totals.
    pub fn stats(&self) -> Stats {
        self.counters.snapshot()
    }

    /// Drain on shutdown outside the guard path.
    pub fn finish(self) -> Result<(Journal, Stats), Error> {
        drop(self.tx);
        let journal = self.thread.join().map_err(|_| Error::WorkerStopped)?;
        Ok((journal, self.counters.snapshot()))
    }
}

impl Counters {
    fn snapshot(&self) -> Stats {
        Stats {
            stored: self.stored.load(Relaxed),
            gaps: self.gaps.load(Relaxed),
            duplicates: self.duplicates.load(Relaxed),
            failed: self.failed.load(Relaxed),
            dropped: self.dropped.load(Relaxed),
        }
    }
}
