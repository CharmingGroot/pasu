//! Hands stored records from the connectors to the consumer.
//!
//! A record is in SQLite before `publish` returns, and only a wake-up goes
//! through memory. After a restart the consumer continues at its stored
//! progress, so a record is delivered at least once.

use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Instant;

use tokio::sync::Notify;

use crate::event::{Outcome, Raw};
use crate::health::open;
use crate::metrics::Metrics;
use crate::retain::Space;
use crate::store::{Appended, Error, Store};

const CONSUMER: &str = "normalize";

#[derive(Clone)]
pub struct Bus {
    store: Arc<Mutex<Store>>,
    published: Arc<Notify>,
    max_pending: i64,
    space: Arc<Space>,
    metrics: Arc<Metrics>,
}

#[derive(Debug)]
pub enum PublishError {
    /// Too many records wait. The sender has to try again later.
    Full,
    /// The disk has too little room, for now.
    NoRoom,
    Store(Error),
}

impl Bus {
    #[must_use]
    pub fn new(store: Arc<Mutex<Store>>, max_pending: u32) -> Self {
        let metrics = Arc::clone(lock(&store).metrics());
        Self {
            store,
            published: Arc::new(Notify::new()),
            max_pending: i64::from(max_pending),
            space: Arc::default(),
            metrics,
        }
    }

    pub fn publish(&self, records: &[Raw]) -> Result<Appended, PublishError> {
        let connectors = records.iter().map(|raw| raw.connector.as_str());
        if !self.space.takes(connectors) {
            return Err(PublishError::NoRoom);
        }
        let mut store = lock(&self.store);
        let pending = store.pending(CONSUMER).map_err(PublishError::Store)?;
        let added = i64::try_from(records.len()).unwrap_or(i64::MAX);
        if pending.saturating_add(added) > self.max_pending {
            return Err(PublishError::Full);
        }
        let appended = store.append(records).map_err(PublishError::Store)?;
        drop(store);
        self.published.notify_one();
        Ok(appended)
    }

    /// Records after the stored progress. The same ones until `finish`.
    pub fn read(&self, limit: usize) -> Result<Vec<(i64, Raw)>, Error> {
        let store = lock(&self.store);
        store.read_after(store.progress(CONSUMER)?, limit)
    }

    /// Stores the outcomes and moves the progress past them.
    pub fn finish(&self, outcomes: &[(i64, Outcome)]) -> Result<(), Error> {
        lock(&self.store).finish(CONSUMER, outcomes)
    }

    /// Returns after a `publish`, including one before this call.
    pub async fn published(&self) {
        self.published.notified().await;
    }

    #[must_use]
    pub fn space(&self) -> &Arc<Space> {
        &self.space
    }

    #[must_use]
    pub fn metrics(&self) -> &Metrics {
        &self.metrics
    }

    #[must_use]
    pub fn consumer(&self) -> &'static str {
        CONSUMER
    }
}

/// A transaction is rolled back when it is dropped, so a panic in another
/// thread leaves no half-written state behind.
pub fn lock(store: &Mutex<Store>) -> MutexGuard<'_, Store> {
    let started = Instant::now();
    let store = open(store);
    store.metrics().locked(started.elapsed());
    store
}
