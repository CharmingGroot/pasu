//! Turns a request of a source into stored raw records.

use std::sync::Arc;

use sha2::{Digest, Sha256};

use crate::bus::{Bus, PublishError};
use crate::event::{Millis, Raw};
use crate::metrics::Count;
use crate::normalize::Connector;
use crate::store::Appended;
use crate::token::Token;
use crate::webhook::Endpoint;

const MAX_SOURCE_ID: usize = 200;

/// A connector with the token its sender uses.
#[derive(Clone)]
pub struct Source {
    pub connector: Arc<Connector>,
    pub token: Token,
    /// How long nothing may arrive before the connector is reported as silent.
    pub silent_after: Option<Millis>,
    /// Where to send what it can be asked to do.
    pub actions: Option<Actions>,
    /// Added while the server ran, and not by the configuration file.
    pub added: bool,
}

/// Where the steps of playbooks go that a connector carries out.
#[derive(Clone)]
pub struct Actions {
    pub endpoint: Endpoint,
    /// How long a step is sent again before it has failed.
    pub retry_for: Millis,
}

impl Source {
    /// Whether nothing arrived for longer than the configuration allows, or
    /// since the start of the server if that is later.
    #[must_use]
    pub fn is_silent(&self, last: Option<Millis>, started_at: Millis, now: Millis) -> bool {
        let quiet = now.saturating_sub(last.unwrap_or(started_at).max(started_at));
        self.silent_after.is_some_and(|limit| quiet > limit)
    }
}

#[derive(Debug)]
pub enum Refusal {
    /// The body cannot be divided into records. Sending it again is no use.
    Unreadable(String),
    Publish(PublishError),
}

/// Stores the records of one request. They are stored when this returns `Ok`.
pub fn accept(
    connector: &Connector,
    bus: &Bus,
    body: &[u8],
    received_at: Millis,
) -> Result<Appended, Refusal> {
    let records = connector.records(body).map_err(Refusal::Unreadable)?;
    let records = records.into_iter().enumerate();
    store(connector, bus, body, records, received_at).map_err(Refusal::Publish)
}

/// Stores the records that `body` was divided into, with their positions.
pub fn store(
    connector: &Connector,
    bus: &Bus,
    body: &[u8],
    records: impl IntoIterator<Item = (usize, String)>,
    received_at: Millis,
) -> Result<Appended, PublishError> {
    let request = hex(&Sha256::digest(body));
    let raws: Vec<_> = records
        .into_iter()
        .map(|(position, record)| Raw {
            id: record_id(connector, &record, &request, position, received_at),
            connector: connector.name().to_owned(),
            received_at,
            body: record,
        })
        .collect();
    let result = bus.publish(&raws);
    let metrics = bus.metrics();
    match &result {
        Ok(appended) => metrics.add(
            connector.name(),
            &[
                (Count::Accepted, 1),
                (Count::Stored, appended.stored),
                (Count::Duplicate, appended.duplicates),
                (Count::Conflict, appended.conflicts),
            ],
        ),
        Err(PublishError::Full) => metrics.one(connector.name(), Count::Full),
        Err(PublishError::NoRoom) => metrics.one(connector.name(), Count::NoRoom),
        Err(PublishError::Store(_)) => metrics.one(connector.name(), Count::NotStored),
    }
    result
}

/// Without an id of the source, the content of the request and the position
/// identify a record. Equal lines of one request stay apart, and a request
/// that is sent again adds nothing.
///
/// What a source says of an asset counts again each time: that it is the same
/// as before tells that the asset is still there.
fn record_id(
    connector: &Connector,
    record: &str,
    request: &str,
    position: usize,
    received_at: Millis,
) -> String {
    let name = connector.name();
    if connector.assets().is_some() {
        return format!("{name}:asset:{received_at}:{request}:{position}");
    }
    match connector.source_id(record) {
        Some(id) if id.len() <= MAX_SOURCE_ID => format!("{name}:id:{id}"),
        Some(id) => format!("{name}:hash:{}", hex(&Sha256::digest(id))),
        None => format!("{name}:request:{request}:{position}"),
    }
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}
