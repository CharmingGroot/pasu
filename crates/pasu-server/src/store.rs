//! The only module that uses SQLite. One process owns the file.

mod accounts;
mod alerts;
mod assets;
mod automatic;
mod connectors;
mod copies;
mod incidents;
mod retention;
mod revisions;
mod runs;
mod search;
mod undo;

use std::collections::BTreeMap;
use std::fs::{File, OpenOptions, TryLockError};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use sqlite::{Connection, OpenFlags, State, Statement};

use crate::asset::Called;
use crate::detect::Match;
use crate::event::{Event, Millis, Outcome, Raw, Severity};
use crate::metrics::Metrics;
use crate::search::Search;
use crate::{log, stamp};
pub use automatic::Switch;
pub(crate) use copies::remove;
pub use copies::{restore, verify, Reader, Restoration, Restored};
pub use incidents::{IncidentFilter, IncidentTotal, StateCount, Stepped};
pub use retention::{Cause, Loss, Old, Size, Swept};
pub use revisions::{Origin, Revision};
pub use runs::Handled;

const APPLICATION: i64 = 0x5053_5256;
const BUSY_TIMEOUT_MS: usize = 5_000;
pub const MAX_LISTED_EVENTS: usize = 100;
/// Receipts are counted for periods of this length.
pub const TALLY_PERIOD: Millis = 5 * 60 * 1000;

/// Each entry raises the schema by one version. Never change a released one.
const MIGRATIONS: &[&str] = &[
    "
    CREATE TABLE raw(
        seq INTEGER PRIMARY KEY AUTOINCREMENT,
        id TEXT NOT NULL UNIQUE,
        connector TEXT NOT NULL,
        received_at INTEGER NOT NULL,
        body TEXT NOT NULL);
    CREATE INDEX raw_by_connector ON raw(connector);
    CREATE TABLE event(
        seq INTEGER PRIMARY KEY REFERENCES raw(seq),
        id TEXT NOT NULL UNIQUE,
        occurred_at INTEGER NOT NULL,
        kind TEXT,
        body TEXT NOT NULL);
    CREATE INDEX event_by_kind ON event(kind, occurred_at);
    CREATE INDEX event_by_kind_and_seq ON event(kind);
    CREATE TABLE quarantine(
        seq INTEGER PRIMARY KEY REFERENCES raw(seq),
        reason TEXT NOT NULL);
    CREATE TABLE reception(connector TEXT PRIMARY KEY, last_at INTEGER NOT NULL);
    CREATE TABLE tally(
        at INTEGER NOT NULL,
        connector TEXT NOT NULL,
        kind TEXT NOT NULL,
        events INTEGER NOT NULL,
        quarantined INTEGER NOT NULL,
        PRIMARY KEY(at,connector,kind)) WITHOUT ROWID;
    CREATE TABLE progress(consumer TEXT PRIMARY KEY, seq INTEGER NOT NULL);
    CREATE TABLE finding(
        number INTEGER PRIMARY KEY AUTOINCREMENT,
        rule TEXT NOT NULL,
        rule_version INTEGER NOT NULL,
        kind TEXT NOT NULL,
        entity TEXT NOT NULL,
        first_at INTEGER NOT NULL,
        last_at INTEGER NOT NULL,
        merged_into INTEGER REFERENCES finding(number));
    CREATE INDEX finding_by_time ON finding(last_at);
    CREATE TABLE finding_event(
        finding INTEGER NOT NULL REFERENCES finding(number),
        event INTEGER NOT NULL REFERENCES event(seq),
        PRIMARY KEY(finding,event)) WITHOUT ROWID;
    CREATE TABLE evaluated(
        one INTEGER PRIMARY KEY CHECK(one=1),
        as_of INTEGER NOT NULL,
        seq INTEGER NOT NULL);
",
    incidents::TABLES,
    runs::TABLES,
    incidents::PARTS,
    automatic::TABLES,
    undo::TABLES,
    assets::TABLES,
    revisions::TABLES,
    accounts::TABLES,
    runs::NAMED,
    connectors::TABLES,
    retention::TABLES,
    alerts::TABLES,
    copies::TABLES,
    runs::RETRIES,
];

#[derive(Debug)]
pub enum Error {
    Sqlite(sqlite::Error),
    File(std::io::Error),
    /// Another process has the file open for writing.
    InUse,
    /// The file is no store of this program.
    NotAStore,
    /// The file was written by a newer version of this program.
    TooNew(i64),
    Damaged(String),
    Encoding(String),
    /// A consumer asked to record less progress than is stored.
    Progress,
    /// A period has more events than one evaluation takes.
    TooManyEvents(usize),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Sqlite(error) => write!(f, "SQLite: {error}"),
            Self::File(error) => write!(f, "database file: {error}"),
            Self::InUse => write!(f, "another process uses the database"),
            Self::NotAStore => write!(f, "the file is not a pasu-server database"),
            Self::TooNew(version) => write!(
                f,
                "the database has schema {version}, which needs a newer pasu-server"
            ),
            Self::Damaged(what) => write!(f, "the database is damaged: {what}"),
            Self::Encoding(what) => write!(f, "stored record: {what}"),
            Self::Progress => write!(f, "progress moved backwards"),
            Self::TooManyEvents(limit) => {
                write!(
                    f,
                    "the shortest possible period has more than {limit} events"
                )
            }
        }
    }
}

impl std::error::Error for Error {}

impl From<sqlite::Error> for Error {
    fn from(error: sqlite::Error) -> Self {
        Self::Sqlite(error)
    }
}

impl From<std::io::Error> for Error {
    fn from(error: std::io::Error) -> Self {
        Self::File(error)
    }
}

impl From<serde_json::Error> for Error {
    fn from(error: serde_json::Error) -> Self {
        Self::Encoding(error.to_string())
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize)]
pub struct Appended {
    pub stored: usize,
    /// Records that were stored before, with the same content.
    pub duplicates: usize,
    /// Records whose id was stored before with another content. The first
    /// content is kept.
    pub conflicts: usize,
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub struct Quarantined {
    pub seq: i64,
    pub connector: String,
    pub received_at: Millis,
    pub reason: String,
}

/// What a rule found, with all matches that have events in common. `number`
/// never changes, unlike the id of a match.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub struct Finding {
    pub number: i64,
    pub rule: String,
    pub rule_version: u32,
    pub kind: String,
    pub entity: String,
    pub first_at: Millis,
    pub last_at: Millis,
    /// The finding that this one turned out to be a part of. It has the events.
    pub merged_into: Option<i64>,
    pub event_count: i64,
    /// Ids of the first [`MAX_LISTED_EVENTS`] events.
    pub events: Vec<String>,
}

/// Matches that belong to one finding.
#[derive(Clone, Debug, Default)]
pub struct Change {
    /// `None` for a new finding.
    pub number: Option<i64>,
    /// Findings that become a part of this one.
    pub merged: Vec<i64>,
    pub matches: Vec<Match>,
    /// The time of the last event. The time of a match is an earlier one when
    /// more events follow.
    pub last_at: Millis,
}

/// How far the last evaluation came.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Evaluated {
    pub as_of: Option<Millis>,
    /// The last event that was stored by then.
    pub seq: i64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize)]
pub struct Counts {
    pub received: i64,
    pub events: i64,
    pub unclassified: i64,
    pub quarantined: i64,
    pub findings: i64,
    pub pending: i64,
    /// Receipt of the oldest record that is not normalized yet.
    pub oldest_pending: Option<Millis>,
}

/// Since when the oldest thing waits that a kind of work has to do.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize)]
pub struct Waiting {
    /// The receipt of a record.
    pub normalization: Option<Millis>,
    /// The receipt of the record of an event.
    pub correlation: Option<Millis>,
    /// When a step could have been sent.
    pub playbooks: Option<Millis>,
}

/// A part of a list, by the number that each row got when it was stored.
#[derive(Clone, Copy, Debug)]
pub enum Page {
    /// Rows after a number, oldest first.
    After(i64, usize),
    /// Rows before a number, or the last ones, newest first.
    Before(Option<i64>, usize),
}

impl Page {
    /// The condition and the order for a column, with two values to bind.
    fn sql(self, column: &str) -> String {
        match self {
            Self::After(..) => format!("{column}>?1 ORDER BY {column} LIMIT ?2"),
            Self::Before(..) => format!("{column}<?1 ORDER BY {column} DESC LIMIT ?2"),
        }
    }

    fn bind(self, statement: &mut Statement<'_>) -> Result<(), Error> {
        let (from, limit) = match self {
            Self::After(number, limit) => (number, limit),
            Self::Before(number, limit) => (number.unwrap_or(i64::MAX), limit),
        };
        statement.bind((1, from))?;
        statement.bind((2, count(limit)))?;
        Ok(())
    }
}

/// Which events a list has. Without a value, all of them.
#[derive(Clone, Debug, Default)]
pub struct Filter {
    pub connector: Option<String>,
    /// Empty for events that no classification rule applied to.
    pub kind: Option<String>,
    pub since: Option<Millis>,
    /// Any of these. Goes as far back as a search.
    pub severity: Vec<Severity>,
    /// Goes from the start of the page only so far back.
    pub search: Option<Search>,
    /// Only events about this asset, as far back.
    pub about: Option<Called>,
}

/// Equal parts of a period, to show how a number changed.
#[derive(Clone, Copy, Debug)]
pub struct Bars {
    pub since: Millis,
    pub width: Millis,
    pub count: usize,
}

impl Bars {
    fn empty(self) -> Vec<i64> {
        vec![0; self.count]
    }

    /// The part a time belongs to. A sender can give a time after the period.
    fn index(self, part: i64) -> usize {
        usize::try_from(part).unwrap_or(0).min(self.count - 1)
    }

    /// Adds a number of events to the last flow, or to a new one when their
    /// connector and kind are others. No kind is empty here.
    fn add(
        self,
        flows: &mut Vec<Flow>,
        (connector, kind): (String, String),
        part: i64,
        events: i64,
    ) {
        let kind = (!kind.is_empty()).then_some(kind);
        let known = flows
            .last()
            .is_some_and(|flow| flow.connector == connector && flow.kind == kind);
        if !known {
            flows.push(Flow {
                connector,
                kind,
                events: 0,
                bars: self.empty(),
            });
        }
        if let Some(flow) = flows.last_mut() {
            flow.events += events;
            flow.bars[self.index(part)] += events;
        }
    }
}

/// Events of one connector and kind.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub struct Flow {
    pub connector: String,
    /// `None` for events that no classification rule applied to.
    pub kind: Option<String>,
    pub events: i64,
    /// The same events, by part of the period.
    pub bars: Vec<i64>,
}

/// What was received and found since a time.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Totals {
    pub flows: Vec<Flow>,
    /// Records that could not be read, by connector.
    pub quarantined: BTreeMap<String, i64>,
    /// Findings with an event since then, by rule and part of the period.
    pub findings: BTreeMap<String, Vec<i64>>,
    /// The last receipt of each connector, however long ago.
    pub last_received: BTreeMap<String, Millis>,
    pub incidents: IncidentTotal,
    pub incidents_by_rule: BTreeMap<String, StateCount>,
}

pub struct Store {
    db: Connection,
    metrics: Arc<Metrics>,
    _lock: File,
}

struct Transaction<'a> {
    db: &'a Connection,
    done: bool,
}

impl<'a> Transaction<'a> {
    fn begin(db: &'a Connection) -> Result<Self, Error> {
        db.execute("BEGIN IMMEDIATE")?;
        Ok(Self { db, done: false })
    }

    fn commit(mut self) -> Result<(), Error> {
        self.db.execute("COMMIT")?;
        self.done = true;
        Ok(())
    }
}

impl Drop for Transaction<'_> {
    fn drop(&mut self) {
        if !self.done {
            let _ = self.db.execute("ROLLBACK");
        }
    }
}

impl Store {
    /// Creates the file if there is none. An older schema is copied to a
    /// backup beside the file before it is changed.
    pub fn open(path: &Path) -> Result<Self, Error> {
        Self::open_with(path, MIGRATIONS, true)
    }

    fn open_with(path: &Path, migrations: &[&str], keeps_old: bool) -> Result<Self, Error> {
        let lock = lock_file(path)?;
        // SQLite gives its journal files the mode of the database.
        private(OpenOptions::new().write(true).create(true).truncate(false)).open(path)?;

        let mut db = Connection::open_with_flags(path, OpenFlags::new().with_read_write())?;
        db.set_busy_timeout(BUSY_TIMEOUT_MS)?;
        let version = check_identity(&db, migrations.len())?;
        db.execute("PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; PRAGMA foreign_keys=ON;")?;
        let store = Self {
            db,
            metrics: Arc::default(),
            _lock: lock,
        };
        if keeps_old && version > 0 && version < migrations.len() {
            let now = log::now();
            let name = format!("schema-{version}.{}.backup", stamp::short(now));
            Reader::open(path)?.copy(&beside(path, &name), now)?;
        }
        store.migrate(version, migrations)?;
        Ok(store)
    }

    #[must_use]
    pub fn metrics(&self) -> &Arc<Metrics> {
        &self.metrics
    }

    fn migrate(&self, version: usize, migrations: &[&str]) -> Result<(), Error> {
        if version == migrations.len() {
            return Ok(());
        }
        let tx = Transaction::begin(&self.db)?;
        for step in &migrations[version..] {
            self.db.execute(step)?;
        }
        self.db.execute(format!(
            "PRAGMA application_id={APPLICATION}; PRAGMA user_version={}",
            migrations.len()
        ))?;
        tx.commit()
    }

    /// Stores records before they are acknowledged, all or none.
    pub fn append(&mut self, records: &[Raw]) -> Result<Appended, Error> {
        let tx = Transaction::begin(&self.db)?;
        // A conflict would use up a number, and `pending` counts by them.
        let mut insert = self.db.prepare(
            "INSERT INTO raw(id,connector,received_at,body) SELECT ?1,?2,?3,?4
             WHERE NOT EXISTS(SELECT 1 FROM raw WHERE id=?1)",
        )?;
        let mut same = self.db.prepare("SELECT body=? FROM raw WHERE id=?")?;
        let mut appended = Appended::default();
        for raw in records {
            insert.reset()?;
            insert.bind((1, raw.id.as_str()))?;
            insert.bind((2, raw.connector.as_str()))?;
            insert.bind((3, raw.received_at))?;
            insert.bind((4, raw.body.as_str()))?;
            insert.next()?;
            if self.db.change_count() == 1 {
                appended.stored += 1;
                continue;
            }
            same.reset()?;
            same.bind((1, raw.body.as_str()))?;
            same.bind((2, raw.id.as_str()))?;
            same.next()?;
            if same.read::<i64, _>(0)? == 1 {
                appended.duplicates += 1;
            } else {
                appended.conflicts += 1;
            }
        }
        drop((insert, same));
        let mut reception = self.db.prepare(
            "INSERT INTO reception(connector,last_at) VALUES(?,?)
             ON CONFLICT(connector) DO UPDATE SET last_at=max(last_at,excluded.last_at)",
        )?;
        let mut last: BTreeMap<&str, Millis> = BTreeMap::new();
        for raw in records {
            let at = last.entry(&raw.connector).or_insert(raw.received_at);
            *at = raw.received_at.max(*at);
        }
        for (connector, at) in last {
            reception.reset()?;
            reception.bind((1, connector))?;
            reception.bind((2, at))?;
            reception.next()?;
        }
        drop(reception);
        tx.commit()?;
        Ok(appended)
    }

    /// Up to `limit` records after `seq`, in the order of receipt.
    pub fn read_after(&self, seq: i64, limit: usize) -> Result<Vec<(i64, Raw)>, Error> {
        let mut rows = self.db.prepare(
            "SELECT seq,id,connector,received_at,body FROM raw WHERE seq>? ORDER BY seq LIMIT ?",
        )?;
        rows.bind((1, seq))?;
        rows.bind((2, count(limit)))?;
        let mut records = Vec::new();
        while rows.next()? == State::Row {
            records.push((
                rows.read(0)?,
                Raw {
                    id: rows.read(1)?,
                    connector: rows.read(2)?,
                    received_at: rows.read(3)?,
                    body: rows.read(4)?,
                },
            ));
        }
        Ok(records)
    }

    pub fn progress(&self, consumer: &str) -> Result<i64, Error> {
        let mut row = self
            .db
            .prepare("SELECT seq FROM progress WHERE consumer=?")?;
        row.bind((1, consumer))?;
        Ok(match row.next()? {
            State::Row => row.read(0)?,
            State::Done => 0,
        })
    }

    /// Stores the outcomes of records and the progress of the consumer in one
    /// transaction: a crash repeats all of it or none.
    pub fn finish(&mut self, consumer: &str, outcomes: &[(i64, Outcome)]) -> Result<(), Error> {
        let Some(last) = outcomes.iter().map(|(seq, _)| *seq).max() else {
            return Ok(());
        };
        if last <= self.progress(consumer)? {
            return Err(Error::Progress);
        }
        let tx = Transaction::begin(&self.db)?;
        let mut event = self
            .db
            .prepare("INSERT INTO event(seq,id,occurred_at,kind,body) VALUES(?,?,?,?,?)")?;
        let mut quarantine = self
            .db
            .prepare("INSERT INTO quarantine(seq,reason) VALUES(?,?)")?;
        let mut tally = self.db.prepare(
            "INSERT INTO tally(at,connector,kind,events,quarantined)
             SELECT received_at-received_at%?,connector,?,?,? FROM raw WHERE seq=?
             ON CONFLICT(at,connector,kind) DO UPDATE SET
                 events=events+excluded.events,
                 quarantined=quarantined+excluded.quarantined",
        )?;
        let mut seen = assets::Seen::default();
        let mut regroup = false;
        for (seq, outcome) in outcomes {
            let kind = match outcome {
                Outcome::Event(found) => found.class.as_ref().map(|class| class.kind.as_str()),
                Outcome::Quarantined { .. } => None,
                // Not an event, so it is not counted as one.
                Outcome::Asset(record) => {
                    regroup |= self.put_asset(*seq, record)?;
                    continue;
                }
            };
            let is_event = matches!(outcome, Outcome::Event(_));
            tally.reset()?;
            tally.bind((1, TALLY_PERIOD))?;
            tally.bind((2, kind.unwrap_or_default()))?;
            tally.bind((3, i64::from(is_event)))?;
            tally.bind((4, i64::from(!is_event)))?;
            tally.bind((5, *seq))?;
            tally.next()?;
            match outcome {
                Outcome::Asset(_) => {}
                Outcome::Event(found) => {
                    seen.add(found);
                    event.reset()?;
                    event.bind((1, *seq))?;
                    event.bind((2, found.id.as_str()))?;
                    event.bind((3, found.occurred_at))?;
                    event.bind((4, kind))?;
                    event.bind((5, serde_json::to_string(found)?.as_str()))?;
                    event.next()?;
                }
                Outcome::Quarantined { reason } => {
                    quarantine.reset()?;
                    quarantine.bind((1, *seq))?;
                    quarantine.bind((2, reason.as_str()))?;
                    quarantine.next()?;
                }
            }
        }
        drop((event, quarantine, tally));
        regroup |= self.put_seen(&seen)?;
        if regroup {
            self.regroup()?;
        }
        let mut progress = self.db.prepare(
            "INSERT INTO progress(consumer,seq) VALUES(?,?)
             ON CONFLICT(consumer) DO UPDATE SET seq=excluded.seq",
        )?;
        progress.bind((1, consumer))?;
        progress.bind((2, last))?;
        progress.next()?;
        drop(progress);
        tx.commit()?;
        let events: Vec<(i64, Millis)> = outcomes
            .iter()
            .filter_map(|(seq, outcome)| match outcome {
                Outcome::Event(event) => Some((*seq, event.received_at)),
                Outcome::Asset(_) | Outcome::Quarantined { .. } => None,
            })
            .collect();
        self.metrics.classified(&events, log::now());
        Ok(())
    }

    /// Events of the given kinds that occurred from `since`, oldest first.
    /// Returns `None` instead of a part when there are more than `limit`.
    pub fn window(
        &self,
        kinds: &[String],
        since: Millis,
        limit: usize,
    ) -> Result<Option<Vec<Event>>, Error> {
        let kinds = serde_json::to_string(kinds)?;
        let mut rows = self.db.prepare(
            "SELECT body FROM event WHERE kind IN (SELECT value FROM json_each(?))
             AND occurred_at>=? ORDER BY occurred_at,seq LIMIT ?",
        )?;
        rows.bind((1, kinds.as_str()))?;
        rows.bind((2, since))?;
        rows.bind((3, count(limit.saturating_add(1))))?;
        let events = decode(&mut rows)?;
        Ok((events.len() <= limit).then_some(events))
    }

    /// Events with their numbers, for a client that pages through them.
    pub fn events(&self, page: Page, filter: &Filter) -> Result<Vec<(i64, Event)>, Error> {
        let mut sql = "SELECT event.seq,event.body FROM event".to_owned();
        if filter.connector.is_some() {
            sql += " JOIN raw ON raw.seq=event.seq AND raw.connector=?3";
        }
        sql += " WHERE ";
        match filter.kind.as_deref() {
            None => {}
            Some("") => sql += "event.kind IS NULL AND ",
            Some(_) => sql += "event.kind=?4 AND ",
        }
        if filter.since.is_some() {
            sql += "event.occurred_at>=?5 AND ";
        }
        if !filter.severity.is_empty() {
            sql += search::OF_SEVERITY;
        }
        if let Some(search) = &filter.search {
            sql += &search::event_condition(search);
        }
        if let Some(about) = &filter.about {
            sql += &search::about_condition(about);
        }
        let narrowed = filter.since.is_some() || filter.search.is_some();
        if narrowed || filter.about.is_some() || !filter.severity.is_empty() {
            sql += &format!(
                "event.seq>min(?1,(SELECT max(seq) FROM event)+1)-{}-1 AND ",
                search::REACH
            );
        }
        // Read in the order of the number that both tables have, whichever
        // of them the filter narrows.
        sql += &page.sql(if filter.connector.is_some() {
            "raw.seq"
        } else {
            "event.seq"
        });
        let mut rows = self.db.prepare(sql)?;
        page.bind(&mut rows)?;
        if let Some(connector) = &filter.connector {
            rows.bind((3, connector.as_str()))?;
        }
        if let Some(kind) = filter.kind.as_deref().filter(|kind| !kind.is_empty()) {
            rows.bind((4, kind))?;
        }
        if let Some(since) = filter.since {
            rows.bind((5, since))?;
        }
        search::bind_severity(&mut rows, &filter.severity)?;
        if let Some(search) = &filter.search {
            search::bind(&mut rows, search, false)?;
        }
        if let Some(about) = &filter.about {
            search::bind_about(&mut rows, about)?;
        }
        numbered(&mut rows)
    }

    pub fn quarantined(&self, page: Page) -> Result<Vec<Quarantined>, Error> {
        let mut rows = self.db.prepare(format!(
            "SELECT raw.seq,connector,received_at,reason FROM quarantine JOIN raw USING(seq)
             WHERE {}",
            page.sql("raw.seq")
        ))?;
        page.bind(&mut rows)?;
        let mut records = Vec::new();
        while rows.next()? == State::Row {
            records.push(Quarantined {
                seq: rows.read(0)?,
                connector: rows.read(1)?,
                received_at: rows.read(2)?,
                reason: rows.read(3)?,
            });
        }
        Ok(records)
    }

    pub fn evaluated(&self) -> Result<Evaluated, Error> {
        let mut row = self.db.prepare("SELECT as_of,seq FROM evaluated")?;
        Ok(match row.next()? {
            State::Row => Evaluated {
                as_of: Some(row.read(0)?),
                seq: row.read(1)?,
            },
            State::Done => Evaluated::default(),
        })
    }

    pub fn last_event(&self) -> Result<i64, Error> {
        integer(&self.db, "SELECT coalesce(max(seq),0) FROM event")
    }

    /// The time of the oldest event among those stored after `seq`.
    pub fn oldest_event_after(&self, seq: i64, kinds: &[String]) -> Result<Option<Millis>, Error> {
        let mut row = self.db.prepare(
            "SELECT min(occurred_at) FROM event
             WHERE seq>? AND +kind IN (SELECT value FROM json_each(?))",
        )?;
        row.bind((1, seq))?;
        row.bind((2, serde_json::to_string(kinds)?.as_str()))?;
        row.next()?;
        Ok(row.read(0)?)
    }

    /// Findings with events from `from`, as matches of these events: only they
    /// can be part of a new match.
    pub fn open_findings(&self, from: Millis) -> Result<Vec<(i64, Match)>, Error> {
        let mut rows = self.db.prepare(
            "SELECT number,rule,rule_version,finding.kind,entity,first_at,event.id
             FROM finding JOIN finding_event ON finding=number JOIN event ON seq=event
             WHERE last_at>=?1 AND merged_into IS NULL AND occurred_at>=?1
             ORDER BY number,event.id",
        )?;
        rows.bind((1, from))?;
        let mut findings: Vec<(i64, Match)> = Vec::new();
        while rows.next()? == State::Row {
            let number = rows.read(0)?;
            let event = rows.read(6)?;
            match findings.last_mut() {
                Some((last, found)) if *last == number => found.events.push(event),
                _ => findings.push((
                    number,
                    Match {
                        id: number.to_string(),
                        rule: rows.read(1)?,
                        rule_version: version(&rows, 2)?,
                        kind: rows.read(3)?,
                        entity: rows.read(4)?,
                        at: rows.read(5)?,
                        events: vec![event],
                    },
                )),
            }
        }
        Ok(findings)
    }

    /// The events of a finding, in the order they occurred.
    pub fn finding_events(&self, number: i64, limit: usize) -> Result<Vec<(i64, Event)>, Error> {
        let mut rows = self.db.prepare(
            "SELECT seq,body FROM finding_event JOIN event ON seq=event
             WHERE finding=? ORDER BY occurred_at,seq LIMIT ?",
        )?;
        rows.bind((1, number))?;
        rows.bind((2, count(limit)))?;
        numbered(&mut rows)
    }

    /// Findings, each with its first events.
    pub fn findings(&self, page: Page) -> Result<Vec<Finding>, Error> {
        let mut rows = self.db.prepare(format!(
            "SELECT number,rule,rule_version,kind,entity,first_at,last_at,merged_into,
                 (SELECT count(*) FROM finding_event WHERE finding=number)
             FROM finding WHERE {}",
            page.sql("number")
        ))?;
        page.bind(&mut rows)?;
        let mut events = self.db.prepare(
            "SELECT id FROM finding_event JOIN event ON seq=event
             WHERE finding=? ORDER BY occurred_at,seq LIMIT ?",
        )?;
        let mut findings = Vec::new();
        while rows.next()? == State::Row {
            let number = rows.read(0)?;
            events.reset()?;
            events.bind((1, number))?;
            events.bind((2, count(MAX_LISTED_EVENTS)))?;
            let mut listed = Vec::new();
            while events.next()? == State::Row {
                listed.push(events.read(0)?);
            }
            findings.push(Finding {
                number,
                rule: rows.read(1)?,
                rule_version: version(&rows, 2)?,
                kind: rows.read(3)?,
                entity: rows.read(4)?,
                first_at: rows.read(5)?,
                last_at: rows.read(6)?,
                merged_into: rows.read(7)?,
                event_count: rows.read(8)?,
                events: listed,
            });
        }
        Ok(findings)
    }

    /// Stores the changes of one evaluation and how far it came, all or none.
    pub fn save_findings(
        &mut self,
        changes: &[Change],
        as_of: Millis,
        seq: i64,
        now: Millis,
    ) -> Result<(), Error> {
        let tx = Transaction::begin(&self.db)?;
        for change in changes {
            self.save_finding(change, now)?;
        }
        let mut evaluated = self.db.prepare(
            "INSERT INTO evaluated(one,as_of,seq) VALUES(1,?,?)
             ON CONFLICT(one) DO UPDATE SET as_of=excluded.as_of,seq=excluded.seq",
        )?;
        evaluated.bind((1, as_of))?;
        evaluated.bind((2, seq))?;
        evaluated.next()?;
        drop(evaluated);
        tx.commit()?;
        self.metrics.correlated(seq, log::now());
        Ok(())
    }

    fn save_finding(&self, change: &Change, now: Millis) -> Result<(), Error> {
        let Some(first) = change.matches.iter().min_by_key(|one| one.at) else {
            return Ok(());
        };
        let number = if let Some(number) = change.number {
            let mut update = self.db.prepare(
                "UPDATE finding SET last_at=max(last_at,?),rule_version=? WHERE number=?",
            )?;
            update.bind((1, change.last_at))?;
            update.bind((2, i64::from(first.rule_version)))?;
            update.bind((3, number))?;
            update.next()?;
            number
        } else {
            let mut insert = self.db.prepare(
                "INSERT INTO finding(rule,rule_version,kind,entity,first_at,last_at)
                 VALUES(?,?,?,?,?,?) RETURNING number",
            )?;
            insert.bind((1, first.rule.as_str()))?;
            insert.bind((2, i64::from(first.rule_version)))?;
            insert.bind((3, first.kind.as_str()))?;
            insert.bind((4, first.entity.as_str()))?;
            insert.bind((5, first.at))?;
            insert.bind((6, change.last_at))?;
            insert.next()?;
            let number = insert.read(0)?;
            while insert.next()? != State::Done {}
            number
        };
        for &merged in &change.merged {
            self.db.execute(format!(
                "INSERT OR IGNORE INTO finding_event(finding,event)
                     SELECT {number},event FROM finding_event WHERE finding={merged};
                 DELETE FROM finding_event WHERE finding={merged};
                 UPDATE finding SET merged_into={number}
                     WHERE number={merged} OR merged_into={merged};
                 UPDATE finding SET
                     first_at=min(first_at,(SELECT first_at FROM finding WHERE number={merged})),
                     last_at=max(last_at,(SELECT last_at FROM finding WHERE number={merged}))
                     WHERE number={number}"
            ))?;
            self.merge_filed(merged, number)?;
        }
        let mut insert = self.db.prepare(
            "INSERT OR IGNORE INTO finding_event(finding,event) SELECT ?,seq FROM event WHERE id=?
             RETURNING event",
        )?;
        let mut added = Vec::new();
        for event in change.matches.iter().flat_map(|one| &one.events) {
            insert.reset()?;
            insert.bind((1, number))?;
            insert.bind((2, event.as_str()))?;
            while insert.next()? == State::Row {
                added.push(insert.read(0)?);
            }
        }
        self.file(number, &added, now)
    }

    /// Records that `consumer` has not finished.
    pub fn pending(&self, consumer: &str) -> Result<i64, Error> {
        let last = integer(&self.db, "SELECT coalesce(max(seq),0) FROM raw")?;
        // The last ones may have been removed since.
        Ok((last - self.progress(consumer)?).max(0))
    }

    /// The oldest thing that each kind of work has to do.
    pub fn waiting(&self, consumer: &str, now: Millis) -> Result<Waiting, Error> {
        let first = |sql: &str, bound: i64| -> Result<Option<Millis>, Error> {
            let mut row = self.db.prepare(sql)?;
            row.bind((1, bound))?;
            Ok(match row.next()? {
                State::Row => row.read(0)?,
                State::Done => None,
            })
        };
        Ok(Waiting {
            normalization: first(
                "SELECT received_at FROM raw WHERE seq>? ORDER BY seq LIMIT 1",
                self.progress(consumer)?,
            )?,
            correlation: first(
                "SELECT received_at FROM event JOIN raw USING(seq)
                 WHERE event.seq>? ORDER BY event.seq LIMIT 1",
                self.evaluated()?.seq,
            )?,
            playbooks: self.oldest_step(now)?,
        })
    }

    pub fn counts(&self, consumer: &str) -> Result<Counts, Error> {
        let mut oldest = self
            .db
            .prepare("SELECT received_at FROM raw WHERE seq>? ORDER BY seq LIMIT 1")?;
        oldest.bind((1, self.progress(consumer)?))?;
        let oldest_pending = match oldest.next()? {
            State::Row => Some(oldest.read(0)?),
            State::Done => None,
        };
        let count = |sql: &str| integer(&self.db, sql);
        Ok(Counts {
            received: count("SELECT count(*) FROM raw")?,
            events: count("SELECT count(*) FROM event")?,
            unclassified: count("SELECT count(*) FROM event WHERE kind IS NULL")?,
            quarantined: count("SELECT count(*) FROM quarantine")?,
            findings: count("SELECT count(*) FROM finding WHERE merged_into IS NULL")?,
            pending: self.pending(consumer)?,
            oldest_pending,
        })
    }

    /// Receipts and findings from the start of `bars`. The effort depends on the number of periods, connectors
    /// and kinds, not on the number of events.
    pub fn totals(&self, bars: Bars) -> Result<Totals, Error> {
        let mut totals = Totals::default();
        let mut rows = self.db.prepare(
            "SELECT connector,kind,(at-?1)/?2 AS part,sum(events),sum(quarantined) FROM tally
             WHERE at>=?1 GROUP BY connector,kind,part ORDER BY connector,kind",
        )?;
        rows.bind((1, bars.since))?;
        rows.bind((2, bars.width))?;
        while rows.next()? == State::Row {
            let (connector, kind): (String, String) = (rows.read(0)?, rows.read(1)?);
            let (events, quarantined): (i64, i64) = (rows.read(3)?, rows.read(4)?);
            if quarantined > 0 {
                *totals.quarantined.entry(connector.clone()).or_default() += quarantined;
            }
            if events > 0 {
                bars.add(&mut totals.flows, (connector, kind), rows.read(2)?, events);
            }
        }
        let mut rows = self.db.prepare(
            "SELECT rule,(last_at-?1)/?2 AS part,count(*) FROM finding
             WHERE last_at>=?1 AND merged_into IS NULL GROUP BY rule,part",
        )?;
        rows.bind((1, bars.since))?;
        rows.bind((2, bars.width))?;
        while rows.next()? == State::Row {
            let parts = totals
                .findings
                .entry(rows.read(0)?)
                .or_insert_with(|| bars.empty());
            parts[bars.index(rows.read(1)?)] += rows.read::<i64, _>(2)?;
        }
        totals.last_received = self.receptions()?;
        totals.incidents = self.incident_total(bars)?;
        totals.incidents_by_rule = self.incidents_by_rule(bars.since)?;
        Ok(totals)
    }

    /// Fails when the database cannot be written.
    pub fn check_writable(&self) -> Result<(), Error> {
        let tx = Transaction::begin(&self.db)?;
        self.db
            .execute("INSERT INTO progress(consumer,seq) VALUES('',0)")?;
        drop(tx);
        Ok(())
    }
}

/// One process at a time has a database open for writing.
fn lock_file(path: &Path) -> Result<File, Error> {
    let lock = private(OpenOptions::new().write(true).create(true).truncate(false))
        .open(beside(path, "lock"))?;
    match lock.try_lock() {
        Ok(()) => Ok(lock),
        Err(TryLockError::WouldBlock) => Err(Error::InUse),
        Err(TryLockError::Error(error)) => Err(error.into()),
    }
}

/// The schema version, or 0 for an empty file.
fn check_identity(db: &Connection, newest: usize) -> Result<usize, Error> {
    let version = integer(db, "PRAGMA user_version")?;
    let application = integer(db, "PRAGMA application_id")?;
    if version == 0 && application == 0 {
        let tables = integer(db, "SELECT count(*) FROM sqlite_master")?;
        return if tables == 0 {
            Ok(0)
        } else {
            Err(Error::NotAStore)
        };
    }
    if application != APPLICATION {
        return Err(Error::NotAStore);
    }
    match usize::try_from(version) {
        Ok(known) if known > 0 && known <= newest => Ok(known),
        _ => Err(Error::TooNew(version)),
    }
}

fn integer(db: &Connection, sql: &str) -> Result<i64, Error> {
    let mut row = db.prepare(sql)?;
    row.next()?;
    Ok(row.read(0)?)
}

fn version(row: &Statement<'_>, column: usize) -> Result<u32, Error> {
    let version = row.read::<i64, _>(column)?;
    u32::try_from(version).map_err(|error| Error::Encoding(error.to_string()))
}

fn decode(rows: &mut Statement<'_>) -> Result<Vec<Event>, Error> {
    let mut events = Vec::new();
    while rows.next()? == State::Row {
        events.push(serde_json::from_str(&rows.read::<String, _>(0)?)?);
    }
    Ok(events)
}

/// Rows of a number and an event.
fn numbered(rows: &mut Statement<'_>) -> Result<Vec<(i64, Event)>, Error> {
    let mut events = Vec::new();
    while rows.next()? == State::Row {
        events.push((
            rows.read(0)?,
            serde_json::from_str(&rows.read::<String, _>(1)?)?,
        ));
    }
    Ok(events)
}

fn count(limit: usize) -> i64 {
    i64::try_from(limit).unwrap_or(i64::MAX)
}

fn beside(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(".");
    name.push(suffix);
    name.into()
}

/// Event data is readable by the user of the server only.
fn private(options: &mut OpenOptions) -> &mut OpenOptions {
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(options, 0o600);
    options
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::incident::Actor;

    const NEXT: &[&str] = &[
        MIGRATIONS[0],
        MIGRATIONS[1],
        MIGRATIONS[2],
        MIGRATIONS[3],
        MIGRATIONS[4],
        MIGRATIONS[5],
        MIGRATIONS[6],
        MIGRATIONS[7],
        MIGRATIONS[8],
        MIGRATIONS[9],
        MIGRATIONS[10],
        MIGRATIONS[11],
        MIGRATIONS[12],
        MIGRATIONS[13],
        MIGRATIONS[14],
        "ALTER TABLE raw ADD COLUMN note TEXT",
    ];

    fn raw(id: &str) -> Raw {
        Raw {
            id: id.into(),
            connector: "c".into(),
            received_at: 1,
            body: id.into(),
        }
    }

    #[test]
    fn an_upgrade_counts_what_the_incidents_are_about() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("db");
        let mut store = Store::open_with(&path, &MIGRATIONS[..3], true).unwrap();
        let raws = ["1", "2", "3", "4", "5"].map(raw);
        store.append(&raws).unwrap();
        store
            .db
            .execute(
                r#"INSERT INTO event SELECT seq,id,1,'login',
                       json_object('subject',json_object('user','u','host',NULL,'src_ip','10.0.0.'||seq))
                       FROM raw;
                   UPDATE event SET kind=NULL WHERE seq=5;
                   INSERT INTO incident(entity,severity,state,state_since,first_at,last_at,opened_at)
                       VALUES('user:u','low','waiting',1,1,1,1);
                   INSERT INTO incident_event SELECT 1,seq FROM event"#,
            )
            .unwrap();
        drop(store);

        let one = Store::open(&path).unwrap().incident(1).unwrap().unwrap();
        assert_eq!(one.kinds, [("login".to_owned(), 4)].into());
        assert_eq!(one.targets.len(), 2);
        assert_eq!(
            (one.targets["user"].count, one.targets["src_ip"].count),
            (1, 5)
        );
        assert_eq!(
            one.targets["src_ip"].values,
            ["10.0.0.1", "10.0.0.2", "10.0.0.3"]
        );
    }

    #[test]
    fn an_upgrade_keeps_the_records_and_a_backup_of_the_old_schema() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("db");
        Store::open(&path).unwrap().append(&[raw("a")]).unwrap();

        let store = Store::open_with(&path, NEXT, true).unwrap();
        assert_eq!(store.read_after(0, 9).unwrap().len(), 1);
        drop(store);

        let mut names = std::fs::read_dir(dir.path()).unwrap();
        let is_backup =
            |name: &str| name.starts_with("db.schema-15.") && name.ends_with("Z.backup");
        let backup = names
            .find_map(|entry| {
                let entry = entry.unwrap();
                is_backup(entry.file_name().to_str()?).then(|| entry.path())
            })
            .unwrap();
        assert!(matches!(Store::open(&path), Err(Error::TooNew(16))));
        assert_eq!(
            Store::open(&backup)
                .unwrap()
                .read_after(0, 9)
                .unwrap()
                .len(),
            1
        );
    }

    #[test]
    fn an_older_run_says_what_started_it() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("db");
        let old = Store::open_with(&path, &MIGRATIONS[..9], true).unwrap();
        old.db
            .execute(
                "PRAGMA foreign_keys=OFF;
                 INSERT INTO run(incident,playbook,state,started_at,automatic)
                 VALUES(1,'a','finished',1,0),(1,'b','finished',2,1)",
            )
            .unwrap();
        drop(old);
        let runs = Store::open(&path).unwrap().runs(1, 9).unwrap();
        let actors: Vec<_> = runs.iter().map(|run| run.actor).collect();
        assert_eq!(actors, [Actor::Person, Actor::Playbook]);
    }

    #[test]
    fn old_records_of_an_earlier_version_go_too() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("db");
        let mut old = Store::open_with(&path, &MIGRATIONS[..11], true).unwrap();
        old.append(&["a", "b", "c"].map(raw)).unwrap();
        old.db
            .execute(
                "INSERT INTO event SELECT seq,id,1,'login','{}' FROM raw;
                 INSERT INTO progress VALUES('normalize',3);
                 INSERT INTO evaluated VALUES(1,9,3);
                 INSERT INTO finding(rule,rule_version,kind,entity,first_at,last_at)
                     VALUES('r',1,'k','e',1,1);
                 INSERT INTO finding_event VALUES(1,2)",
            )
            .unwrap();
        drop(old);
        let mut store = Store::open(&path).unwrap();
        let old = Old { until: 5, aged: 5 };
        assert_eq!(store.sweep(0, old, 9, 9).unwrap().removed, 2);
        let left = store.read_after(0, 9).unwrap();
        assert_eq!(left.len(), 1);
        assert_eq!(left[0].1.id, "b");
    }

    #[test]
    fn a_failed_upgrade_leaves_the_old_schema() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("db");
        Store::open(&path).unwrap().append(&[raw("a")]).unwrap();
        let broken = &[
            MIGRATIONS[0],
            MIGRATIONS[1],
            MIGRATIONS[2],
            MIGRATIONS[3],
            MIGRATIONS[4],
            MIGRATIONS[5],
            MIGRATIONS[6],
            MIGRATIONS[7],
            MIGRATIONS[8],
            MIGRATIONS[9],
            MIGRATIONS[10],
            MIGRATIONS[11],
            MIGRATIONS[12],
            MIGRATIONS[13],
            MIGRATIONS[14],
            "CREATE TABLE extra(x); not sql",
        ];
        assert!(Store::open_with(&path, broken, true).is_err());
        assert_eq!(
            Store::open(&path).unwrap().read_after(0, 9).unwrap().len(),
            1
        );
    }
}
