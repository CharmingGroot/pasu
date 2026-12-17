//! Bounded event replay for a single local consumer. Run on a separate worker.
//! All I/O failures are returned to the host for explicit coverage reporting.
#![forbid(unsafe_code)]

mod anchor;
mod import;
mod storage;
mod worker;
pub use anchor::{Anchor, AnchorError, Anchoring};
pub use import::{audit_verdict, Imported, LegacyDecision};
use pasu_events::Event;
use sqlite::{Connection, OpenFlags, State};
use std::path::Path;
use storage::{blob, genesis, insert, integer, link, lookup, origin, text, Transaction};
pub use worker::{Stats, Submit, Worker};

#[cfg(doctest)]
#[doc = include_str!("../README.md")]
struct ReadmeExamples;

const BUSY_TIMEOUT_MS: usize = 50;
const PAGE_MAX: u32 = 256;

#[derive(Debug)]
pub enum Error {
    Storage(sqlite::Error),
    UnsupportedSqlite,
    InvalidEvent(pasu_events::Error),
    InvalidCursor,
    InvalidLimit,
    Conflict,
    Encoding,
    Schema,
    InvalidLine(u32),
    InvalidBatch,
    Read(std::io::Error),
    Spawn(std::io::Error),
    WorkerStopped,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Storage(error) => write!(f, "storage: {error}"),
            Self::UnsupportedSqlite => f.write_str("the linked SQLite is older than 3.54.0"),
            Self::InvalidEvent(error) => write!(f, "invalid event: {error}"),
            Self::InvalidCursor => f.write_str("the cursor cannot move to that record"),
            Self::InvalidLimit => f.write_str("limit out of range"),
            Self::Conflict => f.write_str("a different record already uses this identity"),
            Self::Encoding => f.write_str("a stored record cannot be decoded"),
            Self::Schema => f.write_str("the file is not a journal this version can read"),
            Self::InvalidLine(line) => write!(f, "line {line} is not a guard decision"),
            Self::InvalidBatch => f.write_str("invalid or reserved batch name"),
            Self::Read(error) => write!(f, "read: {error}"),
            Self::Spawn(error) => write!(f, "cannot start the writer thread: {error}"),
            Self::WorkerStopped => f.write_str("the writer thread stopped"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Storage(error) => Some(error),
            Self::InvalidEvent(error) => Some(error),
            Self::Read(error) | Self::Spawn(error) => Some(error),
            _ => None,
        }
    }
}

impl From<sqlite::Error> for Error {
    fn from(err: sqlite::Error) -> Self {
        Self::Storage(err)
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum Write {
    Stored(i64),
    Duplicate(i64),
}

#[derive(Debug, PartialEq, Eq)]
pub enum Record {
    Observation(Box<Event>),
    Legacy(LegacyDecision),
}

impl From<Event> for Record {
    fn from(value: Event) -> Self {
        Self::Observation(Box::new(value))
    }
}

/// Everything a journal held at one instant. See [`Reader::snapshot`].
pub struct Snapshot {
    /// The chain check over these rows.
    pub chain: Chain,
    /// How the rows relate to the anchor, when one was given.
    pub anchoring: Option<Anchoring>,
    /// Every row that is a record, oldest first.
    pub records: Vec<(i64, Record)>,
    /// Sequence numbers of rows whose content is not a record this version
    /// reads. They are part of the chain check and of nothing else.
    pub rejected: Vec<i64>,
    /// Sequence numbers before the first row: removed by retention.
    pub missing: i64,
}

impl Snapshot {
    /// The rows read, whether or not they are records.
    #[must_use]
    pub fn rows(&self) -> u64 {
        (self.records.len() + self.rejected.len()) as u64
    }
}

pub struct Page {
    /// Unacknowledged records evicted by retention since the durable cursor.
    pub missing: i64,
    pub records: Vec<(i64, Record)>,
}

pub struct Journal {
    db: Connection,
    limit: u32,
}

/// The newest schema. Version 1 has no chain and is upgraded by a writer.
const SCHEMA: i64 = 2;
const APPLICATION: i64 = 1347638602;
const CHAIN_TABLE: &str = "CREATE TABLE chain(singleton INTEGER PRIMARY KEY CHECK(singleton=1),
    store BLOB NOT NULL, origin_seq INTEGER NOT NULL, origin_link BLOB NOT NULL)";

/// Start a chain after the rows already present, which stay outside it.
fn start_chain(db: &Connection) -> Result<(), Error> {
    db.execute(CHAIN_TABLE)?;
    db.execute(
        "INSERT INTO chain VALUES(1, randomblob(16),
            (SELECT coalesce(max(seq),0) FROM events), zeroblob(32))",
    )?;
    let store = origin(db)?.2;
    let mut query = db.prepare("UPDATE chain SET origin_link=?1")?;
    query.bind((1, &genesis(&store)[..]))?;
    query.next()?;
    Ok(())
}

fn trim(db: &Connection, limit: u32) -> Result<(), Error> {
    // The chain restarts at the newest row removed, so what is left still
    // verifies and a row removed any other way does not.
    let mut newest = db.prepare(
        "SELECT seq,link FROM events WHERE seq <= (SELECT max(seq) FROM events) - ?1
        ORDER BY seq DESC LIMIT 1",
    )?;
    newest.bind((1, i64::from(limit)))?;
    if newest.next()? == State::Row {
        let seq: i64 = newest.read(0)?;
        let mut moved = match blob(&newest, 1)? {
            Some(link) => {
                let mut q = db.prepare("UPDATE chain SET origin_seq=?1, origin_link=?2")?;
                q.bind((2, &link[..]))?;
                q
            }
            // A row from before the chain: the start moves, the link stays.
            None => db.prepare("UPDATE chain SET origin_seq=?1")?,
        };
        moved.bind((1, seq))?;
        moved.next()?;
    }
    let mut query =
        db.prepare("DELETE FROM events WHERE seq <= (SELECT max(seq) FROM events) - ?1")?;
    query.bind((1, i64::from(limit)))?;
    query.next()?;
    Ok(())
}

/// The records after sequence `after`, oldest first.
fn rows(db: &Connection, after: i64, count: u32) -> Result<Vec<(i64, Record)>, Error> {
    let mut q =
        db.prepare("SELECT seq,body,source,id FROM events WHERE seq>?1 ORDER BY seq LIMIT ?2")?;
    q.bind(&[after, i64::from(count)][..])?;
    let mut records = Vec::new();
    while q.next()? == State::Row {
        let body = text(&q, 1)?;
        let source = text(&q, 2)?;
        let id = text(&q, 3)?;
        let record = decode(&body, &source, &id)?;
        records.push((q.read::<i64, _>(0)?, record));
    }
    Ok(records)
}

/// One stored row as a record.
fn decode(body: &str, source: &str, id: &str) -> Result<Record, Error> {
    if source.starts_with(import::PREFIX) {
        return Ok(Record::Legacy(LegacyDecision::decode(body, source, id)?));
    }
    let event = Event::decode(body).map_err(Error::InvalidEvent)?;
    if event.source != source || event.id != id {
        return Err(Error::Encoding);
    }
    Ok(Record::from(event))
}

/// Reads a journal that someone else writes and consumes.
///
/// The file is opened read-only and is never created, trimmed or migrated.
/// Pages are addressed by sequence number, so the consumer's cursor is
/// neither read nor moved.
pub struct Reader {
    db: Connection,
    chained: bool,
}

impl Reader {
    /// # Errors
    /// When the file is missing, is not a version 1 journal or cannot be read.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, Error> {
        if sqlite::version() < 3_054_000 {
            return Err(Error::UnsupportedSqlite);
        }
        let mut db = Connection::open_with_flags(path, OpenFlags::new().with_read_only())?;
        db.set_busy_timeout(BUSY_TIMEOUT_MS)?;
        let version = integer(&db, "PRAGMA user_version")?;
        if !(1..=SCHEMA).contains(&version) || integer(&db, "PRAGMA application_id")? != APPLICATION
        {
            return Err(Error::Schema);
        }
        Ok(Self {
            db,
            chained: version >= 2,
        })
    }

    /// Up to `count` records after sequence `after`. `missing` counts the
    /// sequence numbers between `after` and the first record returned, which
    /// were evicted or never read. Pass the last sequence of a page to get
    /// the next one, starting from 0.
    ///
    /// # Errors
    /// For a count outside 1–256, a stored record that no longer validates,
    /// or a storage error.
    pub fn page(&self, after: i64, count: u32) -> Result<Page, Error> {
        if count == 0 || count > PAGE_MAX || after < 0 {
            return Err(Error::InvalidLimit);
        }
        let tx = Transaction::read(&self.db)?;
        let records = rows(&self.db, after, count)?;
        tx.commit()?;
        let missing = records.first().map_or(0, |(seq, _)| seq - after - 1);
        Ok(Page { records, missing })
    }

    /// Check every stored record against the hash chain.
    ///
    /// # Errors
    /// On a storage error. A broken chain is a [`Finding`], not an error.
    pub fn verify(&self) -> Result<Chain, Error> {
        Ok(self.check(None)?.0)
    }

    /// The chain check and every stored record, read in one transaction.
    ///
    /// What [`Snapshot::chain`] says holds for exactly the rows in
    /// [`Snapshot::records`] and [`Snapshot::rejected`]: a row added, removed
    /// or replaced while this runs is in both or in neither. Checking first
    /// and paging afterwards gives no such guarantee.
    ///
    /// A writer cannot commit while the rows are being read. They are
    /// decoded after the transaction ends.
    ///
    /// # Errors
    /// On a storage error, which includes a database another connection
    /// keeps locked. Nothing is returned for a read that did not complete.
    pub fn snapshot(&self, anchor: Option<&Anchor>) -> Result<Snapshot, Error> {
        self.snapshot_between(anchor, &mut || {})
    }

    /// [`Reader::snapshot`] with a point between the chain check and the
    /// read of the rows, for tests that change the file there.
    #[doc(hidden)]
    pub fn snapshot_between(
        &self,
        anchor: Option<&Anchor>,
        between: &mut dyn FnMut(),
    ) -> Result<Snapshot, Error> {
        let tx = Transaction::read(&self.db)?;
        let (chain, anchoring) = self.scan(anchor)?;
        between();
        let mut q = self
            .db
            .prepare("SELECT seq,body,source,id FROM events ORDER BY seq")?;
        let mut raw = Vec::new();
        while q.next()? == State::Row {
            let seq: i64 = q.read(0)?;
            raw.push((seq, text(&q, 1), text(&q, 2), text(&q, 3)));
        }
        drop(q);
        tx.commit()?;

        let missing = raw.first().map_or(0, |(seq, ..)| seq - 1);
        let (mut records, mut rejected) = (Vec::new(), Vec::new());
        for (seq, body, source, id) in raw {
            match (body, source, id) {
                (Ok(body), Ok(source), Ok(id)) => match decode(&body, &source, &id) {
                    Ok(record) => records.push((seq, record)),
                    Err(_) => rejected.push(seq),
                },
                _ => rejected.push(seq),
            }
        }
        Ok(Snapshot {
            chain,
            anchoring,
            records,
            rejected,
            missing,
        })
    }

    /// [`Reader::verify`], and how the store relates to `anchor`. Both are
    /// read from one snapshot, so a record added meanwhile is in neither.
    ///
    /// # Errors
    /// On a storage error.
    pub fn verify_against(&self, anchor: &Anchor) -> Result<(Chain, Anchoring), Error> {
        let (chain, anchoring) = self.check(Some(anchor))?;
        Ok((chain, anchoring.unwrap_or(Anchoring::OtherStore)))
    }

    fn check(&self, anchor: Option<&Anchor>) -> Result<(Chain, Option<Anchoring>), Error> {
        let tx = Transaction::read(&self.db)?;
        let found = self.scan(anchor)?;
        tx.commit()?;
        Ok(found)
    }

    /// The chain check. The caller holds the read transaction.
    fn scan(&self, anchor: Option<&Anchor>) -> Result<(Chain, Option<Anchoring>), Error> {
        if !self.chained {
            let chain = Chain {
                store: String::new(),
                first: 0,
                start_link: String::new(),
                records: 0,
                unchained: 0,
                head: None,
                finding: Finding::NoChain,
            };
            return Ok((chain, anchor.map(|_| Anchoring::OtherStore)));
        }
        let (origin_seq, mut previous, store) = origin(&self.db)?;
        let mut q = self
            .db
            .prepare("SELECT seq,body,link FROM events ORDER BY seq")?;
        let (mut expected, mut records, mut unchained) = (origin_seq + 1, 0, 0);
        let mut finding = Finding::Intact;
        let start_link = previous;
        // The link found at the anchored position, if the chain reaches it.
        let mut anchored = None;
        while q.next()? == State::Row {
            let seq: i64 = q.read(0)?;
            if seq <= origin_seq {
                // Written before the chain started, or kept past a trim.
                unchained += 1;
                continue;
            }
            if seq != expected {
                finding = Finding::Missing {
                    from: expected,
                    to: seq - 1,
                };
                break;
            }
            let body = text(&q, 1);
            let stored = blob(&q, 2);
            match (body, stored) {
                (Ok(body), Ok(Some(stored))) if stored == link(&previous, seq, &body) => {
                    previous = stored;
                    if anchor.is_some_and(|a| a.last_seq == seq) {
                        anchored = Some(stored);
                    }
                }
                _ => {
                    finding = Finding::Altered { seq };
                    break;
                }
            }
            expected += 1;
            records += 1;
        }
        // SQLite keeps the highest sequence number it ever assigned.
        if finding == Finding::Intact {
            let mut q = self
                .db
                .prepare("SELECT seq FROM sqlite_sequence WHERE name='events'")?;
            if q.next()? == State::Row {
                let assigned: i64 = q.read(0)?;
                if assigned >= expected {
                    finding = Finding::Missing {
                        from: expected,
                        to: assigned,
                    };
                }
            }
        }
        let last = expected - 1;
        let store = hex(&store);
        let anchoring = anchor.map(|anchor| {
            let seq = anchor.last_seq;
            if anchor.medium != anchor::MEDIUM_JOURNAL
                || anchor.domain != anchor::DOMAIN_JOURNAL
                || anchor.store != store
            {
                Anchoring::OtherStore
            } else if seq < origin_seq {
                Anchoring::Older {
                    seq,
                    first: origin_seq + 1,
                }
            } else if seq == origin_seq {
                // The anchored record was the newest one retention removed,
                // and its link is kept as the start of the chain.
                if anchor.head == hex(&start_link) {
                    Anchoring::Matches {
                        seq,
                        after: records,
                    }
                } else {
                    Anchoring::Conflict { seq }
                }
            } else if let Some(found) = anchored {
                if anchor.head == hex(&found) {
                    Anchoring::Matches {
                        seq,
                        after: u64::try_from(last - seq).unwrap_or(0),
                    }
                } else {
                    Anchoring::Conflict { seq }
                }
            } else if finding == Finding::Intact {
                Anchoring::Ahead { seq, last }
            } else {
                Anchoring::NotReached { seq }
            }
        });
        let chain = Chain {
            store,
            first: origin_seq + 1,
            start_link: hex(&start_link),
            records,
            unchained,
            head: (finding == Finding::Intact).then(|| hex(&previous)),
            finding,
        };
        Ok((chain, anchoring))
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// What a chain check found first.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Finding {
    /// Every record from [`Chain::first`] on is the record that was written,
    /// in the order it was written, with none removed between them.
    Intact,
    /// The file predates the chain. Nothing can be said.
    NoChain,
    /// The record at this sequence number, or its link, is not what was
    /// written. Two records that were exchanged are reported here.
    Altered { seq: i64 },
    /// These sequence numbers were assigned and their records are gone.
    /// Retention does not cause this: it moves the start of the chain.
    Missing { from: i64, to: i64 },
}

/// The result of [`Reader::verify`].
///
/// An intact chain says the file was not changed in a way the chain covers.
/// It says nothing about whether the records were true when written. Without
/// a head kept outside the file, a rewrite of the whole file and the removal
/// of the newest records together with SQLite's own counter cannot be ruled
/// out: compare [`Chain::head`] with a copy stored elsewhere.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Chain {
    /// Identifies this file, in hex. Random, set when the chain started.
    pub store: String,
    /// The first sequence number the chain covers. Earlier records were
    /// removed by retention or written before the chain.
    pub first: i64,
    /// The link before the record at `first`, in hex.
    pub start_link: String,
    /// Records checked and found intact before the finding.
    pub records: u64,
    /// Records present that the chain does not cover.
    pub unchained: u64,
    /// The link of the newest record, in hex. None unless intact.
    pub head: Option<String>,
    pub finding: Finding,
}

impl Chain {
    /// The anchor for the newest verified record. None unless the chain is
    /// intact: a broken chain is not written down as a reference.
    #[must_use]
    pub fn anchor(&self) -> Option<Anchor> {
        let head = self.head.clone()?;
        let records = i64::try_from(self.records).ok()?;
        Some(Anchor {
            medium: anchor::MEDIUM_JOURNAL.into(),
            domain: anchor::DOMAIN_JOURNAL.into(),
            store: self.store.clone(),
            origin_seq: self.first - 1,
            origin_link: self.start_link.clone(),
            last_seq: self.first - 1 + records,
            head,
            unchained: self.unchained,
        })
    }
}

impl Journal {
    /// Use a dedicated file. The oldest records are trimmed on open and append.
    pub fn open(path: impl AsRef<Path>, limit: u32) -> Result<Self, Error> {
        Self::open_inner(path, limit, true)
    }

    /// Refuse retention changes that would discard existing data during import.
    pub fn open_for_import(path: impl AsRef<Path>, limit: u32) -> Result<Self, Error> {
        Self::open_inner(path, limit, false)
    }

    fn open_inner(path: impl AsRef<Path>, limit: u32, allow_trim: bool) -> Result<Self, Error> {
        if limit == 0 {
            return Err(Error::InvalidLimit);
        }
        // RUSTSEC-2026-0459. Check the linked library before opening any file.
        if sqlite::version() < 3_054_000 {
            return Err(Error::UnsupportedSqlite);
        }
        let flags = OpenFlags::new().with_read_write().with_create().with_uri();
        let mut db = Connection::open_with_flags(path, flags)?;
        db.set_busy_timeout(BUSY_TIMEOUT_MS)?;
        let tx = Transaction::write(&db)?;
        match integer(&db, "PRAGMA user_version")? {
            0 => {
                let tables = integer(&db, "SELECT count(*) FROM sqlite_master WHERE type='table'")?;
                if tables != 0 {
                    return Err(Error::Schema);
                }
                db.execute(
                    "CREATE TABLE events(
                    seq INTEGER PRIMARY KEY AUTOINCREMENT,
                    source TEXT NOT NULL, id TEXT NOT NULL, body TEXT NOT NULL,
                    UNIQUE(source,id));
                    CREATE TABLE progress(singleton INTEGER PRIMARY KEY CHECK(singleton=1),
                        cursor INTEGER NOT NULL CHECK(cursor>=0));
                    INSERT INTO progress VALUES(1,0);
                    PRAGMA application_id=1347638602;",
                )?;
                db.execute("ALTER TABLE events ADD COLUMN link BLOB")?;
                start_chain(&db)?;
                db.execute(format!("PRAGMA user_version={SCHEMA}"))?;
            }
            version @ (1 | SCHEMA) => {
                if integer(&db, "PRAGMA application_id")? != APPLICATION {
                    return Err(Error::Schema);
                }
                if version == 1 {
                    db.execute("ALTER TABLE events ADD COLUMN link BLOB")?;
                    start_chain(&db)?;
                    db.execute(format!("PRAGMA user_version={SCHEMA}"))?;
                }
            }
            _ => return Err(Error::Schema),
        }
        if allow_trim {
            trim(&db, limit)?;
        } else if integer(&db, "SELECT count(*) FROM events")? > i64::from(limit) {
            return Err(Error::InvalidLimit);
        }
        tx.commit()?;
        Ok(Self { db, limit })
    }

    /// Deduplicate only within the retention window. Conflicts never overwrite.
    pub fn append(&mut self, event: &Event) -> Result<Write, Error> {
        if event.source.starts_with(import::PREFIX) {
            return Err(Error::InvalidBatch);
        }
        event.validate().map_err(Error::InvalidEvent)?;
        let body = serde_json::to_string(event).map_err(|_| Error::Encoding)?;
        let tx = Transaction::write(&self.db)?;
        if let Some((seq, previous)) = lookup(&self.db, &event.source, &event.id)? {
            if previous == body {
                return Ok(Write::Duplicate(seq));
            }
            return Err(Error::Conflict);
        }
        insert(&self.db, &event.source, &event.id, &body)?;
        let seq = integer(&self.db, "SELECT last_insert_rowid()")?;
        trim(&self.db, self.limit)?;
        tx.commit()?;
        Ok(Write::Stored(seq))
    }

    pub fn cursor(&self) -> Result<i64, Error> {
        integer(&self.db, "SELECT cursor FROM progress WHERE singleton=1")
    }

    /// Return a consistent page without advancing the cursor. Retry until ack.
    pub fn replay(&mut self, count: u32) -> Result<Page, Error> {
        if count == 0 || count > PAGE_MAX {
            return Err(Error::InvalidLimit);
        }
        let tx = Transaction::read(&self.db)?;
        let cursor = self.cursor()?;
        let records = rows(&self.db, cursor, count)?;
        tx.commit()?;
        let missing = records.first().map_or(0, |(seq, _)| seq - cursor - 1);
        Ok(Page { records, missing })
    }

    /// Acknowledge through a processed sequence after handling any reported gap.
    pub fn ack(&mut self, through: i64) -> Result<(), Error> {
        let mut query = self.db.prepare(
            "UPDATE progress SET cursor=?1 WHERE singleton=1 AND cursor<=?1
            AND EXISTS(SELECT 1 FROM events WHERE seq=?1)",
        )?;
        query.bind((1, through))?;
        query.next()?;
        if self.db.change_count() != 1 {
            return Err(Error::InvalidCursor);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn full_disk_rolls_back_and_preserves_pending_data() {
        let mut journal = Journal::open(":memory:", 100).unwrap();
        const SQLITE_FULL: isize = 13;
        let pages = integer(&journal.db, "PRAGMA page_count").unwrap();
        journal
            .db
            .execute(format!("PRAGMA max_page_count={pages}"))
            .unwrap();
        let mut event = Event::decode(
            r#"{"version":1,"source":"audit","id":"pending","evidence":"ref:1",
          "occurred":{"clock":"unix","ns":1,"precision_ns":1},
          "collected":{"clock":"unix","ns":2,"precision_ns":1},
          "quality":"observed","kind":"decision","verdict":"deny"}"#,
        )
        .unwrap();
        journal.append(&event).unwrap();
        event.evidence = "x".repeat(256);
        let mut committed = 1;
        for id in 1..100 {
            event.id = id.to_string();
            match journal.append(&event) {
                Ok(Write::Stored(_)) => committed += 1,
                Err(Error::Storage(err)) if err.code == Some(SQLITE_FULL) => break,
                result => panic!("unexpected result: {result:?}"),
            }
        }
        assert!(committed < 100);
        assert_eq!(journal.replay(100).unwrap().records.len(), committed);
        assert_eq!(journal.cursor().unwrap(), 0);
    }
}
