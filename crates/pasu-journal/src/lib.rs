//! Bounded event replay for a single local consumer. Run on a separate worker.
//! All I/O failures are returned to the host for explicit coverage reporting.
#![forbid(unsafe_code)]

mod import;
mod storage;
mod worker;
pub use import::{Imported, LegacyDecision};
use pasu_events::Event;
use sqlite::{Connection, OpenFlags, State};
use std::path::Path;
use storage::{insert, integer, lookup, text, Transaction};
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

pub struct Page {
    /// Unacknowledged records evicted by retention since the durable cursor.
    pub missing: i64,
    pub records: Vec<(i64, Record)>,
}

pub struct Journal {
    db: Connection,
    limit: u32,
}

fn trim(db: &Connection, limit: u32) -> Result<(), Error> {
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
        let record = if source.starts_with(import::PREFIX) {
            Record::Legacy(LegacyDecision::decode(&body, &source, &id)?)
        } else {
            let event = Event::decode(&body).map_err(Error::InvalidEvent)?;
            if event.source != source || event.id != id {
                return Err(Error::Encoding);
            }
            Record::from(event)
        };
        records.push((q.read::<i64, _>(0)?, record));
    }
    Ok(records)
}

/// Reads a journal that someone else writes and consumes.
///
/// The file is opened read-only and is never created, trimmed or migrated.
/// Pages are addressed by sequence number, so the consumer's cursor is
/// neither read nor moved.
pub struct Reader {
    db: Connection,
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
        if integer(&db, "PRAGMA user_version")? != 1
            || integer(&db, "PRAGMA application_id")? != 1347638602
        {
            return Err(Error::Schema);
        }
        Ok(Self { db })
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
                    PRAGMA application_id=1347638602;
                    PRAGMA user_version=1;",
                )?;
            }
            1 => {
                let app = integer(&db, "PRAGMA application_id")?;
                if app != 1347638602 {
                    return Err(Error::Schema);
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
