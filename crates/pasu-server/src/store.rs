//! The only module that uses SQLite. One process owns the file.

use std::fs::{File, OpenOptions, TryLockError};
use std::path::{Path, PathBuf};

use sqlite::{Connection, OpenFlags, State, Statement};

use crate::detect::Match;
use crate::event::{Event, Millis, Outcome, Raw};

const APPLICATION: i64 = 0x5053_5256;
const BUSY_TIMEOUT_MS: usize = 5_000;

/// Each entry raises the schema by one version. Never change a released one.
const MIGRATIONS: &[&str] = &["
    CREATE TABLE raw(
        seq INTEGER PRIMARY KEY AUTOINCREMENT,
        id TEXT NOT NULL UNIQUE,
        connector TEXT NOT NULL,
        received_at INTEGER NOT NULL,
        body TEXT NOT NULL);
    CREATE TABLE event(
        seq INTEGER PRIMARY KEY REFERENCES raw(seq),
        id TEXT NOT NULL UNIQUE,
        occurred_at INTEGER NOT NULL,
        kind TEXT,
        body TEXT NOT NULL);
    CREATE INDEX event_by_kind ON event(kind, occurred_at);
    CREATE TABLE quarantine(
        seq INTEGER PRIMARY KEY REFERENCES raw(seq),
        reason TEXT NOT NULL);
    CREATE TABLE progress(consumer TEXT PRIMARY KEY, seq INTEGER NOT NULL);
    CREATE TABLE finding(
        number INTEGER PRIMARY KEY AUTOINCREMENT,
        rule TEXT NOT NULL,
        at INTEGER NOT NULL,
        body TEXT NOT NULL);
    CREATE INDEX finding_by_time ON finding(at);
"];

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

/// A stored match. `number` never changes, unlike the id of the match.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub struct Finding {
    pub number: i64,
    #[serde(flatten)]
    pub found: Match,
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

pub struct Store {
    db: Connection,
    path: PathBuf,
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
        Self::open_with(path, MIGRATIONS)
    }

    fn open_with(path: &Path, migrations: &[&str]) -> Result<Self, Error> {
        let lock = private(OpenOptions::new().write(true).create(true).truncate(false))
            .open(beside(path, "lock"))?;
        match lock.try_lock() {
            Ok(()) => {}
            Err(TryLockError::WouldBlock) => return Err(Error::InUse),
            Err(TryLockError::Error(error)) => return Err(error.into()),
        }
        // SQLite gives its journal files the mode of the database.
        private(OpenOptions::new().write(true).create(true).truncate(false)).open(path)?;

        let mut db = Connection::open_with_flags(path, OpenFlags::new().with_read_write())?;
        db.set_busy_timeout(BUSY_TIMEOUT_MS)?;
        let version = check_identity(&db, migrations.len())?;
        db.execute("PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; PRAGMA foreign_keys=ON;")?;
        let store = Self {
            db,
            path: path.to_path_buf(),
            _lock: lock,
        };
        store.migrate(version, migrations)?;
        Ok(store)
    }

    fn migrate(&self, version: usize, migrations: &[&str]) -> Result<(), Error> {
        if version == migrations.len() {
            return Ok(());
        }
        if version > 0 {
            self.backup(&beside(&self.path, &format!("schema-{version}.backup")))?;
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

    /// Writes a consistent copy while the store is in use, then checks it.
    /// An existing file is never overwritten.
    pub fn backup(&self, to: &Path) -> Result<(), Error> {
        private(OpenOptions::new().write(true).create_new(true)).open(to)?;
        let mut statement = self.db.prepare("VACUUM INTO ?")?;
        statement.bind((1, to.to_string_lossy().as_ref()))?;
        while statement.next()? != State::Done {}
        verify(to)
    }

    /// Stores records before they are acknowledged, all or none.
    pub fn append(&mut self, records: &[Raw]) -> Result<Appended, Error> {
        let tx = Transaction::begin(&self.db)?;
        let mut insert = self.db.prepare(
            "INSERT INTO raw(id,connector,received_at,body) VALUES(?,?,?,?)
             ON CONFLICT(id) DO NOTHING",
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
        for (seq, outcome) in outcomes {
            match outcome {
                Outcome::Event(found) => {
                    event.reset()?;
                    event.bind((1, *seq))?;
                    event.bind((2, found.id.as_str()))?;
                    event.bind((3, found.occurred_at))?;
                    event.bind((4, found.class.as_ref().map(|class| class.kind.as_str())))?;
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
        drop((event, quarantine));
        let mut progress = self.db.prepare(
            "INSERT INTO progress(consumer,seq) VALUES(?,?)
             ON CONFLICT(consumer) DO UPDATE SET seq=excluded.seq",
        )?;
        progress.bind((1, consumer))?;
        progress.bind((2, last))?;
        progress.next()?;
        drop(progress);
        tx.commit()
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

    /// Events after `seq`, for a client that pages through them.
    pub fn events(&self, after: i64, limit: usize) -> Result<Vec<(i64, Event)>, Error> {
        let mut rows = self
            .db
            .prepare("SELECT seq,body FROM event WHERE seq>? ORDER BY seq LIMIT ?")?;
        rows.bind((1, after))?;
        rows.bind((2, count(limit)))?;
        let mut events = Vec::new();
        while rows.next()? == State::Row {
            events.push((
                rows.read(0)?,
                serde_json::from_str(&rows.read::<String, _>(1)?)?,
            ));
        }
        Ok(events)
    }

    pub fn quarantined(&self, after: i64, limit: usize) -> Result<Vec<Quarantined>, Error> {
        let mut rows = self.db.prepare(
            "SELECT seq,connector,received_at,reason FROM quarantine JOIN raw USING(seq)
             WHERE seq>? ORDER BY seq LIMIT ?",
        )?;
        rows.bind((1, after))?;
        rows.bind((2, count(limit)))?;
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

    /// Findings at or after `since`, to compare a new evaluation with.
    pub fn findings_since(&self, since: Millis) -> Result<Vec<Finding>, Error> {
        self.findings("at>=? ORDER BY number", since, i64::MAX)
    }

    pub fn findings_after(&self, number: i64, limit: usize) -> Result<Vec<Finding>, Error> {
        self.findings("number>? ORDER BY number", number, count(limit))
    }

    fn findings(&self, which: &str, value: i64, limit: i64) -> Result<Vec<Finding>, Error> {
        let mut rows = self.db.prepare(format!(
            "SELECT number,body FROM finding WHERE {which} LIMIT ?"
        ))?;
        rows.bind((1, value))?;
        rows.bind((2, limit))?;
        let mut findings = Vec::new();
        while rows.next()? == State::Row {
            findings.push(Finding {
                number: rows.read(0)?,
                found: serde_json::from_str(&rows.read::<String, _>(1)?)?,
            });
        }
        Ok(findings)
    }

    /// Adds findings and replaces the content of continued ones, all or none.
    pub fn save_findings(&mut self, new: &[Match], changed: &[Finding]) -> Result<(), Error> {
        if new.is_empty() && changed.is_empty() {
            return Ok(());
        }
        let tx = Transaction::begin(&self.db)?;
        let mut insert = self
            .db
            .prepare("INSERT INTO finding(rule,at,body) VALUES(?,?,?)")?;
        for found in new {
            insert.reset()?;
            insert.bind((1, found.rule.as_str()))?;
            insert.bind((2, found.at))?;
            insert.bind((3, serde_json::to_string(found)?.as_str()))?;
            insert.next()?;
        }
        let mut update = self
            .db
            .prepare("UPDATE finding SET at=?,body=? WHERE number=?")?;
        for finding in changed {
            update.reset()?;
            update.bind((1, finding.found.at))?;
            update.bind((2, serde_json::to_string(&finding.found)?.as_str()))?;
            update.bind((3, finding.number))?;
            update.next()?;
        }
        drop((insert, update));
        tx.commit()
    }

    /// Records that `consumer` has not finished.
    pub fn pending(&self, consumer: &str) -> Result<i64, Error> {
        let last = integer(&self.db, "SELECT coalesce(max(seq),0) FROM raw")?;
        Ok(last - self.progress(consumer)?)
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
            findings: count("SELECT count(*) FROM finding")?,
            pending: self.pending(consumer)?,
            oldest_pending,
        })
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

/// Puts a checked copy of a backup where no database exists.
pub fn restore(from: &Path, to: &Path) -> Result<(), Error> {
    verify(from)?;
    let mut target = private(OpenOptions::new().write(true).create_new(true)).open(to)?;
    std::io::copy(&mut File::open(from)?, &mut target)?;
    target.sync_all()?;
    verify(to)
}

/// Checks that a file is a complete store this version can read.
pub fn verify(path: &Path) -> Result<(), Error> {
    let db = Connection::open_with_flags(path, OpenFlags::new().with_read_only())?;
    if check_identity(&db, usize::MAX)? == 0 {
        return Err(Error::NotAStore);
    }
    let mut check = db.prepare("PRAGMA integrity_check(1)")?;
    check.next()?;
    let answer: String = check.read(0)?;
    if answer != "ok" {
        return Err(Error::Damaged(answer));
    }
    Ok(())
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

fn decode(rows: &mut Statement<'_>) -> Result<Vec<Event>, Error> {
    let mut events = Vec::new();
    while rows.next()? == State::Row {
        events.push(serde_json::from_str(&rows.read::<String, _>(0)?)?);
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

    const NEXT: &[&str] = &[MIGRATIONS[0], "ALTER TABLE raw ADD COLUMN note TEXT"];

    fn raw(id: &str) -> Raw {
        Raw {
            id: id.into(),
            connector: "c".into(),
            received_at: 1,
            body: id.into(),
        }
    }

    #[test]
    fn an_upgrade_keeps_the_records_and_a_backup_of_the_old_schema() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("db");
        Store::open(&path).unwrap().append(&[raw("a")]).unwrap();

        let store = Store::open_with(&path, NEXT).unwrap();
        assert_eq!(store.read_after(0, 9).unwrap().len(), 1);
        drop(store);

        let backup = dir.path().join("db.schema-1.backup");
        assert!(matches!(Store::open(&path), Err(Error::TooNew(2))));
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
    fn a_failed_upgrade_leaves_the_old_schema() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("db");
        Store::open(&path).unwrap().append(&[raw("a")]).unwrap();
        let broken = &[MIGRATIONS[0], "CREATE TABLE extra(x); not sql"];
        assert!(Store::open_with(&path, broken).is_err());
        assert_eq!(
            Store::open(&path).unwrap().read_after(0, 9).unwrap().len(),
            1
        );
    }
}
