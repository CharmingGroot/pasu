//! Copies of the database, and a database that was one.

use std::ffi::OsString;
use std::fs::{File, OpenOptions};
use std::path::{Path, PathBuf};

use serde::Serialize;
use sqlite::{Connection, OpenFlags, State};

use super::retention::{size, Size};
use super::{
    beside, check_identity, integer, lock_file, private, Error, Store, Transaction,
    BUSY_TIMEOUT_MS, MIGRATIONS,
};
use crate::event::Millis;
use crate::incident::{self, Actor};
use crate::run::RunState;
use crate::stamp;

/// A copy has a row without `restored_at`. So a server that opens it knows that
/// its records end there.
pub(super) const TABLES: &str = "
    CREATE TABLE restoration(
        backup_at INTEGER NOT NULL,
        restored_at INTEGER);
";

/// What SQLite puts beside a database.
const COMPANIONS: [&str; 3] = ["-wal", "-shm", "-journal"];

/// The time that a restored database knows nothing of.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct Restoration {
    pub backup_at: Millis,
    pub restored_at: Millis,
}

/// Reads a database that a server may be using.
pub struct Reader(Connection);

impl Reader {
    pub fn open(path: &Path) -> Result<Self, Error> {
        let mut db = Connection::open_with_flags(path, OpenFlags::new().with_read_only())?;
        db.set_busy_timeout(BUSY_TIMEOUT_MS)?;
        if check_identity(&db, MIGRATIONS.len())? == 0 {
            return Err(Error::NotAStore);
        }
        Ok(Self(db))
    }

    pub fn size(&self) -> Result<Size, Error> {
        size(&self.0)
    }

    /// Writes a checked copy of what is stored now. Others can write meanwhile.
    /// The file gets its name when it is complete, and no other file is
    /// overwritten.
    pub fn copy(&self, to: &Path, now: Millis) -> Result<(), Error> {
        if to.try_exists()? {
            return Err(std::io::Error::from(std::io::ErrorKind::AlreadyExists).into());
        }
        let partial = beside(to, "partial");
        let done = self.write(&partial, now).and_then(|()| {
            std::fs::rename(&partial, to)?;
            sync_directory(to)
        });
        if done.is_err() {
            remove(&partial)?;
        }
        done
    }

    fn write(&self, to: &Path, now: Millis) -> Result<(), Error> {
        vacuum(&self.0, to)?;
        let copy = Connection::open_with_flags(to, OpenFlags::new().with_read_write())?;
        // An older schema has no place for it.
        let has_place = "SELECT count(*) FROM sqlite_master WHERE name='restoration'";
        if integer(&copy, has_place)? > 0 {
            copy.execute(format!("INSERT INTO restoration(backup_at) VALUES({now})"))?;
        }
        check(&copy)?;
        drop(copy);
        File::open(to)?.sync_all()?;
        Ok(())
    }
}

/// What [`restore`] did.
#[derive(Debug, PartialEq, Eq)]
pub struct Restored {
    /// The records end here.
    pub backup_at: Millis,
    pub bytes: u64,
    /// Where the database is that was there before.
    pub replaced: Option<PathBuf>,
}

/// Puts a backup where a stopped server has its database. What is there stays
/// beside it under another name.
pub fn restore(from: &Path, to: &Path, now: Millis) -> Result<Restored, Error> {
    let _lock = lock_file(to)?;
    let new = beside(to, "restoring");
    remove(&new)?;
    let done = prepare(from, &new, now).and_then(|(backup_at, bytes)| {
        let replaced = set_aside(to, now)?;
        std::fs::rename(&new, to)?;
        sync_directory(to)?;
        Ok(Restored {
            backup_at,
            bytes,
            replaced,
        })
    });
    if done.is_err() {
        remove(&new)?;
    }
    let _ = std::fs::remove_file(beside(&new, "lock"));
    done
}

/// Makes a database of this version from a backup.
fn prepare(from: &Path, new: &Path, now: Millis) -> Result<(Millis, u64), Error> {
    let backup = Reader::open(from)?;
    check(&backup.0)?;
    vacuum(&backup.0, new)?;
    // The old schema is in the backup already.
    let store = Store::open_with(new, MIGRATIONS, false)?;
    store.db.execute(format!(
        "INSERT INTO restoration(backup_at)
             SELECT min({now},coalesce((SELECT max(last_at) FROM reception),{now}))
             WHERE NOT EXISTS(SELECT 1 FROM restoration WHERE restored_at IS NULL)"
    ))?;
    let backup_at = integer(
        &store.db,
        "SELECT max(backup_at) FROM restoration WHERE restored_at IS NULL",
    )?;
    let bytes = store.size()?.bytes;
    check(&store.db)?;
    drop(store);
    File::open(new)?.sync_all()?;
    Ok((backup_at, bytes))
}

/// The journal goes with its database: it can have the last records, and it
/// would change the new one.
fn set_aside(path: &Path, now: Millis) -> Result<Option<PathBuf>, Error> {
    let other = beside(path, &format!("{}.replaced", stamp::short(now)));
    let mut is_there = false;
    for end in [""].iter().chain(&COMPANIONS) {
        let (old, new) = (with(path, end), with(&other, end));
        if !old.try_exists()? {
            continue;
        }
        if new.try_exists()? {
            return Err(std::io::Error::from(std::io::ErrorKind::AlreadyExists).into());
        }
        std::fs::rename(old, new)?;
        is_there = true;
    }
    Ok(is_there.then_some(other))
}

fn with(path: &Path, end: &str) -> PathBuf {
    let mut name: OsString = path.into();
    name.push(end);
    name.into()
}

/// Removes an unfinished copy.
pub(crate) fn remove(path: &Path) -> Result<(), Error> {
    for end in [""].iter().chain(&COMPANIONS) {
        match std::fs::remove_file(with(path, end)) {
            Err(error) if error.kind() != std::io::ErrorKind::NotFound => return Err(error.into()),
            _ => {}
        }
    }
    Ok(())
}

/// The new name is on the disk, too.
fn sync_directory(of: &Path) -> Result<(), Error> {
    #[cfg(unix)]
    {
        let parent = of.parent().filter(|one| !one.as_os_str().is_empty());
        File::open(parent.unwrap_or(Path::new(".")))?.sync_all()?;
    }
    #[cfg(not(unix))]
    let _ = of;
    Ok(())
}

fn vacuum(db: &Connection, to: &Path) -> Result<(), Error> {
    private(OpenOptions::new().write(true).create_new(true)).open(to)?;
    let mut statement = db.prepare("VACUUM INTO ?")?;
    statement.bind((1, to.to_string_lossy().as_ref()))?;
    while statement.next()? != State::Done {}
    Ok(())
}

/// Checks that a file is a complete store this version can read.
pub fn verify(path: &Path) -> Result<(), Error> {
    check(&Reader::open(path)?.0)
}

fn check(db: &Connection) -> Result<(), Error> {
    let mut check = db.prepare("PRAGMA integrity_check(1)")?;
    check.next()?;
    let answer: String = check.read(0)?;
    if answer != "ok" {
        return Err(Error::Damaged(answer));
    }
    Ok(())
}

impl Store {
    /// Called once at the start, before any work. When the database is a copy,
    /// nothing of what was under way then goes on: nobody knows what happened
    /// after it. Who was signed in then has to sign in again.
    pub fn settle_restored(&mut self, now: Millis) -> Result<Option<Restoration>, Error> {
        let tx = Transaction::begin(&self.db)?;
        let mut row = self
            .db
            .prepare("SELECT max(backup_at) FROM restoration WHERE restored_at IS NULL")?;
        row.next()?;
        let Some(backup_at) = row.read::<Option<Millis>, _>(0)? else {
            return Ok(None);
        };
        drop(row);
        self.interrupt(now)?;
        let mut rows = self.db.prepare(
            "SELECT number,incident,undoes IS NULL FROM run WHERE state IN ('running','watching')",
        )?;
        let mut active: Vec<(i64, i64, bool)> = Vec::new();
        while rows.next()? == State::Row {
            active.push((rows.read(0)?, rows.read(1)?, rows.read::<i64, _>(2)? != 0));
        }
        drop(rows);
        for (run, incident, leads) in active {
            self.end(run, RunState::Stopped, now)?;
            if leads {
                let by = Actor::Restore.into();
                self.put(incident, incident::State::Waiting, None, &by, now)?;
            }
        }
        // They are noted again as new ones, which leave the incidents of before.
        self.db.execute(format!(
            "DELETE FROM automatic_playbook;
             DELETE FROM session;
             UPDATE restoration SET restored_at={now} WHERE restored_at IS NULL"
        ))?;
        tx.commit()?;
        Ok(Some(Restoration {
            backup_at,
            restored_at: now,
        }))
    }

    /// The newest first.
    pub fn restorations(&self) -> Result<Vec<Restoration>, Error> {
        let mut rows = self.db.prepare(
            "SELECT backup_at,restored_at FROM restoration
             WHERE restored_at IS NOT NULL ORDER BY restored_at DESC LIMIT 20",
        )?;
        let mut all = Vec::new();
        while rows.next()? == State::Row {
            all.push(Restoration {
                backup_at: rows.read(0)?,
                restored_at: rows.read(1)?,
            });
        }
        Ok(all)
    }
}
