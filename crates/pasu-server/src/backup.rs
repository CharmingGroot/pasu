//! Copies the database again and again while the server works, and keeps the
//! last copies.
//!
//! The files say when the last copy was made, so a restart makes none more.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use serde::Serialize;
use serde_json::json;
use tokio::sync::{oneshot, watch};

use crate::event::Millis;
use crate::retain::Disk;
use crate::store::{self, Error, Reader};
use crate::{log, stamp};

const HOUR: Millis = 60 * 60 * 1000;
const TICK: Duration = Duration::from_secs(30);
/// The pause after a copy that failed.
const RETRY: Millis = HOUR;
/// A copy that is this late is one that failed.
const LATE: Millis = HOUR;
const END: &str = ".backup";

/// What to copy, where to, and how often.
#[derive(Clone, Debug)]
pub struct Plan {
    pub database: PathBuf,
    pub directory: PathBuf,
    pub every: Millis,
    pub keep: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Copy {
    pub path: PathBuf,
    pub at: Millis,
    pub bytes: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Reason {
    /// The disk of the copies has too little room.
    Space,
    Failed,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Failure {
    pub at: Millis,
    pub reason: Reason,
    pub error: String,
}

impl Failure {
    fn new(at: Millis, error: impl ToString) -> Self {
        Self {
            at,
            reason: Reason::Failed,
            error: error.to_string(),
        }
    }
}

/// What a client sees of a copy.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct Last {
    pub at: Millis,
    pub bytes: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Status {
    /// Copies that are there.
    pub count: usize,
    pub last: Option<Last>,
    pub next_at: Millis,
    /// Since when a copy is being made.
    pub running_since: Option<Millis>,
    /// Why there is no newer one.
    pub failure: Option<Failure>,
}

/// What others know of the copies. `None` when none are made.
#[derive(Default)]
pub struct Backups(Mutex<Option<Status>>);

impl Backups {
    fn open(&self) -> MutexGuard<'_, Option<Status>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    #[must_use]
    pub fn status(&self) -> Option<Status> {
        self.open().clone()
    }

    /// Why a person has to look after the copies.
    #[must_use]
    pub fn problem(&self, now: Millis) -> Option<Reason> {
        let status = self.status()?;
        let late = now > status.next_at.saturating_add(LATE);
        let failed = status.failure.map(|failure| failure.reason);
        failed.or(late.then_some(Reason::Failed))
    }

    fn change(&self, change: impl FnOnce(&mut Status)) {
        if let Some(status) = &mut *self.open() {
            change(status);
        }
    }
}

impl Plan {
    /// Like `pasu-server.db.20270101T031500Z.backup`.
    fn path(&self, at: Millis) -> PathBuf {
        let name = format!("{}{}{END}", self.start(), stamp::short(at));
        self.directory.join(name)
    }

    fn start(&self) -> String {
        let name = self.database.file_name().unwrap_or_default();
        format!("{}.", name.to_string_lossy())
    }

    fn names(&self, end: &str) -> Result<Vec<(PathBuf, Millis, u64)>, Error> {
        let start = self.start();
        let entries = match std::fs::read_dir(&self.directory) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            entries => entries?,
        };
        let mut names = Vec::new();
        for entry in entries {
            let entry = entry?;
            let name = entry.file_name();
            let at = name
                .to_str()
                .and_then(|name| stamp::parse(name.strip_prefix(&start)?.strip_suffix(end)?));
            if let Some(at) = at {
                names.push((entry.path(), at, entry.metadata()?.len()));
            }
        }
        Ok(names)
    }

    /// The complete copies, newest first. Other files in the directory are
    /// those of somebody else.
    pub fn copies(&self) -> Result<Vec<Copy>, Error> {
        let names = self.names(END)?.into_iter();
        let mut copies: Vec<_> = names
            .map(|(path, at, bytes)| Copy { path, at, bytes })
            .collect();
        copies.sort_by_key(|copy| std::cmp::Reverse(copy.at));
        Ok(copies)
    }

    /// When to make the next copy. One of a later time than now is from a clock
    /// that was wrong, and says nothing.
    #[must_use]
    pub fn due(&self, copies: &[Copy], now: Millis) -> Millis {
        let last = copies.iter().find(|copy| copy.at <= now);
        last.map_or(now, |copy| copy.at.saturating_add(self.every))
    }

    /// What a server that was killed did not finish.
    fn clean(&self) -> Result<(), Error> {
        for (path, ..) in self.names(&format!("{END}.partial"))? {
            store::remove(&path)?;
        }
        Ok(())
    }

    /// Makes one copy, then removes those that are too many. When it fails, all
    /// others stay.
    pub fn make(&self, disk: Option<Disk>, now: Millis) -> Result<(), Failure> {
        self.clean().map_err(|error| Failure::new(now, error))?;
        let make = || {
            let reader = Reader::open(&self.database)?;
            let size = reader.size()?;
            let needed = size.bytes.saturating_sub(size.reusable_bytes);
            if let Some(disk) = disk.filter(|disk| !disk.has_room_for(needed)) {
                return Ok(Some((needed, disk.free)));
            }
            reader.copy(&self.path(now), now)?;
            Ok::<_, Error>(None)
        };
        match make() {
            Ok(None) => {}
            Ok(Some((needed, free))) => {
                return Err(Failure {
                    at: now,
                    reason: Reason::Space,
                    error: format!("a copy needs {needed} bytes, and the disk has {free} left"),
                })
            }
            Err(error) => return Err(Failure::new(now, error)),
        }
        let copies = self.copies().map_err(|error| Failure::new(now, error))?;
        let own = self.path(now);
        let others = copies.iter().filter(|copy| copy.path != own);
        for old in others.skip(self.keep.saturating_sub(1)) {
            std::fs::remove_file(&old.path).map_err(|error| Failure::new(now, error))?;
        }
        Ok(())
    }

    fn prepare(&self) -> Result<(), Error> {
        let mut builder = std::fs::DirBuilder::new();
        #[cfg(unix)]
        std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
        builder.recursive(true).create(&self.directory)?;
        Ok(())
    }

    fn attempt(&self, now: Millis) -> Result<(), Failure> {
        self.prepare().map_err(|error| Failure::new(now, error))?;
        self.make(Disk::of(&self.directory), now)
    }
}

/// Runs until `stop` changes. A copy that is under way then is given up.
pub async fn run(plan: Plan, backups: Arc<Backups>, mut stop: watch::Receiver<bool>) {
    *backups.open() = Some(Status {
        count: 0,
        last: None,
        next_at: log::now(),
        running_since: None,
        failure: None,
    });
    if let Err(error) = plan.clean() {
        log::error(
            "an unfinished backup stays",
            json!({"error": error.to_string()}),
        );
    }
    let mut not_before = 0;
    while !*stop.borrow() {
        let now = log::now();
        let due = look(&plan, &backups, now, not_before);
        if due <= now {
            backups.change(|status| status.running_since = Some(now));
            let started = Instant::now();
            let (done, result) = oneshot::channel();
            let own = plan.clone();
            // Not a task: the end of the server would wait for it.
            std::thread::spawn(move || {
                let _ = done.send(own.attempt(now));
            });
            let result = tokio::select! {
                result = result => result,
                _ = stop.changed() => return,
            };
            let result = result.unwrap_or_else(|_| Err(Failure::new(now, "the copy panicked")));
            not_before = match &result {
                Ok(()) => 0,
                Err(_) => now.saturating_add(RETRY),
            };
            finish(&plan, &backups, result, started.elapsed(), not_before);
            continue;
        }
        tokio::select! {
            () = tokio::time::sleep(TICK) => {}
            _ = stop.changed() => {}
        }
    }
}

/// Returns when the next copy is due, which is not before `not_before`.
fn look(plan: &Plan, backups: &Backups, now: Millis, not_before: Millis) -> Millis {
    // Without an answer, a copy is tried, and says what is wrong.
    let copies = plan.copies().unwrap_or_default();
    let due = plan.due(&copies, now).max(not_before);
    backups.change(|status| {
        status.next_at = due;
        status.count = copies.len();
        status.last = copies.first().map(|copy| Last {
            at: copy.at,
            bytes: copy.bytes,
        });
    });
    due
}

fn finish(
    plan: &Plan,
    backups: &Backups,
    result: Result<(), Failure>,
    took: Duration,
    not_before: Millis,
) {
    look(plan, backups, log::now(), not_before);
    match &result {
        Ok(()) => {
            let bytes = backups.status().and_then(|status| status.last);
            log::info(
                "backup made",
                json!({"bytes": bytes.map(|last| last.bytes), "milliseconds": took.as_millis()}),
            );
        }
        Err(failure) => log::error(
            "no backup made",
            json!({"reason": failure.reason, "error": failure.error}),
        ),
    }
    backups.change(|status| {
        status.running_since = None;
        status.failure = result.err();
    });
}

/// Where the copies are unless the configuration says it.
#[must_use]
pub fn beside(database: &Path) -> PathBuf {
    database.with_file_name("backups")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_copy_that_does_not_come_is_a_problem() {
        let backups = Backups::default();
        assert_eq!(backups.problem(Millis::MAX), None, "none are wanted");
        *backups.open() = Some(Status {
            count: 0,
            last: None,
            next_at: 5 * HOUR,
            running_since: Some(5 * HOUR),
            failure: None,
        });
        assert_eq!(backups.problem(6 * HOUR), None);
        assert_eq!(backups.problem(6 * HOUR + 1), Some(Reason::Failed));
        backups.change(|status| {
            status.failure = Some(Failure {
                at: 5 * HOUR,
                reason: Reason::Space,
                error: String::new(),
            });
        });
        assert_eq!(backups.problem(5 * HOUR), Some(Reason::Space));
    }
}
