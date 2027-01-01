//! Keeps the database from filling the disk: old records are removed, and when
//! too little room is left no new ones are taken.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use serde::Serialize;
use serde_json::json;
use tokio::sync::watch;

use crate::bus::lock;
use crate::event::Millis;
use crate::health::{Health, Work};
use crate::log;
use crate::setup::Current;
use crate::store::{Error, Old, Size, Store, Swept};

pub const DAY: Millis = 24 * 60 * 60 * 1000;
const TICK: Duration = Duration::from_secs(10);
/// Records of one transaction. Receiving waits for it.
const BATCH: usize = 500;
/// The pause after a batch is this many times as long as the batch.
const PAUSE_FACTOR: u32 = 4;
const SHORTEST_PAUSE: Duration = Duration::from_millis(20);
/// Records of the last day stay, however little room there is: a sender can
/// repeat them, and a rule can still need them.
const ALWAYS_KEPT: Millis = DAY;

const MIB: u64 = 1024 * 1024;
const GIB: u64 = 1024 * MIB;

/// Room at which something happens: a part of the disk, but not more than a
/// number of bytes. A tenth of a large disk is enough for months.
#[derive(Clone, Copy)]
struct Limit {
    percent: u64,
    most: u64,
}

impl Limit {
    fn of(self, total: u64) -> u64 {
        (total / 100).saturating_mul(self.percent).min(self.most)
    }
}

const LOW: Limit = Limit {
    percent: 20,
    most: 10 * GIB,
};
const CLEARING: Limit = Limit {
    percent: 10,
    most: 4 * GIB,
};
const REFUSING: Limit = Limit {
    percent: 5,
    most: GIB,
};
/// Even a write into the reusable part of the file needs some of the disk.
const LEAST_FREE: u64 = 64 * MIB;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Level {
    #[default]
    Enough,
    Low,
    /// Records are removed before their time.
    Clearing,
    /// No new records are taken.
    Refusing,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Disk {
    pub free: u64,
    pub total: u64,
}

impl Disk {
    /// The disk that has `path`, as far as the system tells.
    #[must_use]
    pub fn of(path: &Path) -> Option<Self> {
        #[cfg(unix)]
        {
            let found = rustix::fs::statvfs(path).ok()?;
            Some(Self {
                free: found.f_bavail.saturating_mul(found.f_frsize),
                total: found.f_blocks.saturating_mul(found.f_frsize),
            })
        }
        #[cfg(not(unix))]
        {
            let _ = path;
            None
        }
    }

    /// Whether a file can be added without old records being removed for it.
    #[must_use]
    pub fn has_room_for(self, bytes: u64) -> bool {
        self.free.saturating_sub(bytes) >= CLEARING.of(self.total).max(LEAST_FREE)
    }
}

/// The room there is for records.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
pub struct Room {
    pub level: Level,
    /// Of the disk and of the file. `None` where the system does not tell.
    pub free_bytes: Option<u64>,
    pub disk_bytes: Option<u64>,
    /// Whether to remove records before their time. When other files fill the
    /// disk, that would cost the records and gain little.
    #[serde(skip)]
    clears: bool,
}

impl Room {
    #[must_use]
    pub fn new(disk: Option<Disk>, size: Size) -> Self {
        let Some(disk) = disk else {
            return Self::default();
        };
        let free = disk.free.saturating_add(size.reusable_bytes);
        let used = size.bytes.saturating_sub(size.reusable_bytes);
        let clearing = CLEARING.of(disk.total);
        let clears = free < clearing && used > clearing;
        let level = if free < REFUSING.of(disk.total) || disk.free < LEAST_FREE {
            Level::Refusing
        } else if clears {
            Level::Clearing
        } else if free < LOW.of(disk.total) {
            Level::Low
        } else {
            Level::Enough
        };
        Self {
            level,
            free_bytes: Some(free),
            disk_bytes: Some(disk.total),
            clears,
        }
    }
}

/// What the last look at the disk showed, for those who take records.
#[derive(Default)]
pub struct Space(Mutex<State>);

#[derive(Default)]
struct State {
    room: Room,
    /// Records not taken since the last time they were stored, by connector.
    refused: BTreeMap<String, i64>,
}

impl Space {
    fn with<T>(&self, work: impl FnOnce(&mut State) -> T) -> T {
        work(&mut self.0.lock().unwrap_or_else(PoisonError::into_inner))
    }

    #[must_use]
    pub fn room(&self) -> Room {
        self.with(|state| state.room)
    }

    /// Returns what it was before.
    pub fn set(&self, room: Room) -> Room {
        self.with(|state| std::mem::replace(&mut state.room, room))
    }

    /// Whether records can be taken. Those that cannot are counted.
    pub fn takes<'a>(&self, connectors: impl Iterator<Item = &'a str>) -> bool {
        self.with(|state| {
            if state.room.level != Level::Refusing {
                return true;
            }
            for connector in connectors {
                match state.refused.get_mut(connector) {
                    Some(records) => *records += 1,
                    None => {
                        state.refused.insert(connector.to_owned(), 1);
                    }
                }
            }
            false
        })
    }

    fn store_refused(&self, store: &mut Store, now: Millis) -> Result<(), Error> {
        let refused = self.with(|state| std::mem::take(&mut state.refused));
        let stored = store.add_refused(&refused, now);
        if stored.is_err() {
            self.with(|state| {
                for (connector, records) in refused {
                    *state.refused.entry(connector).or_default() += records;
                }
            });
        }
        stored
    }
}

#[derive(Clone)]
pub struct Retention {
    pub store: Arc<Mutex<Store>>,
    pub space: Arc<Space>,
    /// How long records are kept.
    pub period: Millis,
    /// Everything before it was looked at. What stayed then stays for good.
    after: i64,
    removed: usize,
}

impl Retention {
    #[must_use]
    pub fn new(store: Arc<Mutex<Store>>, space: Arc<Space>, period: Millis) -> Self {
        Self {
            store,
            space,
            period,
            after: 0,
            removed: 0,
        }
    }

    /// Looks at the disk and removes one batch. `reach` is how long before the
    /// last evaluation the rules still read events.
    pub fn step(&mut self, disk: Option<Disk>, reach: Millis, now: Millis) -> Result<Swept, Error> {
        let mut store = lock(&self.store);
        let size = store.size()?;
        let room = Room::new(disk, size);
        let before = self.space.set(room);
        if before.level != room.level {
            log::info(
                "room for records",
                json!({"level": room.level, "before": before.level,
                    "free_bytes": room.free_bytes, "database_bytes": size.bytes}),
            );
        }
        self.space.store_refused(&mut store, now)?;
        let Some(evaluated) = store.evaluated()?.as_of else {
            return Ok(Swept {
                is_last: true,
                ..Swept::default()
            });
        };
        let needed = evaluated.min(now).saturating_sub(reach.max(ALWAYS_KEPT));
        let aged = now.saturating_sub(self.period).min(needed);
        let until = if room.clears { needed } else { aged };
        let swept = store.sweep(self.after, Old { until, aged }, BATCH, now)?;
        drop(store);
        self.after = swept.after;
        self.removed += swept.removed;
        if swept.is_last && self.removed > 0 {
            log::info("old records removed", json!({"records": self.removed}));
            self.removed = 0;
        }
        Ok(swept)
    }
}

/// Runs until `stop` changes. `database` is on the disk to look at.
pub async fn run(
    mut retention: Retention,
    current: Arc<Current>,
    database: PathBuf,
    health: Arc<Health>,
    mut stop: watch::Receiver<bool>,
) {
    while !*stop.borrow() {
        let started = Instant::now();
        let reach = current.get().correlation.reach();
        let (path, mut work) = (database.clone(), retention.clone());
        health.begin(Work::Retention);
        let done = tokio::task::spawn_blocking(move || {
            let swept = work.step(Disk::of(&path), reach, log::now());
            swept.map(|swept| (work, swept))
        })
        .await;
        let result = match done {
            Ok(Ok((work, swept))) => {
                retention = work;
                let pause = if swept.is_last {
                    TICK
                } else {
                    SHORTEST_PAUSE.max(started.elapsed().saturating_mul(PAUSE_FACTOR))
                };
                health.done(Work::Retention, pause);
                Ok(pause)
            }
            Ok(Err(error)) => Err(error.to_string()),
            Err(_) => Err("the step panicked".to_owned()),
        };
        let pause = result.unwrap_or_else(|error| {
            log::error("old records stay", json!({"error": error}));
            health.failed(Work::Retention, error);
            TICK
        });
        tokio::select! {
            () = tokio::time::sleep(pause) => {}
            _ = stop.changed() => {}
        }
    }
    let kept = retention
        .space
        .store_refused(&mut lock(&retention.store), log::now());
    if let Err(error) = kept {
        log::error(
            "refused records not counted",
            json!({"error": error.to_string()}),
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn level(free: u64, total: u64, used: u64, reusable: u64) -> Level {
        let size = Size {
            bytes: used + reusable,
            reusable_bytes: reusable,
        };
        Room::new(Some(Disk { free, total }), size).level
    }

    #[test]
    fn a_small_disk_counts_by_its_parts_and_a_large_one_by_bytes() {
        let small = |free| level(free * GIB / 10, 20 * GIB, 8 * GIB, 0);
        assert_eq!(small(41), Level::Enough);
        assert_eq!(small(39), Level::Low);
        assert_eq!(small(19), Level::Clearing);
        assert_eq!(small(9), Level::Refusing);
        let large = |free| level(free * GIB, 500 * GIB, 100 * GIB, 0);
        assert_eq!(large(11), Level::Enough);
        assert_eq!(large(9), Level::Low);
        assert_eq!(large(3), Level::Clearing);
        assert_eq!(large(0), Level::Refusing);
    }

    #[test]
    fn records_stay_when_other_files_fill_the_disk() {
        assert_eq!(level(3 * GIB, 500 * GIB, GIB, 0), Level::Low);
        assert_eq!(level(GIB / 2, 500 * GIB, GIB, 0), Level::Refusing);
    }

    #[test]
    fn room_in_the_file_is_room() {
        assert_eq!(level(GIB / 2, 500 * GIB, 50 * GIB, 20 * GIB), Level::Enough);
        // The disk is full all the same.
        assert_eq!(level(MIB, 500 * GIB, 50 * GIB, 20 * GIB), Level::Refusing);
    }

    #[test]
    fn nothing_changes_where_the_system_does_not_tell() {
        assert_eq!(Room::new(None, Size::default()), Room::default());
        assert!(Disk::of(Path::new("/")).is_none_or(|disk| disk.total >= disk.free));
    }
}
