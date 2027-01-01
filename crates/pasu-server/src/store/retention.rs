//! Removes old records, and counts what was removed or not taken.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use sqlite::{Connection, State};

use super::{count, integer, Error, Store, Transaction};
use crate::event::Millis;

/// `loss` has the number of records by day, connector and cause.
pub(super) const TABLES: &str = "
    CREATE INDEX finding_event_by_event ON finding_event(event);
    CREATE TABLE loss(
        at INTEGER NOT NULL,
        connector TEXT NOT NULL,
        cause TEXT NOT NULL,
        records INTEGER NOT NULL,
        PRIMARY KEY(at,connector,cause)) WITHOUT ROWID;
";

const DAY: Millis = 24 * 60 * 60 * 1000;

/// Why records are not there.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Cause {
    /// They were older than the configured period.
    Age,
    /// They were removed earlier to make room.
    Space,
    /// They were not taken for lack of room. A sender that tries again is
    /// counted again.
    Refused,
}

impl Cause {
    fn word(self) -> &'static str {
        match self {
            Self::Age => "age",
            Self::Space => "space",
            Self::Refused => "refused",
        }
    }
}

/// Which records to remove: those received before `until`.
#[derive(Clone, Copy, Debug)]
pub struct Old {
    pub until: Millis,
    /// Those received before this time are too old anyway.
    pub aged: Millis,
}

/// What became of one batch.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Swept {
    /// Where the next batch starts.
    pub after: i64,
    pub removed: usize,
    /// No record after this batch can be removed now.
    pub is_last: bool,
}

/// All records of one connector and cause.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Loss {
    pub connector: String,
    pub cause: String,
    pub records: i64,
    /// The start of the last day with some, in UTC.
    pub last_day: Millis,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
pub struct Size {
    pub bytes: u64,
    /// The part that removed records left and new ones will use.
    pub reusable_bytes: u64,
}

impl Store {
    /// Looks at up to `limit` records after number `after`. The events of a
    /// finding or an incident stay, as does everything that was not normalized
    /// and evaluated yet.
    pub fn sweep(
        &mut self,
        after: i64,
        old: Old,
        limit: usize,
        now: Millis,
    ) -> Result<Swept, Error> {
        let tx = Transaction::begin(&self.db)?;
        let done = integer(
            &self.db,
            "SELECT min((SELECT coalesce(max(seq),0) FROM progress),
                 coalesce((SELECT min(seq)-1 FROM event
                     WHERE seq>(SELECT coalesce(max(seq),0) FROM evaluated)),
                     9223372036854775807))",
        )?;
        let mut rows = self.db.prepare(
            "SELECT seq,connector,received_at,
                 EXISTS(SELECT 1 FROM finding_event WHERE event=one.seq)
                 OR EXISTS(SELECT 1 FROM incident_event WHERE event=one.seq)
                 OR EXISTS(SELECT 1 FROM asset_record WHERE asset_record.raw=one.seq)
             FROM raw AS one WHERE seq>? AND seq<=? ORDER BY seq LIMIT ?",
        )?;
        rows.bind((1, after))?;
        rows.bind((2, done))?;
        rows.bind((3, count(limit)))?;
        let mut swept = Swept {
            after,
            ..Swept::default()
        };
        let mut seen = 0;
        let mut gone = Vec::new();
        let mut lost: BTreeMap<(String, Cause), i64> = BTreeMap::new();
        while rows.next()? == State::Row {
            let received: Millis = rows.read(2)?;
            if received >= old.until {
                break;
            }
            seen += 1;
            swept.after = rows.read(0)?;
            if rows.read::<i64, _>(3)? != 0 {
                continue;
            }
            gone.push(swept.after);
            let cause = if received < old.aged {
                Cause::Age
            } else {
                Cause::Space
            };
            *lost.entry((rows.read(1)?, cause)).or_default() += 1;
        }
        drop(rows);
        swept.is_last = seen < limit;
        swept.removed = gone.len();
        for table in ["event", "quarantine", "raw"] {
            let mut delete = self
                .db
                .prepare(format!("DELETE FROM {table} WHERE seq=?"))?;
            for &seq in &gone {
                delete.reset()?;
                delete.bind((1, seq))?;
                delete.next()?;
            }
        }
        for ((connector, cause), records) in lost {
            self.put_loss(&connector, cause, records, now)?;
        }
        if swept.is_last {
            let mut delete = self.db.prepare("DELETE FROM tally WHERE at<?")?;
            delete.bind((1, old.aged))?;
            delete.next()?;
        }
        tx.commit()?;
        Ok(swept)
    }

    /// Counts records of each connector that were not taken.
    pub fn add_refused(
        &mut self,
        refused: &BTreeMap<String, i64>,
        now: Millis,
    ) -> Result<(), Error> {
        if refused.is_empty() {
            return Ok(());
        }
        let tx = Transaction::begin(&self.db)?;
        for (connector, &records) in refused {
            self.put_loss(connector, Cause::Refused, records, now)?;
        }
        tx.commit()
    }

    fn put_loss(
        &self,
        connector: &str,
        cause: Cause,
        records: i64,
        now: Millis,
    ) -> Result<(), Error> {
        let mut insert = self.db.prepare(
            "INSERT INTO loss(at,connector,cause,records) VALUES(?,?,?,?)
             ON CONFLICT DO UPDATE SET records=records+excluded.records",
        )?;
        insert.bind((1, now - now.rem_euclid(DAY)))?;
        insert.bind((2, connector))?;
        insert.bind((3, cause.word()))?;
        insert.bind((4, records))?;
        insert.next()?;
        Ok(())
    }

    pub fn losses(&self) -> Result<Vec<Loss>, Error> {
        let mut rows = self.db.prepare(
            "SELECT connector,cause,sum(records),max(at) FROM loss
             GROUP BY connector,cause ORDER BY connector,cause",
        )?;
        let mut losses = Vec::new();
        while rows.next()? == State::Row {
            losses.push(Loss {
                connector: rows.read(0)?,
                cause: rows.read(1)?,
                records: rows.read(2)?,
                last_day: rows.read(3)?,
            });
        }
        Ok(losses)
    }

    /// The receipt of the oldest record that is still there.
    pub fn oldest_receipt(&self) -> Result<Option<Millis>, Error> {
        let mut row = self
            .db
            .prepare("SELECT received_at FROM raw ORDER BY seq LIMIT 1")?;
        Ok(match row.next()? {
            State::Row => Some(row.read(0)?),
            State::Done => None,
        })
    }

    pub fn size(&self) -> Result<Size, Error> {
        size(&self.db)
    }

    /// Writes the file anew without the room that removed records left. Takes
    /// up to twice the size of the file for that time.
    pub fn compact(&mut self) -> Result<(), Error> {
        self.db.execute("VACUUM")?;
        self.db.execute("PRAGMA wal_checkpoint(TRUNCATE)")?;
        Ok(())
    }
}

pub(super) fn size(db: &Connection) -> Result<Size, Error> {
    let number = |sql| Ok::<_, Error>(u64::try_from(integer(db, sql)?).unwrap_or(0));
    let page = number("PRAGMA page_size")?;
    Ok(Size {
        bytes: number("PRAGMA page_count")?.saturating_mul(page),
        reusable_bytes: number("PRAGMA freelist_count")?.saturating_mul(page),
    })
}
