//! Every bundle that was in use, with the newest one for each connector.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use sqlite::{State, Statement};

use super::incidents::{text, value};
use super::{count, Error, Store, Transaction};
use crate::event::{Millis, Raw};
use crate::incident::{Actor, By};
use crate::normalize::Files;
use crate::playbook::Automatic;

pub(super) const TABLES: &str = "
    CREATE TABLE bundle_revision(
        number INTEGER PRIMARY KEY AUTOINCREMENT,
        connector TEXT NOT NULL,
        at INTEGER NOT NULL,
        origin TEXT NOT NULL,
        changed TEXT NOT NULL,
        files TEXT NOT NULL);
    CREATE INDEX bundle_revision_by_connector ON bundle_revision(connector,number);
";

/// Where a revision came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Origin {
    /// The directory that the configuration names.
    Files,
    /// A person, over the API.
    Person,
    /// A program, with the API token.
    Program,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Revision {
    /// Counted over all connectors.
    pub number: i64,
    pub at: Millis,
    pub origin: Origin,
    /// The account of the person.
    pub name: Option<String>,
    pub note: Option<String>,
    /// The files that the revision before had not, or not like this.
    pub changed: Vec<String>,
}

const REVISION: &str = "number,at,origin,changed,actor_name,note";

fn revision(row: &Statement<'_>) -> Result<Revision, Error> {
    Ok(Revision {
        number: row.read(0)?,
        at: row.read(1)?,
        origin: value(&row.read::<String, _>(2)?)?,
        changed: serde_json::from_str(&row.read::<String, _>(3)?)?,
        name: row.read(4)?,
        note: row.read(5)?,
    })
}

impl Store {
    /// The revision in use.
    pub fn revision(&self, connector: &str) -> Result<Option<(Revision, Files)>, Error> {
        self.one_revision(connector, i64::MAX, "")
    }

    /// The last revision that came from the directory.
    pub fn revision_of_files(&self, connector: &str) -> Result<Option<(Revision, Files)>, Error> {
        self.one_revision(connector, i64::MAX, "AND origin='files'")
    }

    /// One earlier revision.
    pub fn revision_numbered(
        &self,
        connector: &str,
        number: i64,
    ) -> Result<Option<(Revision, Files)>, Error> {
        let found = self.one_revision(connector, number, "")?;
        Ok(found.filter(|(revision, _)| revision.number == number))
    }

    fn one_revision(
        &self,
        connector: &str,
        last: i64,
        wanted: &str,
    ) -> Result<Option<(Revision, Files)>, Error> {
        let mut row = self.db.prepare(format!(
            "SELECT {REVISION},files FROM bundle_revision
             WHERE connector=? AND number<=? {wanted} ORDER BY number DESC LIMIT 1"
        ))?;
        row.bind((1, connector))?;
        row.bind((2, last))?;
        if row.next()? != State::Row {
            return Ok(None);
        }
        let files = serde_json::from_str(&row.read::<String, _>(6)?)?;
        Ok(Some((revision(&row)?, files)))
    }

    /// The newest first, without those of a connector that was removed.
    pub fn revisions(&self, connector: &str, limit: usize) -> Result<Vec<Revision>, Error> {
        let mut rows = self.db.prepare(format!(
            "SELECT {REVISION} FROM bundle_revision
             WHERE connector=? AND files<>'{{}}' ORDER BY number DESC LIMIT ?"
        ))?;
        rows.bind((1, connector))?;
        rows.bind((2, count(limit)))?;
        let mut found = Vec::new();
        while rows.next()? == State::Row {
            found.push(revision(&rows)?);
        }
        Ok(found)
    }

    /// The revisions in use, by connector.
    pub fn newest_revisions(&self) -> Result<BTreeMap<String, Revision>, Error> {
        let mut rows = self.db.prepare(format!(
            "SELECT {REVISION},connector FROM bundle_revision WHERE number IN
             (SELECT max(number) FROM bundle_revision GROUP BY connector)"
        ))?;
        let mut found = BTreeMap::new();
        while rows.next()? == State::Row {
            found.insert(rows.read(6)?, revision(&rows)?);
        }
        Ok(found)
    }

    /// Every `names.yaml` that a bundle ever had, with its connector, the newest
    /// first.
    pub fn past_names(&self) -> Result<Vec<(String, String)>, Error> {
        let mut rows = self.db.prepare(
            "SELECT connector,json_extract(files,'$.\"names.yaml\"') AS names FROM bundle_revision
             WHERE names IS NOT NULL GROUP BY connector,names ORDER BY max(number) DESC",
        )?;
        let mut found = Vec::new();
        while rows.next()? == State::Row {
            found.push((rows.read(0)?, rows.read(1)?));
        }
        Ok(found)
    }

    /// Stores bundles that are used from now on, with the playbooks that then
    /// start without a person. All or none. Without `by`, they come from the
    /// directory.
    pub fn save_revisions(
        &mut self,
        bundles: &[(&str, &Files)],
        by: Option<&By>,
        automatic: &[Automatic],
        now: Millis,
    ) -> Result<(), Error> {
        let tx = Transaction::begin(&self.db)?;
        self.revise(bundles, by, automatic, now)?;
        tx.commit()
    }

    /// Inside of a transaction.
    pub(super) fn revise(
        &self,
        bundles: &[(&str, &Files)],
        by: Option<&By>,
        automatic: &[Automatic],
        now: Millis,
    ) -> Result<(), Error> {
        let origin = match by.map(|by| by.actor) {
            None => Origin::Files,
            Some(Actor::Program) => Origin::Program,
            Some(_) => Origin::Person,
        };
        for (connector, files) in bundles {
            let before = self.revision(connector)?;
            let before = before.map(|(_, files)| files).unwrap_or_default();
            let mut insert = self.db.prepare(
                "INSERT INTO bundle_revision(connector,at,origin,changed,files,actor_name,note)
                 VALUES(?,?,?,?,?,?,?)",
            )?;
            insert.bind((1, *connector))?;
            insert.bind((2, now))?;
            insert.bind((3, text(&origin)?.as_str()))?;
            let changed = serde_json::to_string(&files.changed(&before))?;
            insert.bind((4, changed.as_str()))?;
            insert.bind((5, serde_json::to_string(files)?.as_str()))?;
            insert.bind((6, by.and_then(|by| by.name.as_deref())))?;
            insert.bind((7, by.and_then(|by| by.note.as_deref())))?;
            insert.next()?;
        }
        self.note_automatic(automatic, now)
    }

    /// The last records of a connector, up to a number of them and of bytes.
    pub fn last_records(
        &self,
        connector: &str,
        limit: usize,
        bytes: usize,
    ) -> Result<Vec<Raw>, Error> {
        let mut rows = self.db.prepare(
            "SELECT id,received_at,body FROM raw WHERE connector=? ORDER BY seq DESC LIMIT ?",
        )?;
        rows.bind((1, connector))?;
        rows.bind((2, count(limit)))?;
        let (mut found, mut size) = (Vec::new(), 0);
        while rows.next()? == State::Row {
            let body: String = rows.read(2)?;
            size += body.len();
            if size > bytes {
                break;
            }
            found.push(Raw {
                id: rows.read(0)?,
                connector: connector.to_owned(),
                received_at: rows.read(1)?,
                body,
            });
        }
        Ok(found)
    }
}
