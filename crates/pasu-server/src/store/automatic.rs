//! Playbooks that start without a person, and what keeps them from it.

use serde::Serialize;

use super::incidents::{text, value};
use super::{Error, Store, Transaction};
use crate::event::Millis;
use crate::incident::{Actor, By, State, JOIN_WITHIN};
use crate::playbook::{Automatic, Playbooks};
use crate::run::{Held, HeldBecause, RunState};

const HOUR: Millis = 60 * 60 * 1000;

pub(super) const TABLES: &str = "
    ALTER TABLE run ADD COLUMN automatic INTEGER NOT NULL DEFAULT 0;
    CREATE INDEX run_by_start ON run(playbook,started_at) WHERE automatic;
    CREATE TABLE automatic_playbook(
        name TEXT PRIMARY KEY,
        version TEXT NOT NULL,
        since INTEGER NOT NULL) WITHOUT ROWID;
    CREATE TABLE held(
        incident INTEGER PRIMARY KEY REFERENCES incident(number),
        at INTEGER NOT NULL,
        reason TEXT NOT NULL);
    CREATE TABLE automatic_change(
        seq INTEGER PRIMARY KEY AUTOINCREMENT,
        at INTEGER NOT NULL,
        actor TEXT NOT NULL,
        actor_name TEXT,
        stopped INTEGER NOT NULL);
";

/// The switch for all playbooks that start without a person.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct Switch {
    pub stopped: bool,
    /// When it was used last,
    pub since: Option<Millis>,
    /// and who did.
    pub actor: Option<Actor>,
    pub name: Option<String>,
}

impl Store {
    /// Notes from when on each playbook is automatic. One that is new or was
    /// changed does not reach the incidents before now.
    pub fn set_automatic(&mut self, playbooks: &[Automatic], now: Millis) -> Result<(), Error> {
        let tx = Transaction::begin(&self.db)?;
        self.note_automatic(playbooks, now)?;
        tx.commit()
    }

    pub(super) fn note_automatic(&self, playbooks: &[Automatic], now: Millis) -> Result<(), Error> {
        let mut rows = self.db.prepare("SELECT name FROM automatic_playbook")?;
        let mut gone: Vec<String> = Vec::new();
        while rows.next()? == sqlite::State::Row {
            gone.push(rows.read(0)?);
        }
        drop(rows);
        gone.retain(|name| playbooks.iter().all(|one| one.name != *name));
        let mut delete = self
            .db
            .prepare("DELETE FROM automatic_playbook WHERE name=?")?;
        for name in gone {
            delete.reset()?;
            delete.bind((1, name.as_str()))?;
            delete.next()?;
        }
        drop(delete);
        let mut insert = self.db.prepare(
            "INSERT INTO automatic_playbook VALUES(?,?,?) ON CONFLICT DO UPDATE
             SET version=excluded.version,since=excluded.since WHERE version<>excluded.version",
        )?;
        for one in playbooks {
            insert.reset()?;
            insert.bind((1, one.name.as_str()))?;
            insert.bind((2, one.version.as_str()))?;
            insert.bind((3, now))?;
            insert.next()?;
        }
        Ok(())
    }

    /// Starts the automatic playbooks of new incidents. Each incident gets one
    /// decision: what is held back once waits for a person.
    pub fn start_automatic(&mut self, playbooks: &Playbooks, now: Millis) -> Result<usize, Error> {
        if playbooks.automatic().is_empty() {
            return Ok(0);
        }
        let tx = Transaction::begin(&self.db)?;
        // Neither old ones nor those that a person or a playbook has worked on.
        let mut rows = self.db.prepare(
            "SELECT number FROM incident WHERE state='waiting' AND last_at>=?
             AND opened_at>=(SELECT min(since) FROM automatic_playbook)
             AND NOT EXISTS(SELECT 1 FROM held WHERE incident=number)
             AND NOT EXISTS(SELECT 1 FROM run WHERE incident=incident.number)
             AND NOT EXISTS(SELECT 1 FROM incident_change
                 WHERE incident=number AND actor<>'rule') ORDER BY number",
        )?;
        rows.bind((1, now.saturating_sub(JOIN_WITHIN)))?;
        let mut new: Vec<i64> = Vec::new();
        while rows.next()? == sqlite::State::Row {
            new.push(rows.read(0)?);
        }
        drop(rows);
        let stopped = self.switch()?.stopped;
        let mut started = 0;
        for number in new {
            let Some(incident) = self.incident(number)? else {
                continue;
            };
            let facts = self.facts(number, playbooks.targets())?;
            let mut plans = playbooks.plans(&incident, &facts);
            let mut fitting = Vec::new();
            for plan in plans.drain(..) {
                let Some(limit) = plan.automatic else {
                    continue;
                };
                if self.is_automatic_since(&plan.playbook, incident.opened_at)? {
                    fitting.push((plan, limit));
                }
            }
            let held = match &fitting[..] {
                [] => continue,
                _ if stopped => HeldBecause::Stopped,
                [(plan, limit)] => {
                    if !plan.is_ready() {
                        HeldBecause::NotReady
                    } else if self.started_since(&plan.playbook, now - HOUR)? >= i64::from(*limit) {
                        HeldBecause::Limit
                    } else {
                        self.begin(number, plan, &Actor::Playbook.into(), now)?;
                        started += 1;
                        continue;
                    }
                }
                _ => HeldBecause::Several,
            };
            let mut insert = self.db.prepare("INSERT INTO held VALUES(?,?,?)")?;
            insert.bind((1, number))?;
            insert.bind((2, now))?;
            insert.bind((3, text(&held)?.as_str()))?;
            insert.next()?;
        }
        tx.commit()?;
        Ok(started)
    }

    fn is_automatic_since(&self, playbook: &str, at: Millis) -> Result<bool, Error> {
        let mut row = self
            .db
            .prepare("SELECT 1 FROM automatic_playbook WHERE name=? AND since<=?")?;
        row.bind((1, playbook))?;
        row.bind((2, at))?;
        Ok(row.next()? == sqlite::State::Row)
    }

    fn started_since(&self, playbook: &str, at: Millis) -> Result<i64, Error> {
        let mut row = self
            .db
            .prepare("SELECT count(*) FROM run WHERE automatic AND playbook=? AND started_at>?")?;
        row.bind((1, playbook))?;
        row.bind((2, at))?;
        row.next()?;
        Ok(row.read(0)?)
    }

    /// Why no playbook was started for an incident although one is automatic.
    pub fn held(&self, incident: i64) -> Result<Option<Held>, Error> {
        let mut row = self
            .db
            .prepare("SELECT at,reason FROM held WHERE incident=?")?;
        row.bind((1, incident))?;
        Ok(match row.next()? {
            sqlite::State::Row => Some(Held {
                at: row.read(0)?,
                reason: value(&row.read::<String, _>(1)?)?,
            }),
            sqlite::State::Done => None,
        })
    }

    pub fn switch(&self) -> Result<Switch, Error> {
        let mut row = self.db.prepare(
            "SELECT stopped,at,actor,actor_name FROM automatic_change
                 ORDER BY seq DESC LIMIT 1",
        )?;
        if row.next()? != sqlite::State::Row {
            return Ok(Switch::default());
        }
        Ok(Switch {
            stopped: row.read::<i64, _>(0)? != 0,
            since: Some(row.read(1)?),
            actor: Some(value(&row.read::<String, _>(2)?)?),
            name: row.read(3)?,
        })
    }

    /// Stopping also ends the automatic runs that still have steps to do. They
    /// go on only when a person says so, not when the switch is used again.
    pub fn set_switch(&mut self, stopped: bool, by: &By, now: Millis) -> Result<Switch, Error> {
        let tx = Transaction::begin(&self.db)?;
        if self.switch()?.stopped != stopped {
            let mut insert = self.db.prepare(
                "INSERT INTO automatic_change(at,actor,stopped,actor_name) VALUES(?,?,?,?)",
            )?;
            insert.bind((1, now))?;
            insert.bind((2, text(&by.actor)?.as_str()))?;
            insert.bind((3, i64::from(stopped)))?;
            insert.bind((4, by.name.as_deref()))?;
            insert.next()?;
        }
        if stopped {
            let mut rows = self
                .db
                .prepare("SELECT number,incident FROM run WHERE automatic AND state='running'")?;
            let mut running: Vec<(i64, i64)> = Vec::new();
            while rows.next()? == sqlite::State::Row {
                running.push((rows.read(0)?, rows.read(1)?));
            }
            drop(rows);
            for (run, incident) in running {
                self.end(run, RunState::Stopped, now)?;
                self.put(incident, State::Waiting, None, by, now)?;
            }
        }
        let switch = self.switch()?;
        tx.commit()?;
        Ok(switch)
    }
}
