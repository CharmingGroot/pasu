//! Alerts, and the messages that carry them outside.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::json;
use sqlite::State;

use super::incidents::{text, value};
use super::runs::CURRENT;
use super::{Error, Page, Store, Transaction};
use crate::alert::{Alert, Kind, Message, Need};
use crate::event::{Millis, Severity};
use crate::playbook::Playbooks;
use crate::webhook::Reason;

/// A need that comes back within this time is the same alert.
const SAME_WITHIN: Millis = 30 * 60 * 1000;
/// What opens this soon after a message waits for the next one.
const MESSAGE_EVERY: Millis = 60 * 1000;
/// Pauses before a message is sent again. The last one counts for all others.
const PAUSES: [Millis; 6] = [10_000, 30_000, 60_000, 120_000, 300_000, 600_000];
/// Alerts that one message names. It says how many there are.
const MAX_NAMED: usize = 20;

pub(super) const TABLES: &str = "
    CREATE TABLE alert_message(
        number INTEGER PRIMARY KEY AUTOINCREMENT,
        id TEXT NOT NULL UNIQUE,
        body TEXT NOT NULL,
        created_at INTEGER NOT NULL,
        attempts INTEGER NOT NULL DEFAULT 0,
        due_at INTEGER NOT NULL DEFAULT 0,
        sent_at INTEGER,
        reason TEXT);
    CREATE INDEX alert_message_unsent ON alert_message(number) WHERE sent_at IS NULL;
    CREATE TABLE alert(
        number INTEGER PRIMARY KEY AUTOINCREMENT,
        key TEXT NOT NULL,
        kind TEXT NOT NULL,
        severity TEXT NOT NULL,
        incident INTEGER REFERENCES incident(number),
        subject TEXT,
        opened_at INTEGER NOT NULL,
        resolved_at INTEGER,
        message INTEGER REFERENCES alert_message(number));
    CREATE INDEX alert_by_key ON alert(key);
    CREATE UNIQUE INDEX alert_open ON alert(key) WHERE resolved_at IS NULL;
";

impl Store {
    /// The incidents and runs that need a person. An incident counts when its
    /// state is not younger than `settled`.
    pub fn needs(&self, playbooks: &Playbooks, settled: Millis) -> Result<Vec<Need>, Error> {
        let mut needs = Vec::new();
        let mut stopped = BTreeSet::new();
        let mut rows = self.db.prepare(format!(
            "SELECT incident,run.number,step.number,incident.severity,run.undoes IS NULL FROM run
             JOIN incident ON incident.number=incident
             JOIN run_step AS step ON step.run=run.number AND step.number={CURRENT}
             WHERE run.state IN ('running','stopped')
             AND (run.state='stopped' AND step.state IN ('failed','unknown')
                      AND (run.undoes IS NOT NULL OR incident.state='waiting')
                  OR run.state='running' AND run.automatic AND action IS NULL)
             AND NOT EXISTS(SELECT 1 FROM run AS later
                 WHERE later.incident=run.incident AND later.number>run.number)"
        ))?;
        while rows.next()? == State::Row {
            let (incident, run, step): (i64, i64, i64) =
                (rows.read(0)?, rows.read(1)?, rows.read(2)?);
            if rows.read::<i64, _>(4)? != 0 {
                stopped.insert(incident);
            }
            needs.push(Need {
                key: format!("step/{run}/{step}"),
                kind: Kind::Step,
                severity: value(&rows.read::<String, _>(3)?)?,
                incident: Some(incident),
                subject: None,
            });
        }
        // One that happened again after a playbook is another need than before.
        let mut rows = self.db.prepare(
            "SELECT number,severity,
                 coalesce((SELECT max(number) FROM run
                     WHERE incident=incident.number AND state='recurred'),0),
                 (SELECT json_group_array(rule) FROM incident_finding
                     JOIN finding ON finding.number=finding WHERE incident=incident.number),
                 (SELECT json_group_array(value) FROM incident_part
                     WHERE incident=incident.number AND field='kind')
             FROM incident WHERE state='waiting' AND state_since<=?",
        )?;
        rows.bind((1, settled))?;
        while rows.next()? == State::Row {
            let number: i64 = rows.read(0)?;
            if stopped.contains(&number) {
                continue;
            }
            let severity: Severity = value(&rows.read::<String, _>(1)?)?;
            let rules: Vec<String> = serde_json::from_str(&rows.read::<String, _>(3)?)?;
            let kinds = serde_json::from_str(&rows.read::<String, _>(4)?)?;
            let kind = if playbooks.can_start(&rules, &kinds) {
                Kind::Approval
            } else if severity >= Severity::High {
                Kind::Incident
            } else {
                continue;
            };
            needs.push(Need {
                key: format!("incident/{number}/{}", rows.read::<i64, _>(2)?),
                kind,
                severity,
                incident: Some(number),
                subject: None,
            });
        }
        Ok(needs)
    }

    pub fn is_alerted(&self, key: &str) -> Result<bool, Error> {
        let mut row = self
            .db
            .prepare("SELECT 1 FROM alert WHERE key=? AND resolved_at IS NULL")?;
        row.bind((1, key))?;
        Ok(row.next()? == State::Row)
    }

    /// Opens an alert for each need that has none, and ends those whose need is
    /// over. Those of incidents stay when `needs` does not say what these need.
    /// Returns how many were opened.
    pub fn note_alerts(
        &mut self,
        needs: &[Need],
        has_incidents: bool,
        now: Millis,
    ) -> Result<usize, Error> {
        let tx = Transaction::begin(&self.db)?;
        let mut rows = self
            .db
            .prepare("SELECT key,number,severity FROM alert WHERE resolved_at IS NULL")?;
        let mut open: BTreeMap<String, (i64, Severity)> = BTreeMap::new();
        while rows.next()? == State::Row {
            let severity = value(&rows.read::<String, _>(2)?)?;
            open.insert(rows.read(0)?, (rows.read(1)?, severity));
        }
        drop(rows);
        let mut change = self
            .db
            .prepare("UPDATE alert SET severity=? WHERE number=?")?;
        let mut reopen = self.db.prepare(
            "UPDATE alert SET resolved_at=NULL,severity=?1 WHERE number=
                 (SELECT max(number) FROM alert WHERE key=?2) AND resolved_at>?3",
        )?;
        let mut insert = self.db.prepare(
            "INSERT INTO alert(key,kind,severity,incident,subject,opened_at) VALUES(?,?,?,?,?,?)",
        )?;
        let mut opened = 0;
        for need in needs {
            let severity = text(&need.severity)?;
            if let Some((number, known)) = open.remove(&need.key) {
                if known != need.severity {
                    change.reset()?;
                    change.bind((1, severity.as_str()))?;
                    change.bind((2, number))?;
                    change.next()?;
                }
                continue;
            }
            reopen.reset()?;
            reopen.bind((1, severity.as_str()))?;
            reopen.bind((2, need.key.as_str()))?;
            reopen.bind((3, now.saturating_sub(SAME_WITHIN)))?;
            reopen.next()?;
            if self.db.change_count() > 0 {
                continue;
            }
            insert.reset()?;
            insert.bind((1, need.key.as_str()))?;
            insert.bind((2, text(&need.kind)?.as_str()))?;
            insert.bind((3, severity.as_str()))?;
            insert.bind((4, need.incident))?;
            insert.bind((5, need.subject.as_deref()))?;
            insert.bind((6, now))?;
            insert.next()?;
            opened += 1;
        }
        drop((change, reopen, insert));
        for (number, _) in open.into_values() {
            self.db.execute(format!(
                "UPDATE alert SET resolved_at={now}
                 WHERE number={number} AND (incident IS NULL OR {has_incidents})"
            ))?;
        }
        tx.commit()?;
        Ok(opened)
    }

    pub fn alerts(&self, page: Page) -> Result<Vec<Alert>, Error> {
        let mut rows = self.db.prepare(format!(
            "SELECT alert.number,kind,severity,incident,subject,opened_at,resolved_at,sent_at,reason
             FROM alert LEFT JOIN alert_message ON alert_message.number=message WHERE {}",
            page.sql("alert.number")
        ))?;
        page.bind(&mut rows)?;
        let mut alerts = Vec::new();
        while rows.next()? == State::Row {
            alerts.push(Alert {
                number: rows.read(0)?,
                kind: value(&rows.read::<String, _>(1)?)?,
                severity: value(&rows.read::<String, _>(2)?)?,
                incident: rows.read(3)?,
                subject: rows.read(4)?,
                opened_at: rows.read(5)?,
                resolved_at: rows.read(6)?,
                sent_at: rows.read(7)?,
                error: rows.read(8)?,
            });
        }
        Ok(alerts)
    }

    /// The message to send now. One after the other: while the first does not
    /// arrive, the next one gathers what is still open then.
    pub fn next_message(&mut self, now: Millis) -> Result<Option<Message>, Error> {
        let mut row = self.db.prepare(
            "SELECT number,id,body,due_at FROM alert_message
             WHERE sent_at IS NULL ORDER BY number LIMIT 1",
        )?;
        if row.next()? == State::Row {
            let message = Message {
                number: row.read(0)?,
                id: row.read(1)?,
                body: row.read(2)?,
            };
            let due: Millis = row.read(3)?;
            // A later time than any pause gives is from a clock that was wrong.
            let waits = (now + 1..=now + PAUSES[PAUSES.len() - 1]).contains(&due);
            return Ok((!waits).then_some(message));
        }
        drop(row);
        let mut row = self
            .db
            .prepare("SELECT created_at FROM alert_message ORDER BY number DESC LIMIT 1")?;
        let recent = now - MESSAGE_EVERY + 1..=now;
        if row.next()? == State::Row && recent.contains(&row.read(0)?) {
            return Ok(None);
        }
        drop(row);

        let tx = Transaction::begin(&self.db)?;
        let mut rows = self.db.prepare(
            "SELECT number,kind,severity,incident,opened_at FROM alert
             WHERE resolved_at IS NULL AND message IS NULL ORDER BY number",
        )?;
        let mut new = Vec::new();
        while rows.next()? == State::Row {
            let severity: Severity = value(&rows.read::<String, _>(2)?)?;
            let mut one = json!({
                "number": rows.read::<i64, _>(0)?,
                "kind": rows.read::<String, _>(1)?,
                "severity": severity,
                "opened_at": rows.read::<Millis, _>(4)?,
            });
            if let Some(incident) = rows.read::<Option<i64>, _>(3)? {
                one["incident"] = incident.into();
            }
            new.push((severity, one));
        }
        drop(rows);
        if new.is_empty() {
            return Ok(None);
        }
        let count = new.len();
        new.sort_by_key(|(severity, _)| std::cmp::Reverse(*severity));
        let named: Vec<_> = new
            .into_iter()
            .take(MAX_NAMED)
            .map(|(_, one)| one)
            .collect();
        let body = json!({"type": "alerts", "data": {"count": count, "alerts": named}}).to_string();
        let mut insert = self.db.prepare(
            "INSERT INTO alert_message(id,body,created_at)
             VALUES('alert_'||lower(hex(randomblob(16))),?,?) RETURNING number,id",
        )?;
        insert.bind((1, body.as_str()))?;
        insert.bind((2, now))?;
        insert.next()?;
        let (number, id): (i64, String) = (insert.read(0)?, insert.read(1)?);
        while insert.next()? != State::Done {}
        drop(insert);
        self.db.execute(format!(
            "UPDATE alert SET message={number} WHERE resolved_at IS NULL AND message IS NULL"
        ))?;
        tx.commit()?;
        Ok(Some(Message { number, id, body }))
    }

    /// Stores what became of an attempt.
    pub fn finish_message(
        &mut self,
        number: i64,
        result: Result<(), Reason>,
        now: Millis,
    ) -> Result<(), Error> {
        let Err(reason) = result else {
            self.db.execute(format!(
                "UPDATE alert_message SET attempts=attempts+1,sent_at={now},reason=NULL
                 WHERE number={number}"
            ))?;
            return Ok(());
        };
        let mut row = self
            .db
            .prepare("SELECT attempts FROM alert_message WHERE number=?")?;
        row.bind((1, number))?;
        row.next()?;
        let attempts = usize::try_from(row.read::<i64, _>(0)?).unwrap_or(usize::MAX);
        drop(row);
        let pause = PAUSES[attempts.min(PAUSES.len() - 1)];
        let mut update = self.db.prepare(
            "UPDATE alert_message SET attempts=attempts+1,due_at=?,reason=? WHERE number=?",
        )?;
        update.bind((1, now.saturating_add(pause)))?;
        update.bind((2, reason.to_string().as_str()))?;
        update.bind((3, number))?;
        update.next()?;
        Ok(())
    }
}
