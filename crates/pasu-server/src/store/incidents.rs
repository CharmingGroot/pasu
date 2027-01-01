//! Incidents: which results belong to one, and its states.

use std::collections::btree_map::{BTreeMap, Entry};

use serde::de::DeserializeOwned;
use serde::Serialize;

use super::search::{bind, bind_called, incident_about_condition, incident_condition};
use super::{count, numbered, Bars, Error, Page, Statement, Store, Transaction};
use crate::asset::Called;
use crate::event::{Event, Millis, Severity};
use crate::incident::{
    Actor, By, Change, Group, Incident, Named, State, Step, Verdict, FEW, JOIN_WITHIN, NAMED,
};
use crate::run::RunState;
use crate::search::Search;

pub(super) const TABLES: &str = "
    CREATE TABLE incident(
        number INTEGER PRIMARY KEY AUTOINCREMENT,
        entity TEXT NOT NULL,
        severity TEXT NOT NULL,
        state TEXT NOT NULL,
        state_since INTEGER NOT NULL,
        verdict TEXT,
        first_at INTEGER NOT NULL,
        last_at INTEGER NOT NULL,
        opened_at INTEGER NOT NULL,
        previous INTEGER REFERENCES incident(number));
    CREATE INDEX incident_by_state ON incident(state,state_since);
    CREATE INDEX incident_by_entity ON incident(entity);
    CREATE INDEX incident_by_time ON incident(opened_at);
    CREATE TABLE incident_finding(
        incident INTEGER NOT NULL REFERENCES incident(number),
        finding INTEGER NOT NULL REFERENCES finding(number),
        PRIMARY KEY(incident,finding)) WITHOUT ROWID;
    CREATE INDEX incident_by_finding ON incident_finding(finding);
    CREATE TABLE incident_event(
        incident INTEGER NOT NULL REFERENCES incident(number),
        event INTEGER NOT NULL REFERENCES event(seq),
        PRIMARY KEY(incident,event)) WITHOUT ROWID;
    CREATE INDEX incident_by_event ON incident_event(event);
    CREATE TABLE incident_change(
        seq INTEGER PRIMARY KEY AUTOINCREMENT,
        incident INTEGER NOT NULL REFERENCES incident(number),
        at INTEGER NOT NULL,
        actor TEXT NOT NULL,
        actor_name TEXT,
        state TEXT NOT NULL,
        verdict TEXT);
    CREATE INDEX incident_change_by_incident ON incident_change(incident);
";

/// Which incidents a list has. One of the values of each field that has some.
#[derive(Clone, Debug, Default)]
pub struct IncidentFilter {
    pub state: Option<State>,
    pub severity: Vec<Severity>,
    pub verdicts: Vec<Verdict>,
    /// Kinds of its events.
    pub kinds: Vec<String>,
    /// The state of the last playbook, or `None` for an incident without one.
    pub runs: Vec<Option<RunState>>,
    /// The rule that found it last, by which it goes.
    pub rule: Option<String>,
    /// Leaves out those that were resolved before.
    pub resolved_since: Option<Millis>,
    /// Leaves out those that are not resolved and have no event since then.
    pub active_since: Option<Millis>,
    pub search: Option<Search>,
    /// Only those with an event about this asset.
    pub about: Option<Called>,
    /// The most severe first, and of those the one with the newest event.
    /// There is only a first page then.
    pub worst_first: bool,
}

/// The place of a severity in that order.
const RANK: &str = "CASE severity WHEN 'critical' THEN 4 WHEN 'high' THEN 3
    WHEN 'medium' THEN 2 WHEN 'low' THEN 1 ELSE 0 END";

/// The rule that found an incident last.
const RULE: &str = "coalesce((SELECT rule FROM incident_finding AS part
    JOIN finding ON finding.number=part.finding WHERE part.incident=incident.number
    GROUP BY rule ORDER BY min(finding.number) DESC LIMIT 1),'')";

/// The state of the last playbook.
const RUN: &str = "coalesce((SELECT run.state FROM run WHERE run.incident=incident.number
    ORDER BY run.number DESC LIMIT 1),'none')";

const COLUMNS: &str = "number,entity,severity,state,state_since,verdict,first_at,last_at,
    opened_at,previous,(SELECT count(*) FROM incident_event WHERE incident=number)";

impl IncidentFilter {
    /// What a row of `incident` must fulfil, for another condition to follow.
    fn condition(&self) -> Result<String, Error> {
        let mut only = self.state.map_or("", |_| "state=?3 AND ").to_owned();
        only.extend(self.lists()?.into_iter().map(|(_, condition, _)| condition));
        if self.rule.is_some() {
            only += &format!("{RULE}=?8 AND ");
        }
        if self.resolved_since.is_some() {
            only += "(state<>'resolved' OR state_since>=?9) AND ";
        }
        if let Some(since) = self.active_since {
            only += &format!("(state='resolved' OR last_at>={since}) AND ");
        }
        if let Some(search) = &self.search {
            only += &incident_condition(search);
        }
        if self.about.is_some() {
            only += &incident_about_condition();
        }
        Ok(only)
    }

    /// Gives the condition its values.
    fn bind(&self, rows: &mut Statement<'_>) -> Result<(), Error> {
        if let Some(state) = self.state {
            rows.bind((3, text(&state)?.as_str()))?;
        }
        for (place, _, values) in self.lists()? {
            rows.bind((place, values.as_str()))?;
        }
        if let Some(rule) = &self.rule {
            rows.bind((8, rule.as_str()))?;
        }
        if let Some(since) = self.resolved_since {
            rows.bind((9, since))?;
        }
        if let Some(called) = &self.about {
            bind_called(rows, called)?;
        }
        match &self.search {
            Some(search) => bind(rows, search, true),
            None => Ok(()),
        }
    }

    /// The number of the value, the condition that reads it and the value.
    fn lists(&self) -> Result<Vec<(usize, String, String)>, Error> {
        let runs: Vec<_> = self
            .runs
            .iter()
            .map(|run| run.as_ref().map_or_else(|| Ok("none".to_owned()), text))
            .collect::<Result<_, _>>()?;
        let mut lists = vec![
            (
                4,
                "severity IN (SELECT value FROM json_each(?4)) AND ".to_owned(),
                serde_json::to_string(&self.severity)?,
            ),
            (
                5,
                "verdict IN (SELECT value FROM json_each(?5)) AND ".to_owned(),
                serde_json::to_string(&self.verdicts)?,
            ),
            (
                6,
                "EXISTS(SELECT 1 FROM incident_part AS part WHERE part.incident=incident.number
                     AND field='kind' AND value IN (SELECT value FROM json_each(?6))) AND "
                    .to_owned(),
                serde_json::to_string(&self.kinds)?,
            ),
            (
                7,
                format!("{RUN} IN (SELECT value FROM json_each(?7)) AND "),
                serde_json::to_string(&runs)?,
            ),
        ];
        lists.retain(|(_, _, values)| values != "[]");
        Ok(lists)
    }
}

/// What the events of an incident are about, counted when they are added: the
/// lists ask for it every few seconds. The kind of an event is a field too.
pub(super) const PARTS: &str = "
    CREATE TABLE incident_part(
        incident INTEGER NOT NULL REFERENCES incident(number),
        field TEXT NOT NULL,
        value TEXT NOT NULL,
        events INTEGER NOT NULL,
        PRIMARY KEY(incident,field,value)) WITHOUT ROWID;
    INSERT INTO incident_part
        SELECT incident,key,value,count(*) FROM (
            SELECT incident,key,atom AS value FROM incident_event
                JOIN event ON seq=event, json_each(body,'$.subject') WHERE atom IS NOT NULL
            UNION ALL
            SELECT incident,'kind',kind FROM incident_event
                JOIN event ON seq=event WHERE kind IS NOT NULL)
        GROUP BY incident,key,value;
";

/// What became of a [`Step`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Stepped {
    Done(Box<Incident>),
    /// The incident is in another state than the step starts from.
    Elsewhere,
    Unknown,
}

/// Open incidents, and what was resolved and opened in a period.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct IncidentTotal {
    /// All of them, however old.
    pub waiting: i64,
    /// All of them, however old.
    pub running: i64,
    /// Those resolved in the period.
    pub resolved: i64,
    /// Those opened in the period, by part of it.
    pub bars: Vec<i64>,
}

/// Incidents that a rule is a part of, counted as in [`IncidentTotal`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
pub struct StateCount {
    pub waiting: i64,
    pub running: i64,
    pub resolved: i64,
}

struct Added {
    seq: i64,
    at: Millis,
    severity: Severity,
}

impl Store {
    /// Puts new events of a finding into an incident. The caller has a
    /// transaction.
    pub(super) fn file(&self, finding: i64, events: &[i64], now: Millis) -> Result<(), Error> {
        let events = self.added(events)?;
        let mut own = self.db.prepare(
            "SELECT incident,state,state_since FROM incident_finding
             JOIN incident ON number=incident WHERE finding=?
             ORDER BY state='resolved',CASE state WHEN 'resolved' THEN -number ELSE number END",
        )?;
        own.bind((1, finding))?;
        let own = match own.next()? {
            sqlite::State::Row => Some((
                own.read::<i64, _>(0)?,
                value::<State>(&own.read::<String, _>(1)?)?,
                own.read::<Millis, _>(2)?,
            )),
            sqlite::State::Done => None,
        };
        let (previous, events) = match own {
            Some((number, State::Resolved, since)) => {
                // An event from before the end arrived late.
                let (late, new): (Vec<_>, _) =
                    events.into_iter().partition(|event| event.at <= since);
                self.add(number, finding, &late)?;
                (Some(number), new)
            }
            Some((number, ..)) => return self.add(number, finding, &events),
            None => (None, events),
        };
        let times = events.iter().map(|event| event.at);
        let (Some(first), Some(last)) = (times.clone().min(), times.max()) else {
            return Ok(());
        };
        // The same events are the same work, also when another rule names the
        // account and not the host.
        let shared = self.incidents_with(&events)?;
        let open = shared.iter().find(|one| one.1 != State::Resolved);
        let number = match open {
            Some((number, _)) => Some(*number),
            None => self.open_incident(finding, first, last)?,
        };
        let number = match number {
            Some(number) => number,
            None => {
                let previous = previous.or(shared.last().map(|one| one.0));
                self.create(finding, previous, (first, last), now)?
            }
        };
        self.add(number, finding, &events)
    }

    /// Findings that became one stay in the incidents they are in: a person
    /// may work on each of them.
    pub(super) fn merge_filed(&self, from: i64, into: i64) -> Result<(), Error> {
        self.db.execute(format!(
            "INSERT OR IGNORE INTO incident_finding(incident,finding)
                 SELECT incident,{into} FROM incident_finding WHERE finding={from};
             DELETE FROM incident_finding WHERE finding={from}"
        ))?;
        Ok(())
    }

    fn added(&self, events: &[i64]) -> Result<Vec<Added>, Error> {
        let mut row = self
            .db
            .prepare("SELECT occurred_at,json_extract(body,'$.severity') FROM event WHERE seq=?")?;
        let mut added = Vec::new();
        for &seq in events {
            row.reset()?;
            row.bind((1, seq))?;
            row.next()?;
            added.push(Added {
                seq,
                at: row.read(0)?,
                severity: value(&row.read::<String, _>(1)?)?,
            });
        }
        Ok(added)
    }

    /// The incidents that have one of the events, the oldest first.
    fn incidents_with(&self, events: &[Added]) -> Result<Vec<(i64, State)>, Error> {
        let mut rows = self.db.prepare(
            "SELECT number,state FROM incident_event JOIN incident ON number=incident
             WHERE event=?",
        )?;
        let mut found = BTreeMap::new();
        for event in events {
            rows.reset()?;
            rows.bind((1, event.seq))?;
            while rows.next()? == sqlite::State::Row {
                found.insert(rows.read(0)?, value(&rows.read::<String, _>(1)?)?);
            }
        }
        Ok(found.into_iter().collect())
    }

    /// One that is watched takes everything new about its entity, however late.
    fn open_incident(
        &self,
        finding: i64,
        first: Millis,
        last: Millis,
    ) -> Result<Option<i64>, Error> {
        let mut row = self.db.prepare(
            "SELECT number FROM incident
             WHERE entity=(SELECT entity FROM finding WHERE number=?) AND state<>'resolved'
             AND (last_at>=? OR EXISTS(
                 SELECT 1 FROM run WHERE incident=incident.number AND run.state='watching'))
             AND first_at<=? ORDER BY number LIMIT 1",
        )?;
        row.bind((1, finding))?;
        row.bind((2, first.saturating_sub(JOIN_WITHIN)))?;
        row.bind((3, last.saturating_add(JOIN_WITHIN)))?;
        Ok(match row.next()? {
            sqlite::State::Row => Some(row.read(0)?),
            sqlite::State::Done => None,
        })
    }

    fn create(
        &self,
        finding: i64,
        previous: Option<i64>,
        (first, last): (Millis, Millis),
        now: Millis,
    ) -> Result<i64, Error> {
        let mut insert = self.db.prepare(
            "INSERT INTO incident(
                 entity,severity,state,state_since,first_at,last_at,opened_at,previous)
             SELECT entity,?2,?3,?4,?5,?6,?4,coalesce(?7,
                 (SELECT max(incident.number) FROM incident
                  JOIN incident_finding ON incident=incident.number
                  JOIN finding AS other ON other.number=finding
                  WHERE incident.entity=one.entity AND state='resolved' AND other.rule=one.rule))
             FROM finding AS one WHERE one.number=?1 RETURNING number",
        )?;
        insert.bind((1, finding))?;
        insert.bind((2, text(&Severity::Info)?.as_str()))?;
        insert.bind((3, text(&State::Waiting)?.as_str()))?;
        insert.bind((4, now))?;
        insert.bind((5, first))?;
        insert.bind((6, last))?;
        insert.bind((7, previous))?;
        insert.next()?;
        let number = insert.read(0)?;
        while insert.next()? != sqlite::State::Done {}
        self.record(
            number,
            &Change {
                at: now,
                actor: Actor::Rule,
                name: None,
                note: None,
                state: State::Waiting,
                verdict: None,
            },
        )?;
        Ok(number)
    }

    fn add(&self, number: i64, finding: i64, events: &[Added]) -> Result<(), Error> {
        let Some(severity) = events.iter().map(|event| event.severity).max() else {
            return Ok(());
        };
        self.db.execute(format!(
            "INSERT OR IGNORE INTO incident_finding(incident,finding) VALUES({number},{finding})"
        ))?;
        let mut insert = self
            .db
            .prepare("INSERT OR IGNORE INTO incident_event(incident,event) VALUES(?,?)")?;
        let mut parts = self.db.prepare(
            "INSERT INTO incident_part
             SELECT ?1,key,atom,1 FROM event,json_each(body,'$.subject')
                 WHERE seq=?2 AND atom IS NOT NULL
             UNION ALL SELECT ?1,'kind',kind,1 FROM event WHERE seq=?2 AND kind IS NOT NULL
             ON CONFLICT DO UPDATE SET events=events+1",
        )?;
        for event in events {
            insert.reset()?;
            insert.bind((1, number))?;
            insert.bind((2, event.seq))?;
            insert.next()?;
            if self.db.change_count() == 0 {
                continue;
            }
            parts.reset()?;
            parts.bind((1, number))?;
            parts.bind((2, event.seq))?;
            parts.next()?;
        }
        let mut known = self
            .db
            .prepare("SELECT severity FROM incident WHERE number=?")?;
        known.bind((1, number))?;
        known.next()?;
        let severity = severity.max(value(&known.read::<String, _>(0)?)?);
        drop(known);
        let mut update = self.db.prepare(
            "UPDATE incident SET severity=?,first_at=min(first_at,?),last_at=max(last_at,?)
             WHERE number=?",
        )?;
        update.bind((1, text(&severity)?.as_str()))?;
        for (at, time) in [
            (2, events.iter().map(|event| event.at).min()),
            (3, events.iter().map(|event| event.at).max()),
        ] {
            update.bind((at, time))?;
        }
        update.bind((4, number))?;
        update.next()?;
        Ok(())
    }

    fn record(&self, incident: i64, change: &Change) -> Result<(), Error> {
        let mut insert = self.db.prepare(
            "INSERT INTO incident_change(incident,at,actor,state,verdict,actor_name,note)
             VALUES(?,?,?,?,?,?,?)",
        )?;
        insert.bind((1, incident))?;
        insert.bind((2, change.at))?;
        insert.bind((3, text(&change.actor)?.as_str()))?;
        insert.bind((4, text(&change.state)?.as_str()))?;
        insert.bind((
            5,
            change.verdict.map(|one| text(&one)).transpose()?.as_deref(),
        ))?;
        insert.bind((6, change.name.as_deref()))?;
        insert.bind((7, change.note.as_deref()))?;
        insert.next()?;
        Ok(())
    }

    /// Changes the state and records who did, both or nothing. The step has
    /// passed [`Step::check`].
    pub fn step(
        &mut self,
        number: i64,
        step: Step,
        by: &By,
        now: Millis,
    ) -> Result<Stepped, Error> {
        let tx = Transaction::begin(&self.db)?;
        let Some(incident) = self.incident(number)? else {
            return Ok(Stepped::Unknown);
        };
        if incident.state != step.from {
            return Ok(Stepped::Elsewhere);
        }
        self.put(number, step.to, step.verdict, by, now)?;
        self.halt_run(number, step.to, now)?;
        let incident = self.incident(number)?;
        tx.commit()?;
        Ok(incident.map_or(Stepped::Unknown, |one| Stepped::Done(Box::new(one))))
    }

    /// Puts an incident into a state and records it, if it is a change. The
    /// caller has a transaction.
    pub(super) fn put(
        &self,
        number: i64,
        state: State,
        verdict: Option<Verdict>,
        by: &By,
        now: Millis,
    ) -> Result<(), Error> {
        let mut update = self.db.prepare(
            "UPDATE incident SET state=?1,verdict=?2,
                 state_since=CASE state WHEN ?1 THEN state_since ELSE ?3 END
             WHERE number=?4 AND (state<>?1 OR verdict IS NOT ?2)",
        )?;
        update.bind((1, text(&state)?.as_str()))?;
        update.bind((2, verdict.map(|one| text(&one)).transpose()?.as_deref()))?;
        update.bind((3, now))?;
        update.bind((4, number))?;
        update.next()?;
        drop(update);
        if self.db.change_count() == 0 {
            return Ok(());
        }
        self.record(
            number,
            &Change {
                at: now,
                actor: by.actor,
                name: by.name.clone(),
                note: by.note.clone(),
                state,
                verdict,
            },
        )
    }

    pub fn incident(&self, number: i64) -> Result<Option<Incident>, Error> {
        let page = Page::After(number.saturating_sub(1), 1);
        let one = self.incidents(page, &IncidentFilter::default())?.pop();
        Ok(one.filter(|one| one.number == number))
    }

    pub fn incidents(&self, page: Page, wanted: &IncidentFilter) -> Result<Vec<Incident>, Error> {
        let only = wanted.condition()?;
        let listed = if wanted.worst_first {
            // Chosen before anything is counted for them.
            let worst = format!("{RANK} DESC,last_at DESC,number DESC");
            format!(
                "number IN (SELECT number FROM incident WHERE {only}number<?1
                     ORDER BY {worst} LIMIT ?2) ORDER BY {worst}"
            )
        } else {
            only + &page.sql("number")
        };
        let mut rows = self
            .db
            .prepare(format!("SELECT {COLUMNS} FROM incident WHERE {listed}"))?;
        page.bind(&mut rows)?;
        wanted.bind(&mut rows)?;
        self.listed(&mut rows)
    }

    /// Every incident that is wanted, counted by state and rule.
    pub fn incident_groups(&self, wanted: &IncidentFilter) -> Result<Vec<Group>, Error> {
        let mut rows = self.db.prepare(format!(
            "SELECT number,state,severity,last_at,{RULE},{RUN} FROM incident
             WHERE {}1 ORDER BY number",
            wanted.condition()?
        ))?;
        wanted.bind(&mut rows)?;
        let mut groups: BTreeMap<(String, String), (Group, Vec<i64>)> = BTreeMap::new();
        while rows.next()? == sqlite::State::Row {
            let (state, rule): (String, String) = (rows.read(1)?, rows.read(4)?);
            let (group, numbers) = match groups.entry((rule, state)) {
                Entry::Occupied(known) => known.into_mut(),
                Entry::Vacant(new) => {
                    let (rule, state) = new.key();
                    let group = Group {
                        state: value(state)?,
                        rule: rule.clone(),
                        count: 0,
                        severities: BTreeMap::new(),
                        runs: BTreeMap::new(),
                        last_at: Millis::MIN,
                        newest: 0,
                        targets: BTreeMap::new(),
                        incidents: Vec::new(),
                    };
                    new.insert((group, Vec::new()))
                }
            };
            group.newest = rows.read(0)?;
            group.count += 1;
            group.last_at = group.last_at.max(rows.read(3)?);
            let severity = value(&rows.read::<String, _>(2)?)?;
            *group.severities.entry(severity).or_default() += 1;
            let run: String = rows.read(5)?;
            if run != "none" {
                *group.runs.entry(value(&run)?).or_default() += 1;
            }
            numbers.push(group.newest);
        }
        let mut few = self.db.prepare(format!(
            "SELECT {COLUMNS} FROM incident
             WHERE number IN (SELECT value FROM json_each(?)) ORDER BY number DESC"
        ))?;
        let mut parts = self.db.prepare(
            "SELECT field,value,total FROM (
                 SELECT field,value,count(*) OVER (PARTITION BY field) AS total,
                     row_number() OVER (PARTITION BY field ORDER BY sum(events) DESC,value)
                         AS place
                 FROM incident_part
                 WHERE incident IN (SELECT value FROM json_each(?1)) AND field<>'kind'
                 GROUP BY field,value)
             WHERE place<=?2 ORDER BY field,place",
        )?;
        let mut found = Vec::new();
        for (mut group, numbers) in groups.into_values() {
            let few_of_them = numbers.len() <= FEW;
            let numbers = serde_json::to_string(&numbers)?;
            if few_of_them {
                few.reset()?;
                few.bind((1, numbers.as_str()))?;
                group.incidents = self.listed(&mut few)?;
            } else {
                parts.reset()?;
                parts.bind((1, numbers.as_str()))?;
                parts.bind((2, count(NAMED)))?;
                while parts.next()? == sqlite::State::Row {
                    let named = group.targets.entry(parts.read(0)?).or_default();
                    named.values.push(parts.read(1)?);
                    named.count = parts.read(2)?;
                }
            }
            found.push(group);
        }
        Ok(found)
    }

    /// The incidents of a statement that reads [`COLUMNS`].
    fn listed(&self, rows: &mut Statement<'_>) -> Result<Vec<Incident>, Error> {
        let mut rules = self.db.prepare(
            "SELECT rule FROM incident_finding JOIN finding ON number=finding
             WHERE incident=? GROUP BY rule ORDER BY min(number)",
        )?;
        let mut parts = self.db.prepare(
            "SELECT field,value,events,total FROM (
                 SELECT field,value,events,count(*) OVER (PARTITION BY field) AS total,
                     row_number() OVER (PARTITION BY field ORDER BY events DESC,value) AS place
                 FROM incident_part WHERE incident=?1)
             WHERE place<=?2 OR field='kind' ORDER BY field,place",
        )?;
        let mut incidents = Vec::new();
        while rows.next()? == sqlite::State::Row {
            let number = rows.read(0)?;
            rules.reset()?;
            rules.bind((1, number))?;
            let mut names = Vec::new();
            while rules.next()? == sqlite::State::Row {
                names.push(rules.read(0)?);
            }
            parts.reset()?;
            parts.bind((1, number))?;
            parts.bind((2, count(NAMED)))?;
            let mut kinds = BTreeMap::new();
            let mut targets: BTreeMap<String, Named> = BTreeMap::new();
            while parts.next()? == sqlite::State::Row {
                let field: String = parts.read(0)?;
                if field == "kind" {
                    kinds.insert(parts.read(1)?, parts.read(2)?);
                } else {
                    let named = targets.entry(field).or_default();
                    named.values.push(parts.read(1)?);
                    named.count = parts.read(3)?;
                }
            }
            incidents.push(Incident {
                targets,
                kinds,
                number,
                entity: rows.read(1)?,
                severity: value(&rows.read::<String, _>(2)?)?,
                state: value(&rows.read::<String, _>(3)?)?,
                state_since: rows.read(4)?,
                verdict: optional(rows.read(5)?)?,
                first_at: rows.read(6)?,
                last_at: rows.read(7)?,
                opened_at: rows.read(8)?,
                previous: rows.read(9)?,
                rules: names,
                event_count: rows.read(10)?,
                run: self.progress_of(number)?,
            });
        }
        Ok(incidents)
    }

    /// The events of an incident, in the order they occurred.
    pub fn incident_events(&self, number: i64, limit: usize) -> Result<Vec<(i64, Event)>, Error> {
        let mut rows = self.db.prepare(
            "SELECT seq,body FROM incident_event JOIN event ON seq=event
             WHERE incident=? ORDER BY occurred_at,seq LIMIT ?",
        )?;
        rows.bind((1, number))?;
        rows.bind((2, count(limit)))?;
        numbered(&mut rows)
    }

    /// The first changes of an incident, oldest first.
    pub fn incident_changes(&self, number: i64, limit: usize) -> Result<Vec<Change>, Error> {
        let mut rows = self.db.prepare(
            "SELECT at,actor,state,verdict,actor_name,note FROM incident_change
             WHERE incident=? ORDER BY seq LIMIT ?",
        )?;
        rows.bind((1, number))?;
        rows.bind((2, count(limit)))?;
        let mut changes = Vec::new();
        while rows.next()? == sqlite::State::Row {
            changes.push(Change {
                at: rows.read(0)?,
                actor: value(&rows.read::<String, _>(1)?)?,
                state: value(&rows.read::<String, _>(2)?)?,
                verdict: optional(rows.read(3)?)?,
                name: rows.read(4)?,
                note: rows.read(5)?,
            });
        }
        Ok(changes)
    }

    pub(super) fn incidents_by_rule(
        &self,
        since: Millis,
    ) -> Result<BTreeMap<String, StateCount>, Error> {
        let mut rows = self.db.prepare(
            "SELECT rule,state,count(DISTINCT incident) FROM incident
             JOIN incident_finding ON incident=incident.number
             JOIN finding ON finding.number=finding
             WHERE state<>'resolved' OR state_since>=? GROUP BY rule,state",
        )?;
        rows.bind((1, since))?;
        let mut counts: BTreeMap<String, StateCount> = BTreeMap::new();
        while rows.next()? == sqlite::State::Row {
            let count = counts.entry(rows.read(0)?).or_default();
            let count = match value(&rows.read::<String, _>(1)?)? {
                State::Waiting => &mut count.waiting,
                State::Running => &mut count.running,
                State::Resolved => &mut count.resolved,
            };
            *count = rows.read(2)?;
        }
        Ok(counts)
    }

    pub(super) fn incident_total(&self, bars: Bars) -> Result<IncidentTotal, Error> {
        let mut row = self.db.prepare(
            "SELECT (SELECT count(*) FROM incident WHERE state='waiting'),
                 (SELECT count(*) FROM incident WHERE state='running'),
                 (SELECT count(*) FROM incident WHERE state='resolved' AND state_since>=?)",
        )?;
        row.bind((1, bars.since))?;
        row.next()?;
        let mut total = IncidentTotal {
            waiting: row.read(0)?,
            running: row.read(1)?,
            resolved: row.read(2)?,
            bars: bars.empty(),
        };
        let mut rows = self.db.prepare(
            "SELECT (opened_at-?1)/?2 AS part,count(*) FROM incident
             WHERE opened_at>=?1 GROUP BY part",
        )?;
        rows.bind((1, bars.since))?;
        rows.bind((2, bars.width))?;
        while rows.next()? == sqlite::State::Row {
            total.bars[bars.index(rows.read(0)?)] += rows.read::<i64, _>(1)?;
        }
        Ok(total)
    }
}

/// The word that a value is stored as, the same as in an answer.
pub(super) fn text(value: &impl Serialize) -> Result<String, Error> {
    match serde_json::to_value(value)? {
        serde_json::Value::String(text) => Ok(text),
        other => Err(Error::Encoding(format!("{other} is no word"))),
    }
}

pub(super) fn value<T: DeserializeOwned>(text: &str) -> Result<T, Error> {
    Ok(serde_json::from_value(text.into())?)
}

fn optional<T: DeserializeOwned>(text: Option<String>) -> Result<Option<T>, Error> {
    text.map(|text| value(&text)).transpose()
}
