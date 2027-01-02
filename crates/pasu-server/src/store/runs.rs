//! Playbooks at work: each step is stored before anything happens.

use std::collections::BTreeMap;

use super::incidents::{text, value};
use super::{count, Error, Store, Transaction};
use crate::event::Millis;
use crate::incident::{Actor, By, State, Verdict};
use crate::metrics::Count;
use crate::playbook::{Facts, Plan, Target, Task, MAX_TARGETS};
use crate::retry::{self, Turn};
use crate::run::{
    connector_of, Decision, Order, Progress, Run, RunState, RunStep, StepChange, StepState,
};
use crate::webhook::{Answer, Reason};

pub(super) const TABLES: &str = "
    CREATE TABLE run(
        number INTEGER PRIMARY KEY AUTOINCREMENT,
        incident INTEGER NOT NULL REFERENCES incident(number),
        playbook TEXT NOT NULL,
        state TEXT NOT NULL,
        quiet_for INTEGER,
        started_at INTEGER NOT NULL,
        watched_from INTEGER,
        ended_at INTEGER);
    CREATE INDEX run_by_incident ON run(incident);
    CREATE INDEX run_by_state ON run(state);
    CREATE TABLE run_step(
        run INTEGER NOT NULL REFERENCES run(number),
        number INTEGER NOT NULL,
        id TEXT NOT NULL UNIQUE,
        action TEXT,
        body TEXT NOT NULL,
        keep_going INTEGER NOT NULL,
        state TEXT NOT NULL,
        reason TEXT,
        attempts INTEGER NOT NULL DEFAULT 0,
        due_at INTEGER NOT NULL DEFAULT 0,
        PRIMARY KEY(run,number)) WITHOUT ROWID;
    CREATE TABLE run_change(
        seq INTEGER PRIMARY KEY AUTOINCREMENT,
        run INTEGER NOT NULL REFERENCES run(number),
        at INTEGER NOT NULL,
        actor TEXT NOT NULL,
        actor_name TEXT,
        step INTEGER NOT NULL,
        state TEXT NOT NULL,
        reason TEXT);
    CREATE INDEX run_change_by_run ON run_change(run);
";

/// Who did something, by the name of the account, and why.
pub(super) const NAMED: &str = "
    ALTER TABLE incident_change ADD COLUMN note TEXT;
    ALTER TABLE run_change ADD COLUMN note TEXT;
    ALTER TABLE run ADD COLUMN actor TEXT NOT NULL DEFAULT 'person';
    ALTER TABLE run ADD COLUMN actor_name TEXT;
    ALTER TABLE run ADD COLUMN note TEXT;
    UPDATE run SET actor='playbook' WHERE automatic;
    ALTER TABLE bundle_revision ADD COLUMN actor_name TEXT;
    ALTER TABLE bundle_revision ADD COLUMN note TEXT;
";

/// When a step has failed that its connector did not take. Counts from the
/// first time that it could be sent.
pub(super) const RETRIES: &str = "ALTER TABLE run_step ADD COLUMN give_up_at INTEGER";

/// The step that a run is at: the first one that is not over.
pub(super) const CURRENT: &str = "(SELECT min(number) FROM run_step WHERE run=run.number
     AND NOT(state='done' OR state='failed' AND keep_going))";

/// A step of a run that begins.
pub(super) struct NewStep<'a> {
    pub task: &'a Task,
    pub keep_going: bool,
    /// The run and the number of the step that it takes back.
    pub undoes: Option<(i64, i64)>,
}

/// The action of a step that is over, and how it ended.
pub(super) struct Ended(String, Count);

/// What became of a wish of a person.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Handled {
    Done,
    /// The incident, the run or the step is not where the person saw it.
    Elsewhere,
    Unknown,
}

impl Store {
    /// What playbooks look at. The targets are those of all its events.
    pub fn facts(
        &self,
        incident: i64,
        targets: impl IntoIterator<Item = Target>,
    ) -> Result<Facts, Error> {
        let mut facts = Facts::default();
        let mut rows = self
            .db
            .prepare("SELECT value FROM incident_part WHERE incident=? AND field='kind'")?;
        rows.bind((1, incident))?;
        while rows.next()? == sqlite::State::Row {
            facts.kinds.insert(rows.read(0)?);
        }
        let mut rows = self.db.prepare(
            "SELECT value FROM incident_part WHERE incident=? AND field=? ORDER BY value LIMIT ?",
        )?;
        for target in targets {
            rows.reset()?;
            rows.bind((1, incident))?;
            rows.bind((2, target.field()))?;
            rows.bind((3, count(MAX_TARGETS + 1)))?;
            let mut values = Vec::new();
            while rows.next()? == sqlite::State::Row {
                values.push(rows.read(0)?);
            }
            facts.targets.insert(target, values);
        }
        Ok(facts)
    }

    /// Begins a plan that a person approved. One incident has one run at work.
    pub fn start_run(
        &mut self,
        incident: i64,
        plan: &Plan,
        by: &By,
        now: Millis,
    ) -> Result<Handled, Error> {
        let tx = Transaction::begin(&self.db)?;
        let handled = self.begin(incident, plan, by, now)?;
        tx.commit()?;
        Ok(handled)
    }

    /// The caller has a transaction.
    pub(super) fn begin(
        &self,
        incident: i64,
        plan: &Plan,
        by: &By,
        now: Millis,
    ) -> Result<Handled, Error> {
        let Some(one) = self.incident(incident)? else {
            return Ok(Handled::Unknown);
        };
        if one.state == State::Resolved || self.active_run(incident)?.is_some() {
            return Ok(Handled::Elsewhere);
        }
        let run = self.insert_run(incident, &plan.playbook, plan.quiet_for, None, by, now)?;
        let steps = plan.steps.iter().map(|step| NewStep {
            task: &step.task,
            keep_going: step.keep_going,
            undoes: None,
        });
        self.insert_steps(run, steps)?;
        self.put(incident, State::Running, None, &by.without_note(), now)?;
        Ok(Handled::Done)
    }

    pub(super) fn insert_run(
        &self,
        incident: i64,
        playbook: &str,
        quiet_for: Option<Millis>,
        undoes: Option<i64>,
        by: &By,
        now: Millis,
    ) -> Result<i64, Error> {
        let mut insert = self.db.prepare(
            "INSERT INTO run(incident,playbook,state,quiet_for,started_at,automatic,undoes,
                 actor,actor_name,note)
             VALUES(?,?,'running',?,?,?,?,?,?,?) RETURNING number",
        )?;
        insert.bind((1, incident))?;
        insert.bind((2, playbook))?;
        insert.bind((3, quiet_for))?;
        insert.bind((4, now))?;
        insert.bind((5, i64::from(by.actor == Actor::Playbook)))?;
        insert.bind((6, undoes))?;
        insert.bind((7, text(&by.actor)?.as_str()))?;
        insert.bind((8, by.name.as_deref()))?;
        insert.bind((9, by.note.as_deref()))?;
        insert.next()?;
        let run = insert.read(0)?;
        while insert.next()? != sqlite::State::Done {}
        Ok(run)
    }

    pub(super) fn insert_steps<'a>(
        &self,
        run: i64,
        steps: impl Iterator<Item = NewStep<'a>>,
    ) -> Result<(), Error> {
        let mut insert = self.db.prepare(
            "INSERT INTO run_step(run,number,id,action,body,keep_going,state,undoes)
             VALUES(?,?,'step_'||lower(hex(randomblob(16))),?,?,?,'pending',
                 (SELECT id FROM run_step WHERE run=? AND number=?))",
        )?;
        for (at, step) in steps.enumerate() {
            let action = match step.task {
                Task::Action { action, .. } => Some(action.as_str()),
                Task::Manual { .. } => None,
            };
            insert.reset()?;
            insert.bind((1, run))?;
            insert.bind((2, count(at + 1)))?;
            insert.bind((3, action))?;
            insert.bind((4, serde_json::to_string(step.task)?.as_str()))?;
            insert.bind((5, i64::from(step.keep_going)))?;
            insert.bind((6, step.undoes.map(|(run, _)| run)))?;
            insert.bind((7, step.undoes.map(|(_, step)| step)))?;
            insert.next()?;
        }
        Ok(())
    }

    /// Since when the oldest step waits that could be sent.
    pub(super) fn oldest_step(&self, now: Millis) -> Result<Option<Millis>, Error> {
        let mut row = self.db.prepare(format!(
            "SELECT min(max(due_at,started_at,
                 coalesce((SELECT max(at) FROM run_change WHERE run=run.number),0))) FROM run
             JOIN run_step AS step ON step.run=run.number AND step.number={CURRENT}
             WHERE run.state='running' AND step.state='pending' AND action IS NOT NULL
             AND due_at<=?"
        ))?;
        row.bind((1, now))?;
        row.next()?;
        Ok(row.read(0)?)
    }

    /// The steps to send now. They are marked as sent. `turn` says what one
    /// connector takes.
    ///
    /// While a connector is held, its steps have the reason and the time of the
    /// next look. Those that waited for long enough have failed.
    pub fn take_steps(
        &mut self,
        now: Millis,
        mut turn: impl FnMut(&str) -> Turn,
    ) -> Result<Vec<Order>, Error> {
        let tx = Transaction::begin(&self.db)?;
        let mut rows = self.db.prepare(format!(
            "SELECT id,incident,run.number,step.number,body,step.undoes,due_at,give_up_at FROM run
             JOIN run_step AS step ON step.run=run.number AND step.number={CURRENT}
             WHERE run.state='running' AND step.state='pending' AND action IS NOT NULL
             ORDER BY due_at,attempts,run.number"
        ))?;
        let mut turns = BTreeMap::new();
        let (mut orders, mut waiting, mut over) = (Vec::new(), Vec::new(), Vec::new());
        while rows.next()? == sqlite::State::Row {
            let Task::Action {
                action,
                target,
                values,
            } = serde_json::from_str(&rows.read::<String, _>(4)?)?
            else {
                continue;
            };
            let connector = connector_of(&action);
            let turn = turns
                .entry(connector.to_owned())
                .or_insert_with(|| turn(connector));
            let (run, step): (i64, i64) = (rows.read(2)?, rows.read(3)?);
            let give_up_at = rows
                .read::<Option<i64>, _>(7)?
                .unwrap_or_else(|| now.saturating_add(turn.retry_for));
            // Any step can show that a held connector is back.
            let is_due = turn.hold.is_some() || rows.read::<i64, _>(6)? <= now;
            if is_due && turn.room > 0 {
                turn.room -= 1;
                let order = Order {
                    id: rows.read(0)?,
                    incident: rows.read(1)?,
                    run,
                    step,
                    action,
                    target,
                    values,
                    undoes: rows.read(5)?,
                };
                orders.push((order, give_up_at));
            } else if let Some(hold) = turn.hold {
                if now >= give_up_at {
                    over.push((run, step, hold.unsent()));
                } else {
                    waiting.push((run, step, hold, give_up_at));
                }
            }
        }
        drop(rows);
        let mut send = self.db.prepare(
            "UPDATE run_step SET state='sending',attempts=attempts+1,give_up_at=?
             WHERE run=? AND number=?",
        )?;
        for (order, give_up_at) in &orders {
            send.reset()?;
            send.bind((1, *give_up_at))?;
            send.bind((2, order.run))?;
            send.bind((3, order.step))?;
            send.next()?;
        }
        let mut wait = self.db.prepare(
            "UPDATE run_step SET due_at=max(due_at,?1),reason=coalesce(reason,?2),give_up_at=?3
             WHERE run=?4 AND number=?5
             AND (due_at<?1 OR reason IS NULL OR give_up_at IS NULL)",
        )?;
        for (run, step, hold, give_up_at) in waiting {
            wait.reset()?;
            wait.bind((1, hold.next_at))?;
            wait.bind((2, hold.unsent().to_string().as_str()))?;
            wait.bind((3, give_up_at))?;
            wait.bind((4, run))?;
            wait.bind((5, step))?;
            wait.next()?;
        }
        let mut ended = Vec::new();
        for (run, step, reason) in over {
            self.db.execute(format!(
                "UPDATE run_step SET state='sending' WHERE run={run} AND number={step}"
            ))?;
            ended.extend(self.close_step(run, step, Answer::Refused(reason), now)?);
        }
        tx.commit()?;
        for (order, _) in &orders {
            self.metrics.one(order.connector(), Count::Attempt);
        }
        self.count(ended);
        Ok(orders.into_iter().map(|(order, _)| order).collect())
    }

    /// Stores what became of a step that was sent, and goes on or stops.
    pub fn finish_step(
        &mut self,
        run: i64,
        step: i64,
        answer: Answer,
        now: Millis,
    ) -> Result<(), Error> {
        let tx = Transaction::begin(&self.db)?;
        let ended = self.close_step(run, step, answer, now)?;
        tx.commit()?;
        self.count(ended);
        Ok(())
    }

    fn count(&self, ended: impl IntoIterator<Item = Ended>) {
        for Ended(action, count) in ended {
            self.metrics.one(connector_of(&action), count);
        }
    }

    /// Returns the step if it is over. The caller counts it after the commit.
    fn close_step(
        &self,
        run: i64,
        step: i64,
        answer: Answer,
        now: Millis,
    ) -> Result<Option<Ended>, Error> {
        let mut row = self.db.prepare(
            "SELECT attempts,keep_going,run.state,incident,coalesce(give_up_at,0),coalesce(action,'')
             FROM run_step
             JOIN run ON run.number=run WHERE run=? AND run_step.number=?
             AND run_step.state='sending'",
        )?;
        row.bind((1, run))?;
        row.bind((2, step))?;
        if row.next()? != sqlite::State::Row {
            return Ok(None);
        }
        let attempts = u32::try_from(row.read::<i64, _>(0)?).unwrap_or(u32::MAX);
        let keep_going = row.read::<i64, _>(1)? != 0;
        let running = value::<RunState>(&row.read::<String, _>(2)?)? == RunState::Running;
        let incident = row.read(3)?;
        let give_up_at = row.read(4)?;
        let action = row.read(5)?;
        drop(row);

        let (state, reason) = match answer {
            Answer::Done => (StepState::Done, None),
            Answer::Later(reason, asked) => match retry::again(attempts, asked, now, give_up_at) {
                Some(due) => {
                    self.mark(run, step, StepState::Pending, Some(reason), due)?;
                    return Ok(None);
                }
                None => (StepState::Failed, Some(reason)),
            },
            Answer::Refused(reason) => (StepState::Failed, Some(reason)),
            Answer::Unknown(reason) => (StepState::Unknown, Some(reason)),
        };
        self.mark(run, step, state, reason, now)?;
        self.note(run, step, state, reason, &Actor::Playbook.into(), now)?;
        let ended = Some(Ended(
            action,
            match state {
                StepState::Done => Count::StepDone,
                StepState::Unknown => Count::StepUnknown,
                _ => Count::StepFailed,
            },
        ));
        if !running {
            return Ok(ended);
        }
        if state == StepState::Done || state == StepState::Failed && keep_going {
            self.advance(run, incident, now)?;
            return Ok(ended);
        }
        self.end(run, RunState::Stopped, now)?;
        if !self.is_undo(run)? {
            self.put(incident, State::Waiting, None, &Actor::Playbook.into(), now)?;
        }
        Ok(ended)
    }

    /// Steps that were sent when the server stopped. Called once at the start.
    pub fn interrupt_steps(&mut self, now: Millis) -> Result<(), Error> {
        let tx = Transaction::begin(&self.db)?;
        let ended = self.interrupt(now)?;
        tx.commit()?;
        self.count(ended);
        Ok(())
    }

    /// The caller has a transaction.
    pub(super) fn interrupt(&self, now: Millis) -> Result<Vec<Ended>, Error> {
        let mut rows = self
            .db
            .prepare("SELECT run,number FROM run_step WHERE state='sending'")?;
        let mut sent: Vec<(i64, i64)> = Vec::new();
        while rows.next()? == sqlite::State::Row {
            sent.push((rows.read(0)?, rows.read(1)?));
        }
        drop(rows);
        let mut ended = Vec::new();
        for (run, step) in sent {
            let answer = Answer::Unknown(Reason::Interrupted);
            ended.extend(self.close_step(run, step, answer, now)?);
        }
        Ok(ended)
    }

    /// Ends the runs whose incident happened again, or stayed quiet for long
    /// enough. An event that is not evaluated yet can still be a new one.
    pub fn settle_runs(&mut self, now: Millis) -> Result<(), Error> {
        let tx = Transaction::begin(&self.db)?;
        let mut rows = self.db.prepare(
            "SELECT run.number,incident,last_at>watched_from FROM run
             JOIN incident ON incident.number=incident
             WHERE run.state='watching' AND (last_at>watched_from OR (
                 (SELECT as_of FROM evaluated)>=watched_from+quiet_for
                 AND NOT EXISTS(SELECT 1 FROM raw WHERE received_at<=watched_from+quiet_for
                     AND seq>(SELECT coalesce(max(seq),0) FROM progress))
                 AND NOT EXISTS(SELECT 1 FROM event JOIN raw ON raw.seq=event.seq
                     WHERE event.seq>(SELECT seq FROM evaluated)
                     AND received_at<=watched_from+quiet_for)))",
        )?;
        let mut over: Vec<(i64, i64, bool)> = Vec::new();
        while rows.next()? == sqlite::State::Row {
            over.push((rows.read(0)?, rows.read(1)?, rows.read::<i64, _>(2)? != 0));
        }
        drop(rows);
        for (run, incident, again) in over {
            if again {
                self.end(run, RunState::Recurred, now)?;
                self.put(incident, State::Waiting, None, &Actor::Playbook.into(), now)?;
            } else {
                self.complete(run, incident, now)?;
            }
        }
        tx.commit()
    }

    /// What a person says about the step that a run is at. The decision has
    /// passed [`Decision::check`].
    pub fn decide_step(
        &mut self,
        incident: i64,
        run: i64,
        step: i64,
        decision: Decision,
        by: &By,
        now: Millis,
    ) -> Result<Handled, Error> {
        let tx = Transaction::begin(&self.db)?;
        let mut row = self.db.prepare(format!(
            "SELECT run.state,step.state,action IS NULL,step.number={CURRENT},
                 run.number=(SELECT max(number) FROM run AS other WHERE other.incident=run.incident),
                 incident.state,run.undoes IS NOT NULL FROM run
             JOIN run_step AS step ON step.run=run.number
             JOIN incident ON incident.number=incident
             WHERE incident=? AND run.number=? AND step.number=?"
        ))?;
        row.bind((1, incident))?;
        row.bind((2, run))?;
        row.bind((3, step))?;
        if row.next()? != sqlite::State::Row {
            return Ok(Handled::Unknown);
        }
        let run_state: RunState = value(&row.read::<String, _>(0)?)?;
        let state: StepState = value(&row.read::<String, _>(1)?)?;
        let manual = row.read::<i64, _>(2)? != 0;
        let current = row.read::<Option<i64>, _>(3)? == Some(1) && row.read::<i64, _>(4)? == 1;
        let undo = row.read::<i64, _>(6)? != 0;
        let open = undo || value::<State>(&row.read::<String, _>(5)?)? != State::Resolved;
        drop(row);
        let possible = match run_state {
            RunState::Running => manual && decision.to == StepState::Done,
            RunState::Stopped => {
                manual || state != StepState::Pending || decision.to == StepState::Pending
            }
            _ => false,
        };
        if state != decision.from || !current || !open || !possible {
            return Ok(Handled::Elsewhere);
        }
        self.mark(run, step, decision.to, None, now)?;
        self.db.execute(format!(
            "UPDATE run_step SET attempts=0,give_up_at=NULL WHERE run={run} AND number={step}"
        ))?;
        self.note(run, step, decision.to, None, by, now)?;
        if run_state == RunState::Stopped {
            self.db.execute(format!(
                "UPDATE run SET state='running',ended_at=NULL WHERE number={run}"
            ))?;
            if !undo {
                self.put(incident, State::Running, None, &by.without_note(), now)?;
            }
        }
        self.advance(run, incident, now)?;
        tx.commit()?;
        Ok(Handled::Done)
    }

    /// A person took the incident back or resolved it. The caller has a
    /// transaction.
    pub(super) fn halt_run(&self, incident: i64, to: State, now: Millis) -> Result<(), Error> {
        let Some((run, state)) = self.active_run(incident)? else {
            return Ok(());
        };
        if self.is_undo(run)? {
            return Ok(());
        }
        let ended = if state == RunState::Watching && to == State::Resolved {
            RunState::Finished
        } else {
            RunState::Stopped
        };
        self.end(run, ended, now)
    }

    /// Goes on after a step. After the last one, the watch begins.
    fn advance(&self, run: i64, incident: i64, now: Millis) -> Result<(), Error> {
        let mut row = self.db.prepare(format!(
            "SELECT {CURRENT} IS NULL,quiet_for IS NULL FROM run WHERE number=?"
        ))?;
        row.bind((1, run))?;
        row.next()?;
        let (over, unwatched) = (row.read::<i64, _>(0)? != 0, row.read::<i64, _>(1)? != 0);
        drop(row);
        if !over {
            return Ok(());
        }
        if unwatched {
            return self.complete(run, incident, now);
        }
        self.db.execute(format!(
            "UPDATE run SET state='watching',watched_from={now} WHERE number={run}"
        ))?;
        Ok(())
    }

    /// The end of a run that went well. Whether the incident was a real one is
    /// for a person to say.
    fn complete(&self, run: i64, incident: i64, now: Millis) -> Result<(), Error> {
        self.end(run, RunState::Finished, now)?;
        if self.is_undo(run)? {
            return Ok(());
        }
        let verdict = Some(Verdict::Undecided);
        self.put(
            incident,
            State::Resolved,
            verdict,
            &Actor::Playbook.into(),
            now,
        )
    }

    pub(super) fn end(&self, run: i64, state: RunState, now: Millis) -> Result<(), Error> {
        let mut update = self
            .db
            .prepare("UPDATE run SET state=?,ended_at=? WHERE number=?")?;
        update.bind((1, text(&state)?.as_str()))?;
        update.bind((2, now))?;
        update.bind((3, run))?;
        update.next()?;
        Ok(())
    }

    /// Such a run leaves the state of the incident alone.
    fn is_undo(&self, run: i64) -> Result<bool, Error> {
        let mut row = self
            .db
            .prepare("SELECT 1 FROM run WHERE number=? AND undoes IS NOT NULL")?;
        row.bind((1, run))?;
        Ok(row.next()? == sqlite::State::Row)
    }

    pub(super) fn active_run(&self, incident: i64) -> Result<Option<(i64, RunState)>, Error> {
        let mut row = self.db.prepare(
            "SELECT number,state FROM run WHERE incident=? AND state IN ('running','watching')",
        )?;
        row.bind((1, incident))?;
        Ok(match row.next()? {
            sqlite::State::Row => Some((row.read(0)?, value(&row.read::<String, _>(1)?)?)),
            sqlite::State::Done => None,
        })
    }

    fn mark(
        &self,
        run: i64,
        step: i64,
        state: StepState,
        reason: Option<Reason>,
        due: Millis,
    ) -> Result<(), Error> {
        let mut update = self
            .db
            .prepare("UPDATE run_step SET state=?,reason=?,due_at=? WHERE run=? AND number=?")?;
        update.bind((1, text(&state)?.as_str()))?;
        update.bind((2, reason.map(|one| one.to_string()).as_deref()))?;
        update.bind((3, due))?;
        update.bind((4, run))?;
        update.bind((5, step))?;
        update.next()?;
        Ok(())
    }

    fn note(
        &self,
        run: i64,
        step: i64,
        state: StepState,
        reason: Option<Reason>,
        by: &By,
        now: Millis,
    ) -> Result<(), Error> {
        let mut insert = self.db.prepare(
            "INSERT INTO run_change(run,at,actor,step,state,reason,actor_name,note)
             VALUES(?,?,?,?,?,?,?,?)",
        )?;
        insert.bind((1, run))?;
        insert.bind((2, now))?;
        insert.bind((3, text(&by.actor)?.as_str()))?;
        insert.bind((4, step))?;
        insert.bind((5, text(&state)?.as_str()))?;
        insert.bind((6, reason.map(|one| one.to_string()).as_deref()))?;
        insert.bind((7, by.name.as_deref()))?;
        insert.bind((8, by.note.as_deref()))?;
        insert.next()?;
        Ok(())
    }

    /// The last runs of an incident, oldest first.
    pub fn runs(&self, incident: i64, limit: usize) -> Result<Vec<Run>, Error> {
        let mut rows = self.db.prepare(
            "SELECT number,playbook,state,quiet_for,started_at,watched_from,ended_at,automatic,
                 undoes,actor,actor_name,note FROM run WHERE incident=? ORDER BY number DESC LIMIT ?",
        )?;
        rows.bind((1, incident))?;
        rows.bind((2, count(limit)))?;
        let mut runs = Vec::new();
        while rows.next()? == sqlite::State::Row {
            let number = rows.read(0)?;
            runs.push(Run {
                number,
                playbook: rows.read(1)?,
                state: value(&rows.read::<String, _>(2)?)?,
                quiet_for: rows.read(3)?,
                started_at: rows.read(4)?,
                watched_from: rows.read(5)?,
                ended_at: rows.read(6)?,
                automatic: rows.read::<i64, _>(7)? != 0,
                undoes: rows.read(8)?,
                actor: value(&rows.read::<String, _>(9)?)?,
                name: rows.read(10)?,
                note: rows.read(11)?,
                steps: self.run_steps(number)?,
                changes: self.run_changes(number)?,
            });
        }
        runs.reverse();
        Ok(runs)
    }

    fn run_steps(&self, run: i64) -> Result<Vec<RunStep>, Error> {
        let mut rows = self.db.prepare(
            "SELECT number,body,keep_going,state,reason,
                 iif(waits,due_at,NULL),iif(waits,give_up_at,NULL)
             FROM (SELECT *,state='pending' AND reason IS NOT NULL
                       AND (SELECT state FROM run WHERE number=run)='running' AS waits
                   FROM run_step WHERE run=?) ORDER BY number",
        )?;
        rows.bind((1, run))?;
        let mut steps = Vec::new();
        while rows.next()? == sqlite::State::Row {
            steps.push(RunStep {
                number: rows.read(0)?,
                task: serde_json::from_str(&rows.read::<String, _>(1)?)?,
                keep_going: rows.read::<i64, _>(2)? != 0,
                state: value(&rows.read::<String, _>(3)?)?,
                reason: rows.read(4)?,
                next_at: rows.read(5)?,
                give_up_at: rows.read(6)?,
            });
        }
        Ok(steps)
    }

    fn run_changes(&self, run: i64) -> Result<Vec<StepChange>, Error> {
        let mut rows = self.db.prepare(
            "SELECT at,actor,step,state,reason,actor_name,note FROM run_change
             WHERE run=? ORDER BY seq",
        )?;
        rows.bind((1, run))?;
        let mut changes = Vec::new();
        while rows.next()? == sqlite::State::Row {
            changes.push(StepChange {
                at: rows.read(0)?,
                actor: value(&rows.read::<String, _>(1)?)?,
                step: rows.read(2)?,
                state: value(&rows.read::<String, _>(3)?)?,
                reason: rows.read(4)?,
                name: rows.read(5)?,
                note: rows.read(6)?,
            });
        }
        Ok(changes)
    }

    pub(super) fn progress_of(&self, incident: i64) -> Result<Option<Progress>, Error> {
        let mut row = self.db.prepare(
            "SELECT playbook,state,
                 (SELECT count(*) FROM run_step WHERE run=run.number AND state='done'),
                 (SELECT count(*) FROM run_step WHERE run=run.number),undoes IS NOT NULL
             FROM run WHERE incident=? ORDER BY number DESC LIMIT 1",
        )?;
        row.bind((1, incident))?;
        if row.next()? != sqlite::State::Row {
            return Ok(None);
        }
        Ok(Some(Progress {
            playbook: row.read(0)?,
            state: value(&row.read::<String, _>(1)?)?,
            done: row.read(2)?,
            steps: row.read(3)?,
            undo: row.read::<i64, _>(4)? != 0,
        }))
    }
}
