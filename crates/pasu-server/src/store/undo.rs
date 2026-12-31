//! Taking back what a playbook had connectors do. This is a run of its own,
//! and the incident stays as it is: it can be resolved by then.

use super::runs::NewStep;
use super::{Error, Store, Transaction};
use crate::event::Millis;
use crate::incident::By;
use crate::playbook::{Playbooks, Task, Undo};

/// Other incidents that are named at most.
const MAX_ALSO: usize = 5;

pub(super) const TABLES: &str = "
    ALTER TABLE run ADD COLUMN undoes INTEGER REFERENCES run(number);
    CREATE UNIQUE INDEX run_by_undone ON run(undoes) WHERE undoes IS NOT NULL;
    ALTER TABLE run_step ADD COLUMN undoes TEXT;
    CREATE INDEX run_step_by_action ON run_step(action) WHERE action IS NOT NULL;
";

impl Store {
    /// What can be taken back now, of the last `limit` runs. The newest first.
    pub fn undos(
        &self,
        incident: i64,
        playbooks: &Playbooks,
        limit: usize,
    ) -> Result<Vec<Undo>, Error> {
        if self.active_run(incident)?.is_some() {
            return Ok(Vec::new());
        }
        let runs = self.runs(incident, limit)?;
        let mut undos = Vec::new();
        for run in runs.iter().rev() {
            if runs.iter().any(|other| other.undoes == Some(run.number)) {
                continue;
            }
            let Some(mut undo) = playbooks.undo(run) else {
                continue;
            };
            for step in &mut undo.steps {
                step.also = self.others_with(incident, &step.undone, &step.task)?;
            }
            undos.push(undo.sealed());
        }
        Ok(undos)
    }

    /// Other incidents whose playbook did the same to one of these targets, and
    /// did not take it back.
    fn others_with(&self, incident: i64, undone: &str, task: &Task) -> Result<Vec<i64>, Error> {
        let Task::Action { values, .. } = task else {
            return Ok(Vec::new());
        };
        let mut rows = self.db.prepare(
            "SELECT DISTINCT incident FROM run_step
             JOIN run ON run.number=run_step.run
             JOIN json_each(body,'$.values') AS mine
             WHERE action=? AND run_step.state IN ('done','unknown')
             AND run.undoes IS NULL AND incident<>?
             AND mine.value IN (SELECT value FROM json_each(?))
             AND NOT EXISTS(SELECT 1 FROM run AS back
                 WHERE back.undoes=run.number AND back.state='finished')
             ORDER BY incident LIMIT ?",
        )?;
        rows.bind((1, undone))?;
        rows.bind((2, incident))?;
        rows.bind((3, serde_json::to_string(values)?.as_str()))?;
        rows.bind((4, super::count(MAX_ALSO)))?;
        let mut others = Vec::new();
        while rows.next()? == sqlite::State::Row {
            others.push(rows.read(0)?);
        }
        Ok(others)
    }

    /// Begins what a person approved. The caller has it from [`Store::undos`]
    /// and has kept the store since.
    pub fn start_undo(
        &mut self,
        incident: i64,
        undo: &Undo,
        by: &By,
        now: Millis,
    ) -> Result<(), Error> {
        let tx = Transaction::begin(&self.db)?;
        let run = self.insert_run(incident, &undo.playbook, None, Some(undo.run), by, now)?;
        let steps = undo.steps.iter().map(|step| NewStep {
            task: &step.task,
            keep_going: false,
            undoes: Some((undo.run, step.step)),
        });
        self.insert_steps(run, steps)?;
        tx.commit()
    }
}
