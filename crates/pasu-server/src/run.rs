//! A playbook at work on one incident. Its steps are a copy: a later change of
//! the playbook does not reach them.

use serde::{Deserialize, Serialize};

use crate::event::Millis;
use crate::incident::Actor;
use crate::playbook::{Target, Task};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RunState {
    Running,
    /// All steps are over. Something new now means that they did not help.
    Watching,
    /// A step failed, or a person took the incident back.
    Stopped,
    Recurred,
    Finished,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StepState {
    Pending,
    Sending,
    Done,
    Failed,
    /// Sent, but not known whether it was carried out. Only a person can say
    /// what happens next.
    Unknown,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Run {
    pub number: i64,
    pub playbook: String,
    /// Started without a person.
    pub automatic: bool,
    /// Who approved it, or the playbook itself.
    pub actor: Actor,
    pub name: Option<String>,
    pub note: Option<String>,
    /// The run whose steps this one takes back.
    pub undoes: Option<i64>,
    pub state: RunState,
    pub quiet_for: Option<Millis>,
    pub started_at: Millis,
    pub watched_from: Option<Millis>,
    pub ended_at: Option<Millis>,
    pub steps: Vec<RunStep>,
    /// What became of the steps, oldest first.
    pub changes: Vec<StepChange>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct RunStep {
    /// Counts from 1.
    pub number: i64,
    #[serde(flatten)]
    pub task: Task,
    pub keep_going: bool,
    pub state: StepState,
    /// Why the last attempt was not successful, or why there was none yet.
    pub reason: Option<String>,
    /// Of a step that waits for its connector: the next attempt.
    pub next_at: Option<Millis>,
    /// Of the same step: the last one.
    pub give_up_at: Option<Millis>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct StepChange {
    pub at: Millis,
    pub actor: Actor,
    pub name: Option<String>,
    pub note: Option<String>,
    pub step: i64,
    pub state: StepState,
    pub reason: Option<String>,
}

/// An automatic playbook that was not started. A person decides now.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct Held {
    pub at: Millis,
    pub reason: HeldBecause,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HeldBecause {
    /// A person had stopped all of them.
    Stopped,
    /// More than one is automatic here.
    Several,
    /// It was started as often as it may be in one hour.
    Limit,
    /// One of its steps cannot be done.
    NotReady,
}

/// The last run of an incident, for a list.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Progress {
    pub playbook: String,
    pub state: RunState,
    /// It takes back what another run did.
    pub undo: bool,
    pub done: i64,
    pub steps: i64,
}

/// What a person says about a step.
#[derive(Clone, Copy, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Decision {
    /// The state that the sender saw. In another state nothing is changed.
    pub from: StepState,
    /// `done`, or `pending` to do it (again) and go on from there.
    #[serde(rename = "state")]
    pub to: StepState,
}

impl Decision {
    /// Why no step can be changed like this.
    pub fn check(&self) -> Result<(), &'static str> {
        use StepState::{Done, Failed, Pending, Unknown};
        match (self.from, self.to) {
            (Pending | Failed | Unknown, Done | Pending) => Ok(()),
            _ => Err("a waiting, failed or unknown step becomes done or pending"),
        }
    }
}

/// A step that has to be sent.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Order {
    /// The same for every attempt of the step.
    pub id: String,
    pub incident: i64,
    pub run: i64,
    pub step: i64,
    pub action: String,
    pub target: Target,
    pub values: Vec<String>,
    /// The id that the step to take back was sent with.
    pub undoes: Option<String>,
}

impl Order {
    #[must_use]
    pub fn connector(&self) -> &str {
        connector_of(&self.action)
    }
}

/// The connector of an action like `identity.lock-user`.
#[must_use]
pub fn connector_of(action: &str) -> &str {
    action.split_once('.').map_or(action, |(name, _)| name)
}
