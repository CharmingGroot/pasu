//! What a person works on: results of the rules about one entity, close in
//! time, with a state.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::event::{Millis, Severity};
use crate::run::Progress;

/// A result joins an open incident of its entity when at most this much time
/// is between them.
pub const JOIN_WITHIN: Millis = 60 * 60 * 1000;
/// Values of one field that an incident names. A list has no room for more.
pub const NAMED: usize = 3;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum State {
    /// A person has to do something.
    Waiting,
    Running,
    /// The end: what happens afterwards is a new incident.
    Resolved,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    TruePositive,
    FalsePositive,
    Undecided,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Actor {
    /// A correlation rule opened the incident.
    Rule,
    Person,
    /// A step of a playbook, or the watch after the last one.
    Playbook,
}

/// A change of the state or, of a resolved incident, of the verdict.
#[derive(Clone, Copy, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Step {
    /// The state that the sender saw. In another state nothing is changed.
    pub from: State,
    #[serde(rename = "state")]
    pub to: State,
    #[serde(default)]
    pub verdict: Option<Verdict>,
}

impl Step {
    /// Why no incident can take this step.
    pub fn check(&self) -> Result<(), &'static str> {
        match (self.from, self.to, self.verdict) {
            (_, State::Resolved, None) => Err("a resolved incident needs a verdict"),
            (_, State::Resolved, Some(_)) => Ok(()),
            (State::Resolved, ..) => Err("a resolved incident is not opened again"),
            (_, _, Some(_)) => Err("only a resolved incident has a verdict"),
            (from, to, None) if from == to => Err("the incident is in this state already"),
            _ => Ok(()),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Incident {
    pub number: i64,
    pub entity: String,
    /// The highest severity of its events.
    pub severity: Severity,
    pub state: State,
    pub state_since: Millis,
    pub verdict: Option<Verdict>,
    pub first_at: Millis,
    pub last_at: Millis,
    pub opened_at: Millis,
    /// The resolved incident of the same entity and rule before this one.
    pub previous: Option<i64>,
    /// The rules that found it, in the order they did.
    pub rules: Vec<String>,
    pub event_count: i64,
    /// What its events are about, by the field that names it.
    pub targets: BTreeMap<String, Named>,
    /// How many events of each kind it has.
    pub kinds: BTreeMap<String, i64>,
    /// The last run of a playbook.
    pub run: Option<Progress>,
}

/// The values of one field, those of the most events first.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct Named {
    /// At most [`NAMED`] of them.
    pub values: Vec<String>,
    /// How many there are.
    pub count: i64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Change {
    pub at: Millis,
    pub actor: Actor,
    pub state: State,
    pub verdict: Option<Verdict>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_these_steps_are_possible() {
        use State::{Resolved, Running, Waiting};
        let verdict = Some(Verdict::Undecided);
        let possible = |from, to, verdict| Step { from, to, verdict }.check().is_ok();
        for from in [Waiting, Running, Resolved] {
            assert!(possible(from, Resolved, verdict));
            assert!(!possible(from, Resolved, None));
            for to in [Waiting, Running] {
                assert_eq!(possible(from, to, None), from != to && from != Resolved);
                assert!(!possible(from, to, verdict));
            }
        }
    }
}
