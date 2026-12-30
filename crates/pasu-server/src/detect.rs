//! Correlation over a window of events. The only module that uses chainette.

use serde::{Deserialize, Serialize};

use crate::event::{Event, Millis};

/// The rules of all connectors, ready to run.
pub struct Detector {}

#[derive(Debug)]
pub struct RuleError(pub String);

/// A match of a rule.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Match {
    /// Changes when the first event of a group leaves the window or an
    /// earlier one arrives late. Compare results with [`same_result`].
    pub id: String,
    pub rule: String,
    pub rule_version: u32,
    pub kind: String,
    pub entity: String,
    pub at: Millis,
    /// Ids of the events it rests on, sorted.
    pub events: Vec<String>,
}

/// A match that a later event can still prevent or change.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Candidate {
    pub rule: String,
    pub events: Vec<String>,
    /// When it is decided.
    pub until: Millis,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Evaluation {
    pub matches: Vec<Match>,
    pub candidates: Vec<Candidate>,
    /// Rules that were not evaluated, with the reason. Not the same as no match.
    pub skipped: Vec<(String, String)>,
    /// Events left out because they were invalid, with the reason.
    pub invalid_events: Vec<String>,
}

impl Detector {
    /// `rules` holds the name and the text of each rule file.
    pub fn new(_rules: &[(String, String)]) -> Result<Self, RuleError> {
        unimplemented!()
    }

    /// The kinds of events that the rules use.
    #[must_use]
    pub fn kinds(&self) -> &[String] {
        unimplemented!()
    }

    /// Evaluates the events of the window. Absence is decided up to `as_of`.
    pub fn evaluate(&self, _events: &[Event], _as_of: Millis) -> Result<Evaluation, RuleError> {
        unimplemented!()
    }
}

/// Whether two matches are one result: the same rule, and an event in common.
#[must_use]
pub fn same_result(_a: &Match, _b: &Match) -> bool {
    unimplemented!()
}
