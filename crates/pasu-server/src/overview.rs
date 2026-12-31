//! The numbers of a period, joined with what is configured.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::correlate::Correlation;
use crate::event::Millis;
use crate::ingest::Source;
use crate::normalize::Group;
use crate::store::{Flow, Totals, TALLY_PERIOD};

const HOUR: Millis = 60 * 60 * 1000;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Period {
    Hour,
    #[default]
    Day,
    Week,
}

impl Period {
    /// The start of the period, moved back to the start of a counted one.
    #[must_use]
    pub fn start(self, now: Millis) -> Millis {
        let length = match self {
            Self::Hour => HOUR,
            Self::Day => 24 * HOUR,
            Self::Week => 7 * 24 * HOUR,
        };
        let start = now.saturating_sub(length);
        start - start.rem_euclid(TALLY_PERIOD)
    }
}

#[derive(Debug, Serialize)]
pub struct Overview {
    /// Events are counted by receipt from this time.
    pub since: Millis,
    pub now: Millis,
    /// Every connector that `flows` names.
    pub connectors: Vec<ConnectorTotal>,
    pub flows: Vec<Flow>,
    pub rules: Vec<RuleTotal>,
    /// The time of the last evaluation, which `waiting` and `candidates`
    /// belong to.
    pub evaluated: Option<Millis>,
    /// Why the last evaluation did not cover everything.
    pub incomplete: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct ConnectorTotal {
    pub name: String,
    /// `None` for a connector that is no longer configured.
    pub version: Option<String>,
    pub group: Group,
    /// The kinds that its rules can give.
    pub kinds: Vec<String>,
    pub quarantined: i64,
    pub last_received_at: Option<Millis>,
    /// Nothing arrived for longer than the configuration allows, or since the
    /// start of the server if that is later.
    pub silent: bool,
}

#[derive(Debug, Serialize)]
pub struct RuleTotal {
    pub name: String,
    pub reads: Vec<String>,
    pub creates: Option<String>,
    /// Findings with an event since the start of the period.
    pub findings: i64,
    /// Entities with an event that a match can still use.
    pub waiting: usize,
    /// Matches that a later event can still prevent.
    pub candidates: usize,
    /// Why the rule was not evaluated. Not the same as no match.
    pub skipped: Option<String>,
}

impl Overview {
    #[must_use]
    pub fn new(
        sources: &BTreeMap<String, Source>,
        correlation: &Correlation,
        mut totals: Totals,
        since: Millis,
        now: Millis,
        started_at: Millis,
    ) -> Self {
        let mut connectors: BTreeMap<String, ConnectorTotal> = BTreeMap::new();
        for (name, source) in sources {
            let last = totals.last_received.get(name).copied();
            let quiet = now.saturating_sub(last.unwrap_or(started_at).max(started_at));
            let one = ConnectorTotal {
                name: name.clone(),
                version: Some(source.connector.version().to_owned()),
                group: source.connector.group(),
                kinds: source.connector.kinds().to_vec(),
                quarantined: 0,
                last_received_at: last,
                silent: source.silent_after.is_some_and(|limit| quiet > limit),
            };
            connectors.insert(name.clone(), one);
        }
        let named = totals.flows.iter().map(|flow| &flow.connector);
        for name in named.chain(totals.quarantined.keys()) {
            let one = connectors
                .entry(name.clone())
                .or_insert_with(|| ConnectorTotal {
                    name: name.clone(),
                    version: None,
                    group: Group::Custom,
                    kinds: Vec::new(),
                    quarantined: 0,
                    last_received_at: totals.last_received.get(name).copied(),
                    silent: false,
                });
            one.quarantined = totals.quarantined.get(name).copied().unwrap_or(0);
        }

        let mut status = correlation.status();
        let skipped: BTreeMap<String, String> = status.skipped.drain(..).collect();
        let rules = correlation
            .rules()
            .into_iter()
            .map(|rule| RuleTotal {
                findings: totals.findings.remove(&rule.name).unwrap_or(0),
                waiting: status.waiting.get(&rule.name).copied().unwrap_or(0),
                candidates: status
                    .candidates
                    .iter()
                    .filter(|one| one.rule == rule.name)
                    .count(),
                skipped: skipped.get(&rule.name).cloned(),
                name: rule.name,
                reads: rule.reads,
                creates: rule.creates,
            })
            .collect();
        Self {
            since,
            now,
            connectors: connectors.into_values().collect(),
            flows: totals.flows,
            rules,
            evaluated: status.as_of,
            incomplete: status.incomplete,
        }
    }
}
