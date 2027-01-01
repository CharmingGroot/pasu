//! The numbers of a period, joined with what is configured.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::correlate::Correlation;
use crate::event::Millis;
use crate::ingest::Source;
use crate::normalize::Group;
use crate::retry::{Hold, Lines};
use crate::store::{Bars, Flow, IncidentTotal, StateCount, Totals, TALLY_PERIOD};

const MINUTE: Millis = 60 * 1000;
const HOUR: Millis = 60 * MINUTE;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Period {
    Hour,
    #[default]
    Day,
    Week,
}

impl Period {
    /// The period in parts. It starts where a counted one starts, so the last
    /// part can be shorter than the others.
    #[must_use]
    pub fn bars(self, now: Millis) -> Bars {
        let (length, width) = match self {
            Self::Hour => (HOUR, TALLY_PERIOD),
            Self::Day => (24 * HOUR, 30 * MINUTE),
            Self::Week => (7 * 24 * HOUR, 3 * HOUR),
        };
        let since = now.saturating_sub(length);
        Bars {
            since: since - since.rem_euclid(TALLY_PERIOD),
            width,
            count: usize::try_from(length / width).unwrap_or(0) + 1,
        }
    }
}

#[derive(Debug, Serialize)]
pub struct Overview {
    /// Events are counted by receipt from this time.
    pub since: Millis,
    pub now: Millis,
    /// The time that one of the `bars` covers. The first starts at `since`.
    pub bar_width: Millis,
    /// Every connector that `flows` names.
    pub connectors: Vec<ConnectorTotal>,
    pub flows: Vec<Flow>,
    pub rules: Vec<RuleTotal>,
    pub incidents: IncidentTotal,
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
    /// It takes no steps of playbooks, so they wait.
    pub held: Option<Hold>,
}

#[derive(Debug, Serialize)]
pub struct RuleTotal {
    pub name: String,
    pub reads: Vec<String>,
    pub creates: Option<String>,
    /// Findings with an event since the start of the period.
    pub findings: i64,
    /// The same findings, by the time of their last event.
    pub bars: Vec<i64>,
    pub incidents: StateCount,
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
        lines: &Lines,
        mut totals: Totals,
        bars: Bars,
        now: Millis,
        started_at: Millis,
    ) -> Self {
        let mut connectors: BTreeMap<String, ConnectorTotal> = BTreeMap::new();
        // One for assets sends no events.
        let of_events = |(_, one): &(&String, &Source)| one.connector.assets().is_none();
        for (name, source) in sources.iter().filter(of_events) {
            let last = totals.last_received.get(name).copied();
            let one = ConnectorTotal {
                name: name.clone(),
                version: Some(source.connector.version().to_owned()),
                group: source.connector.group(),
                kinds: source.connector.kinds().to_vec(),
                quarantined: 0,
                last_received_at: last,
                silent: source.is_silent(last, started_at, now),
                held: lines.hold(name),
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
                    held: None,
                });
            one.quarantined = totals.quarantined.get(name).copied().unwrap_or(0);
        }

        let mut status = correlation.status();
        let skipped: BTreeMap<String, String> = status.skipped.drain(..).collect();
        let rules = correlation
            .rules()
            .into_iter()
            .map(|rule| (totals.findings.remove(&rule.name), rule))
            .map(|(findings, rule)| RuleTotal {
                findings: findings.iter().flatten().sum(),
                bars: findings.unwrap_or_else(|| vec![0; bars.count]),
                incidents: totals
                    .incidents_by_rule
                    .remove(&rule.name)
                    .unwrap_or_default(),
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
            since: bars.since,
            now,
            bar_width: bars.width,
            connectors: connectors.into_values().collect(),
            flows: totals.flows,
            rules,
            incidents: totals.incidents,
            evaluated: status.as_of,
            incomplete: status.incomplete,
        }
    }
}
