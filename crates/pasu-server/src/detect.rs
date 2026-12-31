//! Correlation over a window of events. The only module that uses chainette.
//!
//! # What a rule can refer to
//!
//! | Name in a rule | Content |
//! |---|---|
//! | `kind` | [`Class::kind`](crate::event::Class::kind) |
//! | `entity` | [`Event::entity`] |
//! | `tag` | the ATT&CK technique ids |
//! | `host`, `user`, `process`, `src_ip`, `dst_ip`, `run` | the field of the subject, if known |
//! | `connector` | the name of the connector |
//! | `severity` | a number from 0 (info) to 4 (critical) |
//! | `values.NAME` | the value `NAME` of the connector |
//!
//! Only names from [`Event::values`] contain the prefix `values.`, so a
//! connector cannot replace a field of the subject.
//!
//! The connector is a value and not the `source` of the engine. The engine
//! takes events with the same `source` for one record and counts them once: a
//! rule for three failures would never match the failures of one connector.
//!
//! # The start of the window
//!
//! A rule for something that did not happen before an event also matches if
//! that something is older than the window. [`Detector::evaluate_window`]
//! leaves such matches out and is the function to use for a part of the stored
//! events. [`Detector::evaluate`] takes the given events for everything there is.

mod checks;
mod division;
mod impact;
mod rules;

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fmt;

use chainette::{Correlator, Event as Input, Number, Timestamp};
use serde::{Deserialize, Serialize};

pub use checks::{check, Fact, Oddity};
pub use division::{divide, Continued, Division};
pub use impact::Uses;

use crate::event::{Event, Millis, Severity, Value};
use rules::Facts;

/// Added to the longest time of the rules by [`Detector::window`]. A decided
/// match stays in the window for this long, so two evaluations must not be
/// further apart.
pub const WINDOW_MARGIN: Millis = 10 * 60 * 1000;

/// Comparisons that one rule can require in one evaluation.
const MAX_COMPARISONS: u64 = 1_000_000;

/// The rules of all connectors, ready to run.
#[derive(Debug)]
pub struct Detector {
    correlator: Correlator,
    facts: Facts,
}

#[derive(Debug)]
pub struct RuleError(pub String);

impl fmt::Display for RuleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for RuleError {}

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
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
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

/// What a rule uses and creates.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuleInfo {
    pub name: String,
    /// The kinds of its events, in the order of the rule.
    pub reads: Vec<String>,
    /// The kind of a match. `None` for a rule that only names a cause.
    pub creates: Option<String>,
    /// The name of the rule file.
    pub file: String,
}

/// An event, or a match of another rule, that a rule waits with.
#[derive(Clone, Debug)]
pub struct Open<'a> {
    pub rule: &'a str,
    pub kind: &'a str,
    pub entity: String,
    /// The ids of the received events.
    pub events: &'a [String],
    /// The last time at which a match can use it.
    pub until: Millis,
}

impl Detector {
    /// `rules` holds the name and the text of each rule file. Without a file,
    /// nothing ever matches.
    pub fn new(rules: &[(String, String)]) -> Result<Self, RuleError> {
        let (correlator, facts) = rules::read(rules)?;
        Ok(Self {
            correlator: correlator
                .with_max_comparisons(MAX_COMPARISONS)
                .skip_invalid_events(),
            facts,
        })
    }

    /// The kinds of events that the enabled rules use, sorted. Kinds that a
    /// rule creates are not included, see [`Detector::created_kinds`].
    #[must_use]
    pub fn kinds(&self) -> &[String] {
        &self.facts.kinds
    }

    /// The kinds that the enabled rules create, sorted. If a connector also
    /// classifies events as one of them, these events have to be passed too.
    #[must_use]
    pub fn created_kinds(&self) -> &[String] {
        &self.facts.created_kinds
    }

    /// The enabled rules, sorted by name.
    #[must_use]
    pub fn rules(&self) -> Vec<RuleInfo> {
        let rules = self.facts.rules.iter();
        rules
            .map(|(name, fact)| RuleInfo {
                name: name.clone(),
                reads: fact.reads.clone(),
                creates: fact.creates.clone(),
                file: fact.file.clone(),
            })
            .collect()
    }

    /// What each rule can begin a match with: an event that does not need an
    /// earlier one, is not older than the time of the rule, and is in no match
    /// of the rule in `matches`. This does not tell how much of the rule is
    /// fulfilled.
    #[must_use]
    pub fn open<'a>(
        &'a self,
        events: &'a [Event],
        matches: &'a [Match],
        as_of: Millis,
    ) -> Vec<Open<'a>> {
        let mut readers: HashMap<&str, Vec<&str>> = HashMap::new();
        for (name, fact) in &self.facts.rules {
            for kind in &fact.begins {
                readers.entry(kind).or_default().push(name);
            }
        }
        let mut used: HashMap<&str, HashSet<&String>> = HashMap::new();
        for one in matches {
            used.entry(&one.rule).or_default().extend(&one.events);
        }
        let received = events.iter().filter_map(|event| {
            let kind = event.class.as_ref()?.kind.as_str();
            let ids = std::slice::from_ref(&event.id);
            Some((kind, event.entity()?, event.occurred_at, ids))
        });
        let created = matches.iter().map(|one| {
            (
                one.kind.as_str(),
                one.entity.clone(),
                one.at,
                &one.events[..],
            )
        });
        let mut open = Vec::new();
        for (kind, entity, at, ids) in received.chain(created) {
            for &rule in readers.get(kind).into_iter().flatten() {
                let reach = self.facts.rules[rule].reach;
                let is_used = |used: &HashSet<&String>| ids.iter().all(|id| used.contains(id));
                if reach > 0
                    && at >= as_of.saturating_sub(reach)
                    && !used.get(rule).is_some_and(is_used)
                {
                    open.push(Open {
                        rule,
                        kind,
                        entity: entity.clone(),
                        events: ids,
                        until: at.saturating_add(reach),
                    });
                }
            }
        }
        open
    }

    /// How far before `as_of` the events of an evaluation have to begin: an
    /// upper bound for the time that a match of any rule depends on, including
    /// the events of the rules before it in a chain, plus [`WINDOW_MARGIN`].
    ///
    /// If the last evaluation is longer ago than the margin, the events have to
    /// begin this long before the `as_of` of that evaluation.
    ///
    /// Two results have no bound. A `count` with a `span` continues as long as
    /// events follow each other, and `once` depends on the matches before. The
    /// window holds enough of them to match, and later matches of a group still
    /// have events in common.
    #[must_use]
    pub fn window(&self) -> Millis {
        self.facts.longest.saturating_add(WINDOW_MARGIN)
    }

    /// Evaluates all events there are. Absence is decided up to `as_of`.
    ///
    /// Events without a class or an entity are not used. The order of the
    /// events has no effect.
    pub fn evaluate(&self, events: &[Event], as_of: Millis) -> Result<Evaluation, RuleError> {
        self.evaluate_window(events, Millis::MIN, as_of)
    }

    /// Evaluates the events since `from`, if there can be earlier ones that are
    /// not in `events`.
    ///
    /// A result that an earlier event could have prevented is left out if it
    /// was decided so soon after `from` that this event could be missing. With
    /// the events of [`Detector::window`], an earlier evaluation reported it.
    pub fn evaluate_window(
        &self,
        events: &[Event],
        from: Millis,
        as_of: Millis,
    ) -> Result<Evaluation, RuleError> {
        let mut invalid = BTreeSet::new();
        let mut inputs = Vec::new();
        for event in events {
            match input(event) {
                Some(Ok(input)) => inputs.push(input),
                Some(Err(reason)) => {
                    invalid.insert(reason);
                }
                None => {}
            }
        }
        let report = self
            .correlator
            .run(inputs, Timestamp::from_millis(as_of))
            .map_err(|error| RuleError(error.to_string()))?;
        invalid.extend(report.invalid_events().iter().map(ToString::to_string));

        let mut received: HashMap<&str, BTreeSet<&str>> = HashMap::new();
        let mut matches = Vec::new();
        // An event is created after the events that it rests on.
        for found in report.created() {
            let events = underlying(found.events(), &received);
            if self
                .facts
                .is_reliable(found.rule(), found.decided_at(), from)
            {
                matches.push(Match {
                    id: found.event().id().to_owned(),
                    rule: found.rule().to_owned(),
                    rule_version: found.version(),
                    kind: found.event().kind().to_owned(),
                    entity: found.event().entity().to_owned(),
                    at: found.event().at().as_millis(),
                    events: owned(&events),
                });
            }
            received.insert(found.event().id(), events);
        }
        matches.sort_by(|a, b| (a.at, &a.rule, &a.id).cmp(&(b.at, &b.rule, &b.id)));

        // A provisional result is also pending. A rule with a cause has no
        // match to wait for.
        let pending = report.pending().iter();
        let provisional = report.provisional().iter();
        let candidates: BTreeSet<(Millis, &str, Vec<String>)> = pending
            .map(|one| (one.rule(), one.until(), one.events()))
            .chain(provisional.map(|one| (one.rule(), one.until(), one.events())))
            .filter(|(rule, until, _)| {
                self.facts.creates(rule) && self.facts.is_reliable(rule, *until, from)
            })
            .map(|(rule, until, events)| {
                let events = owned(&underlying(events, &received));
                (until.as_millis(), rule, events)
            })
            .collect();

        Ok(Evaluation {
            matches,
            candidates: candidates
                .into_iter()
                .map(|(until, rule, events)| Candidate {
                    rule: rule.to_owned(),
                    events,
                    until,
                })
                .collect(),
            skipped: report
                .skipped()
                .iter()
                .map(|one| (one.rule().to_owned(), one.to_string()))
                .collect(),
            invalid_events: invalid.into_iter().collect(),
        })
    }
}

/// Whether two matches are one result: the same rule, and an event in common.
#[must_use]
pub fn same_result(a: &Match, b: &Match) -> bool {
    if a.rule != b.rule {
        return false;
    }
    let events: HashSet<&String> = a.events.iter().collect();
    b.events.iter().any(|event| events.contains(event))
}

/// Returns `None` for an event that no rule can refer to.
fn input(event: &Event) -> Option<Result<Input, String>> {
    let class = event.class.as_ref()?;
    let entity = event.entity()?;
    let at = Timestamp::from_millis(event.occurred_at);
    let mut input = Input::new(&event.id, &class.kind, entity, at)
        .with_value("connector", event.connector.as_str());
    for technique in &class.techniques {
        input = input.with_tag(technique);
    }
    if let Some(severity) = Number::new(rank(event.severity)) {
        input = input.with_value("severity", severity);
    }
    let subject = &event.subject;
    for (name, value) in [
        ("host", &subject.host),
        ("user", &subject.user),
        ("process", &subject.process),
        ("src_ip", &subject.src_ip),
        ("dst_ip", &subject.dst_ip),
        ("run", &subject.run),
    ] {
        if let Some(value) = value {
            input = input.with_value(name, value.as_str());
        }
    }
    for (name, value) in &event.values {
        let to = format!("values.{name}");
        input = match value {
            Value::Text(text) => input.with_value(to, text.as_str()),
            Value::Number(number) => match Number::new(*number) {
                Some(number) => input.with_value(to, number),
                None => {
                    return Some(Err(format!(
                        "event `{}` has the value `{name}`, which is not a finite number",
                        event.id
                    )))
                }
            },
        };
    }
    Some(Ok(input))
}

fn rank(severity: Severity) -> f64 {
    match severity {
        Severity::Info => 0.0,
        Severity::Low => 1.0,
        Severity::Medium => 2.0,
        Severity::High => 3.0,
        Severity::Critical => 4.0,
    }
}

/// Replaces the events that rules created by the received events under them.
fn underlying<'a>(
    events: &'a BTreeMap<String, Vec<String>>,
    received: &HashMap<&str, BTreeSet<&'a str>>,
) -> BTreeSet<&'a str> {
    let mut found = BTreeSet::new();
    for id in events.values().flatten() {
        match received.get(id.as_str()) {
            Some(events) => found.extend(events),
            None => {
                found.insert(id.as_str());
            }
        }
    }
    found
}

fn owned(ids: &BTreeSet<&str>) -> Vec<String> {
    ids.iter().map(|&id| id.to_owned()).collect()
}
