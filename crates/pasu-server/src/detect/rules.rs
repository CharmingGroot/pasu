//! Reads rule files and derives what the engine does not tell about them.
//!
//! chainette checks the rules but returns neither their kinds nor their times.
//! Both are read from the same texts again, after chainette accepted them.

use std::collections::{BTreeMap, BTreeSet};

use chainette::{Correlator, Functions, RuleSet, Setting, Timestamp, Topology};
use serde::Deserialize;

use super::RuleError;
use crate::event::Millis;

/// Bytes of one rule file and of all of them.
const FILE_LIMIT: usize = 1024 * 1024;
const TOTAL_LIMIT: usize = 8 * 1024 * 1024;
/// The engine compares each two rules when it reads them.
const MAX_RULES: usize = 2_000;
const MAX_ENTRIES: usize = 32;
/// Between two events without a limit.
const UNKNOWN: Millis = Millis::MAX;
/// The longest time of a rule. All events of the window are held in memory.
const MAX_REACH: Millis = 366 * 24 * 60 * 60 * 1000;

#[derive(Debug, Default)]
pub(super) struct Facts {
    pub(super) kinds: Vec<String>,
    pub(super) created_kinds: Vec<String>,
    /// The longest reach of the rules.
    pub(super) longest: Millis,
    pub(super) rules: BTreeMap<String, Fact>,
}

#[derive(Clone, Debug)]
pub(super) struct Fact {
    /// Two events that have an effect on the same match are not further apart.
    pub(super) reach: Millis,
    /// Whether an additional event can prevent a match.
    preventable: bool,
    /// The kinds of its events, in the order of the rule.
    pub(super) reads: Vec<String>,
    /// Those of `reads` that do not need an earlier event of another entry.
    pub(super) begins: Vec<String>,
    /// The kind of the event it creates, in contrast to a rule with a `cause`.
    pub(super) creates: Option<String>,
    /// The name of its file.
    pub(super) file: String,
}

impl Facts {
    /// Whether all events that could prevent a result, decided at
    /// `decided_at`, are at or after `from`.
    pub(super) fn is_reliable(&self, rule: &str, decided_at: Timestamp, from: Millis) -> bool {
        let Some(fact) = self.rules.get(rule) else {
            return true;
        };
        !fact.preventable
            || from == Millis::MIN
            || decided_at.as_millis() >= from.saturating_add(fact.reach)
    }

    pub(super) fn creates(&self, rule: &str) -> bool {
        self.rules
            .get(rule)
            .is_some_and(|fact| fact.creates.is_some())
    }
}

pub(super) fn read(files: &[(String, String)]) -> Result<(Correlator, Facts), RuleError> {
    check_size(files)?;
    if files.is_empty() {
        let correlator = Correlator::new(RuleSet::default(), Topology::default());
        return Ok((correlator.map_err(engine_error)?, Facts::default()));
    }
    let texts: Vec<Result<Vec<Rule>, RuleError>> = files.iter().map(rules_of).collect();
    if texts.iter().flatten().map(Vec::len).sum::<usize>() > MAX_RULES {
        return Err(RuleError(format!(
            "the rule files have more than {MAX_RULES} rules"
        )));
    }

    let named = files.iter().map(|(name, text)| (name.as_str(), text));
    let (set, read) = RuleSet::from_yaml_files(named, Functions::new()).map_err(engine_error)?;
    let mut rules: BTreeMap<String, (&str, Rule)> = BTreeMap::new();
    for ((texts, read), (name, _)) in texts.into_iter().zip(&read).zip(files) {
        let texts = texts?;
        if !texts.iter().map(|rule| &rule.id).eq(read.rules()) {
            return Err(RuleError(format!("{name}: the rules are ambiguous")));
        }
        for rule in texts {
            rules.insert(rule.id.clone(), (name, rule));
        }
    }
    // The topology has no links and no groups yet. With groups, `peers` becomes
    // possible, and its `within` has to be part of the reach.
    let correlator = Correlator::new(set, Topology::default()).map_err(|errors| {
        let errors = errors.into_iter().map(|error| {
            let file = error.rule().and_then(|rule| rules.get(rule));
            format!("{}: {error}", file.map_or("rules", |(name, _)| name))
        });
        RuleError(errors.collect::<Vec<_>>().join("\n"))
    })?;
    let facts = facts(correlator.rules(), &rules)?;
    Ok((correlator, facts))
}

fn check_size(files: &[(String, String)]) -> Result<(), RuleError> {
    if let Some((name, _)) = files.iter().find(|(_, text)| text.len() > FILE_LIMIT) {
        return Err(RuleError(format!("{name}: more than {FILE_LIMIT} bytes")));
    }
    if files.iter().map(|(_, text)| text.len()).sum::<usize>() > TOTAL_LIMIT {
        return Err(RuleError(format!(
            "the rule files have more than {TOTAL_LIMIT} bytes"
        )));
    }
    Ok(())
}

fn engine_error(error: impl ToString) -> RuleError {
    RuleError(error.to_string())
}

fn facts(set: &RuleSet, texts: &BTreeMap<String, (&str, Rule)>) -> Result<Facts, RuleError> {
    let mut kinds = BTreeSet::new();
    let mut created: BTreeMap<&str, Created> = BTreeMap::new();
    let mut rules: BTreeMap<String, Fact> = BTreeMap::new();
    // The reach without the previous rules of `first_match`.
    let mut alone: BTreeMap<&str, Millis> = BTreeMap::new();
    // In this order, a rule follows the rules that it depends on.
    for rule in set.rules() {
        let Some((file, text)) = texts.get(rule.id()) else {
            return Err(RuleError(format!("rule `{}` was not read", rule.id())));
        };
        let fail = |problem: &str| RuleError(format!("{file}: rule `{}`: {problem}", rule.id()));
        if text.events.len() > MAX_ENTRIES {
            return Err(fail(&format!("more than {MAX_ENTRIES} events")));
        }
        if text.events.iter().any(|one| one.kinds().next().is_none()) {
            return Err(fail("each entry of `events` requires a kind"));
        }
        let used: BTreeSet<&str> = text.events.iter().flat_map(Entry::kinds).collect();
        let sources = used.iter().filter_map(|kind| created.get(kind));
        let sources = sources.fold(Created::default(), |all, one| all.max(*one));
        let previous = text.previous.iter().filter_map(|id| alone.get(id.as_str()));
        let previous = previous.copied().max();

        let unread = || fail("a time cannot be read");
        let later = text.later(set.settings()).ok_or_else(unread)?;
        let own = text
            .extent(&later, set.settings())
            .ok_or_else(unread)?
            .saturating_add(sources.before)
            .saturating_add(sources.after);
        alone.insert(rule.id(), own);
        // The previous rules of `first_match` have one event in common with
        // this rule, and each of them can reach to another side of it.
        let reach = previous.map_or(own, |previous| previous.saturating_add(previous.max(own)));
        if reach > MAX_REACH {
            return Err(fail("its events can be more than 366 days apart"));
        }
        let preventable = previous.is_some()
            || sources.preventable
            || text.events.iter().any(|one| one.once || one.is_absent());
        if let Some(emit) = &text.emit {
            let one = Created {
                before: reach,
                after: if emit.at.is_some() { reach } else { 0 },
                preventable,
            };
            let known = created.entry(&emit.kind).or_default();
            *known = known.max(one);
        }
        let mut reads: Vec<String> = Vec::new();
        for kind in text.events.iter().flat_map(Entry::kinds) {
            if !reads.iter().any(|known| known == kind) {
                reads.push(kind.to_owned());
            }
        }
        kinds.extend(used);
        let fact = Fact {
            reach,
            preventable,
            reads,
            begins: text.begins(&later),
            creates: text.emit.as_ref().map(|emit| emit.kind.clone()),
            file: (*file).to_owned(),
        };
        rules.insert(rule.id().to_owned(), fact);
    }
    Ok(Facts {
        kinds: kinds
            .into_iter()
            .filter(|kind| !created.contains_key(kind))
            .map(str::to_owned)
            .collect(),
        created_kinds: created.into_keys().map(str::to_owned).collect(),
        longest: rules.values().map(|fact| fact.reach).max().unwrap_or(0),
        rules,
    })
}

/// How far the events under a created event are before and after its time.
#[derive(Clone, Copy, Default)]
struct Created {
    before: Millis,
    /// Zero without `at`: the event then has the time of the decision.
    after: Millis,
    preventable: bool,
}

impl Created {
    fn max(self, other: Self) -> Self {
        Self {
            before: self.before.max(other.before),
            after: self.after.max(other.after),
            preventable: self.preventable || other.preventable,
        }
    }
}

#[derive(Deserialize)]
struct File {
    #[serde(default)]
    rules: Vec<Item>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Item {
    First { first_match: Vec<Rule> },
    Unique { unique_match: Vec<Rule> },
    Rule(Box<Rule>),
}

#[derive(Deserialize)]
struct Rule {
    id: String,
    events: Vec<Entry>,
    #[serde(default)]
    time: Vec<Limit>,
    emit: Option<Emit>,
    /// The ids of the rules before it in `first_match`.
    #[serde(skip)]
    previous: Vec<String>,
}

#[derive(Deserialize)]
struct Entry {
    #[serde(rename = "as")]
    name: String,
    kind: Option<String>,
    #[serde(default)]
    kinds: Vec<String>,
    count: Option<yaml_serde::Value>,
    span: Option<String>,
    #[serde(default)]
    once: bool,
}

#[derive(Deserialize)]
struct Limit {
    from: String,
    to: String,
    min: Option<String>,
    max: String,
}

#[derive(Deserialize)]
struct Emit {
    kind: String,
    at: Option<String>,
}

fn rules_of((name, text): &(String, String)) -> Result<Vec<Rule>, RuleError> {
    let file: File =
        yaml_serde::from_str(text).map_err(|error| RuleError(format!("{name}: {error}")))?;
    let mut rules = Vec::new();
    for item in file.rules {
        match item {
            Item::Rule(rule) => rules.push(*rule),
            Item::Unique { unique_match } => rules.extend(unique_match),
            Item::First { first_match } => {
                let mut previous = Vec::new();
                for mut rule in first_match {
                    rule.previous.clone_from(&previous);
                    previous.push(rule.id.clone());
                    rules.push(rule);
                }
            }
        }
    }
    Ok(rules)
}

impl Entry {
    fn kinds(&self) -> impl Iterator<Item = &str> {
        self.kind.iter().chain(&self.kinds).map(String::as_str)
    }

    fn is_absent(&self) -> bool {
        let count = self.count.as_ref();
        count.is_some_and(|count| count.as_u64() == Some(0))
    }
}

impl Rule {
    /// How much later than the first entry the second one can be, or
    /// [`UNKNOWN`]. `None` if a time is not valid.
    fn later(&self, settings: &BTreeMap<String, Setting>) -> Option<Vec<Vec<Millis>>> {
        let entries = self.events.len();
        let place = |name: &str| self.events.iter().position(|entry| entry.name == name);
        let mut later = vec![vec![UNKNOWN; entries]; entries];
        for limit in &self.time {
            let (from, to) = (place(&limit.from)?, place(&limit.to)?);
            let max = millis(&limit.max, settings)?;
            let min = limit.min.as_ref();
            let min = min.map_or(Some(0), |min| millis(min, settings))?;
            later[from][to] = later[from][to].min(max);
            later[to][from] = later[to][from].min(min.saturating_neg());
        }
        // An absent event does not limit the other ones.
        for over in (0..entries).filter(|&entry| !self.events[entry].is_absent()) {
            for from in 0..entries {
                for to in 0..entries {
                    let (first, second) = (later[from][over], later[over][to]);
                    if first != UNKNOWN && second != UNKNOWN {
                        later[from][to] = later[from][to].min(first.saturating_add(second));
                    }
                }
            }
        }

        Some(later)
    }

    /// The kinds that an event can have before all others of a match.
    fn begins(&self, later: &[Vec<Millis>]) -> Vec<String> {
        let present = |entry: usize| !self.events[entry].is_absent();
        let follows = |entry: usize, other: usize| {
            present(other) && later[entry][other] <= 0 && later[other][entry] > 0
        };
        let entries = 0..self.events.len();
        let first = entries
            .clone()
            .filter(|&entry| present(entry) && !entries.clone().any(|other| follows(entry, other)));
        let kinds: BTreeSet<&str> = first.flat_map(|entry| self.events[entry].kinds()).collect();
        kinds.into_iter().map(str::to_owned).collect()
    }

    /// The longest time between two events that have an effect on a match,
    /// without the events under a created one. `None` if a time is not valid.
    fn extent(
        &self,
        later: &[Vec<Millis>],
        settings: &BTreeMap<String, Setting>,
    ) -> Option<Millis> {
        let entries = self.events.len();
        let present = |entry: &usize| !self.events[*entry].is_absent();
        let mut extent = 0;
        for (index, entry) in self.events.iter().enumerate() {
            let others = || (0..entries).filter(|&other| other != index);
            for other in others() {
                extent = extent.max(later[index][other]);
            }
            // The events of one entry are limited by the other entries.
            let width = others()
                .filter(present)
                .map(|other| later[index][other].saturating_add(later[other][index]))
                .min();
            let width = match (width, &entry.span) {
                (Some(width), _) => width,
                (None, Some(span)) => millis(span, settings)?,
                (None, None) => 0,
            };
            extent = extent.max(width);
        }
        Some(extent)
    }
}

/// Reads a time such as `15m`, or the setting of a name such as `$limit`.
fn millis(text: &str, settings: &BTreeMap<String, Setting>) -> Option<Millis> {
    if let Some(name) = text.strip_prefix('$') {
        return match settings.get(name)? {
            Setting::Time(time) => Some(time.as_millis()),
            _ => None,
        };
    }
    let digits = text.trim_end_matches(|c: char| c.is_ascii_alphabetic());
    let unit = match text.strip_prefix(digits)? {
        "ms" => 1,
        "s" => 1_000,
        "m" => 60_000,
        "h" => 3_600_000,
        "d" => 86_400_000,
        _ => return None,
    };
    digits.parse::<Millis>().ok()?.checked_mul(unit)
}
