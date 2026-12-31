//! Which kinds, rules and playbooks a changed bundle makes others, and which
//! ones work with them.

use std::collections::{BTreeMap, BTreeSet};

use serde::Serialize;
use serde_json::Value;

use crate::setup::Setup;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Part {
    Kind,
    Rule,
    Playbook,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum How {
    Added,
    Changed,
    Removed,
    /// It is the same, and works with one of the others.
    Reached,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct Effect {
    pub part: Part,
    pub how: How,
    pub id: String,
}

type Effects = BTreeMap<(Part, String), How>;

/// `touched` has the kinds of records that the changed bundle reads otherwise.
pub(super) fn effects(before: &Setup, after: &Setup, touched: &BTreeSet<String>) -> Vec<Effect> {
    let mut found = Effects::new();
    compare(&mut found, Part::Kind, &kinds(before), &kinds(after));
    for kind in touched {
        let key = (Part::Kind, kind.clone());
        found.entry(key).or_insert(How::Changed);
    }
    compare(&mut found, Part::Rule, &rules(before), &rules(after));
    let (old, new) = (playbooks(before), playbooks(after));
    compare(&mut found, Part::Playbook, &old, &new);
    reach(&mut found, before, after);
    let effects = found.into_iter();
    let mut effects: Vec<_> = effects
        .map(|((part, id), how)| Effect { part, how, id })
        .collect();
    effects.sort();
    effects
}

/// By their ids, with all that makes them what they are.
type Definitions = BTreeMap<String, String>;

fn compare(found: &mut Effects, part: Part, before: &Definitions, after: &Definitions) {
    for (id, text) in after {
        let how = match before.get(id) {
            None => How::Added,
            Some(old) if old != text => How::Changed,
            Some(_) => continue,
        };
        found.insert((part, id.clone()), how);
    }
    for id in before.keys().filter(|id| !after.contains_key(*id)) {
        found.insert((part, id.clone()), How::Removed);
    }
}

/// Those of events, and those that rules create.
fn kinds(setup: &Setup) -> Definitions {
    let sources = setup.sources.values();
    let own = sources.flat_map(|source| source.connector.kinds().iter().cloned());
    let rules = setup.correlation.rules().into_iter();
    let created = rules.filter_map(|rule| rule.creates);
    own.chain(created)
        .map(|kind| (kind, String::new()))
        .collect()
}

/// Without comments and the order of keys.
fn read(text: &str) -> Value {
    yaml_serde::from_str(text).unwrap_or_default()
}

fn rules(setup: &Setup) -> Definitions {
    let sources = setup.sources.values();
    let files = sources.flat_map(|source| source.connector.rules());
    let files: Vec<Value> = files.map(|(_, text)| read(text)).collect();
    // A rule can use a setting of another file.
    let settings: Vec<_> = files
        .iter()
        .filter_map(|file| file["settings"].as_object())
        .flatten()
        .collect();
    let mut found = Definitions::new();
    let mut add = |rule: &Value, group: &[Value]| {
        let mut text = rule.to_string();
        for one in group {
            text.push_str(&one.to_string());
        }
        for (name, value) in &settings {
            if text.contains(&format!("${name}")) {
                text.push_str(&format!("{name}={value}"));
            }
        }
        if let Some(id) = rule["id"].as_str() {
            found.insert(id.to_owned(), text);
        }
    };
    for item in files.iter().filter_map(|file| file["rules"].as_array()) {
        for item in item {
            if let Some(group) = item["first_match"].as_array() {
                // Those before it come first.
                for (at, rule) in group.iter().enumerate() {
                    add(rule, &group[..at]);
                }
            } else if let Some(group) = item["unique_match"].as_array() {
                for rule in group {
                    add(rule, group);
                }
            } else {
                add(item, &[]);
            }
        }
    }
    found
}

fn playbooks(setup: &Setup) -> Definitions {
    let sources = setup.sources.values();
    let files = sources.flat_map(|source| source.connector.playbooks());
    files
        .map(|(_, text)| read(text))
        .filter_map(|one| Some((one["name"].as_str()?.to_owned(), one.to_string())))
        .collect()
}

/// The actions that are not the same in both, as `connector.action`.
fn actions(before: &Setup, after: &Setup) -> BTreeSet<String> {
    let mut found = BTreeSet::new();
    for (name, source) in &after.sources {
        let old = before.sources.get(name).map(|one| one.connector.actions());
        for (action, about) in source.connector.actions() {
            if old.and_then(|old| old.get(action)) != Some(about) {
                found.insert(format!("{name}.{action}"));
            }
        }
    }
    found
}

fn reach(found: &mut Effects, before: &Setup, after: &Setup) {
    let has = |found: &Effects, part: Part, ids: &[String]| {
        ids.iter().any(|id| found.contains_key(&(part, id.clone())))
    };
    let rules = after.correlation.rules();
    // Results of a rule can be the events of another one.
    let mut created: BTreeSet<&String> = BTreeSet::new();
    loop {
        let known = (found.len(), created.len());
        for rule in &rules {
            if has(found, Part::Kind, &rule.reads)
                || rule.reads.iter().any(|kind| created.contains(kind))
            {
                let key = (Part::Rule, rule.name.clone());
                found.entry(key).or_insert(How::Reached);
            }
            if has(found, Part::Rule, std::slice::from_ref(&rule.name)) {
                created.extend(&rule.creates);
            }
        }
        if known == (found.len(), created.len()) {
            break;
        }
    }
    let changed = actions(before, after);
    for playbook in after.playbooks.infos() {
        if has(found, Part::Rule, &playbook.rules)
            || has(found, Part::Kind, &playbook.kinds)
            || playbook.kinds.iter().any(|kind| created.contains(kind))
            || playbook.actions.iter().any(|one| changed.contains(one))
        {
            let key = (Part::Playbook, playbook.name);
            found.entry(key).or_insert(How::Reached);
        }
    }
}
