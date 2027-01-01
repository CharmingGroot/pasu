//! What a screen calls connectors, kinds of events, rules, playbooks and
//! actions. Everything else uses their ids. A thing without a name is shown by its id.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::detect::RuleInfo;
use crate::normalize::Connector;
use crate::playbook::Playbooks;

const MAX_NAME: usize = 60;
const MAX_ICON: usize = 32;

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Label {
    pub name: String,
    /// One of the icons that the screen has. It ignores a name it has not.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub icon: Option<String>,
}

/// The names in one connector bundle.
#[derive(Debug, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Bundle {
    connector: Option<Label>,
    #[serde(default)]
    kinds: BTreeMap<String, Label>,
    #[serde(default)]
    rules: BTreeMap<String, Label>,
    #[serde(default)]
    playbooks: BTreeMap<String, Label>,
    /// By the name in `connector.yaml`.
    #[serde(default)]
    actions: BTreeMap<String, Label>,
}

impl Bundle {
    pub(crate) fn read(text: &str) -> Result<Self, String> {
        let bundle: Self = yaml_serde::from_str(text).map_err(|error| error.to_string())?;
        let one = bundle.connector.iter().map(|label| ("connector", label));
        let many = bundle.kinds.iter().chain(&bundle.rules);
        let many = many.chain(&bundle.playbooks).chain(&bundle.actions);
        for (id, label) in one.chain(many.map(|(id, label)| (id.as_str(), label))) {
            label.check().map_err(|reason| format!("{id}: {reason}"))?;
        }
        Ok(bundle)
    }
}

impl Label {
    fn check(&self) -> Result<(), String> {
        let length = self.name.chars().count();
        if self.name.trim() != self.name
            || !(1..=MAX_NAME).contains(&length)
            || self.name.chars().any(char::is_control)
        {
            return Err(format!(
                "a name must be one line of 1 to {MAX_NAME} characters without spaces around it"
            ));
        }
        let is_icon = |icon: &String| {
            (1..=MAX_ICON).contains(&icon.len())
                && icon.chars().all(|c| c.is_ascii_lowercase() || c == '-')
        };
        if self.icon.as_ref().is_some_and(|icon| !is_icon(icon)) {
            return Err(format!(
                "an icon must be 1 to {MAX_ICON} of the characters a-z and -"
            ));
        }
        Ok(())
    }
}

/// What a name can be for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Sort {
    Connector,
    Kind,
    Rule,
    Playbook,
    Action,
}

/// The names of all configured bundles.
#[derive(Clone, Debug, Default, Serialize)]
pub struct Names {
    pub connectors: BTreeMap<String, Label>,
    pub kinds: BTreeMap<String, Label>,
    pub rules: BTreeMap<String, Label>,
    pub playbooks: BTreeMap<String, Label>,
    /// By `connector.action`.
    pub actions: BTreeMap<String, Label>,
}

impl Bundle {
    /// All of its names, as those of one connector.
    fn of(self, connector: &str) -> Names {
        let own = self.connector.map(|label| (connector.to_owned(), label));
        let actions = self.actions.into_iter();
        Names {
            connectors: own.into_iter().collect(),
            kinds: self.kinds,
            rules: self.rules,
            playbooks: self.playbooks,
            actions: actions
                .map(|(id, label)| (format!("{connector}.{id}"), label))
                .collect(),
        }
    }
}

impl Names {
    /// The names in texts of `names.yaml` with their connectors, the newest
    /// first. One that cannot be read any more is passed over.
    #[must_use]
    pub fn past(texts: &[(String, String)]) -> Self {
        let mut past = Self::default();
        for (connector, text) in texts {
            if let Ok(bundle) = Bundle::read(text) {
                past.add(bundle.of(connector), |_, _| true);
            }
        }
        past
    }

    /// Takes what has no name here, if `wanted` says so of its sort and id.
    pub(crate) fn add(&mut self, other: Self, wanted: impl Fn(Sort, &str) -> bool) {
        let sorts = [
            (Sort::Connector, &mut self.connectors, other.connectors),
            (Sort::Kind, &mut self.kinds, other.kinds),
            (Sort::Rule, &mut self.rules, other.rules),
            (Sort::Playbook, &mut self.playbooks, other.playbooks),
            (Sort::Action, &mut self.actions, other.actions),
        ];
        for (sort, own, others) in sorts {
            for (id, label) in others {
                if wanted(sort, &id) {
                    own.entry(id).or_insert(label);
                }
            }
        }
    }

    /// Joins the names of `connectors` and says what is odd about them. If two
    /// connectors name a kind differently, the first one counts.
    #[must_use]
    pub fn new<'a>(
        connectors: impl IntoIterator<Item = &'a Connector>,
        rules: &[RuleInfo],
        playbooks: &Playbooks,
    ) -> (Self, Vec<String>) {
        let connectors: Vec<_> = connectors.into_iter().collect();
        let kinds: BTreeSet<&String> = connectors
            .iter()
            .flat_map(|one| one.kinds())
            .chain(rules.iter().flat_map(|rule| &rule.reads))
            .chain(rules.iter().filter_map(|rule| rule.creates.as_ref()))
            .collect();
        let (mut out, mut warnings) = (Self::default(), Vec::new());
        for connector in connectors {
            let (from, names) = (connector.name(), connector.names());
            if let Some(label) = &names.connector {
                out.connectors.insert(from.to_owned(), label.clone());
            }
            for (id, label) in &names.kinds {
                if !kinds.contains(id) {
                    warnings.push(format!("{from}/names.yaml: no event is a `{id}`"));
                }
                let known = out.kinds.entry(id.clone()).or_insert_with(|| label.clone());
                if known != label {
                    warnings.push(format!(
                        "{from}/names.yaml: another connector calls `{id}` \"{}\"",
                        known.name
                    ));
                }
            }
            for (id, label) in &names.rules {
                if !rules.iter().any(|rule| rule.name == *id) {
                    warnings.push(format!("{from}/names.yaml: there is no rule `{id}`"));
                }
                out.rules.entry(id.clone()).or_insert_with(|| label.clone());
            }
            for (id, label) in &names.playbooks {
                if !playbooks.names().contains(&id.as_str()) {
                    warnings.push(format!("{from}/names.yaml: there is no playbook `{id}`"));
                }
                let known = out.playbooks.entry(id.clone());
                known.or_insert_with(|| label.clone());
            }
            for (id, label) in &names.actions {
                if !connector.actions().contains_key(id) {
                    warnings.push(format!("{from}/names.yaml: there is no action `{id}`"));
                }
                out.actions.insert(format!("{from}.{id}"), label.clone());
            }
        }
        (out, warnings)
    }
}
