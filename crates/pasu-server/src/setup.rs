//! What the server works with: the connectors with the rules, playbooks and
//! names of their bundles. They belong together, so a change makes a new
//! [`Setup`] that replaces the old one as a whole.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, RwLock};

use serde::Serialize;

use crate::correlate::Correlation;
use crate::detect::Detector;
use crate::ingest::Source;
use crate::names::{Names, Sort};
use crate::normalize::{Connector, ConnectorError};
use crate::playbook::{Automatic, Playbooks};

/// Something in a bundle that is wrong or odd.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Problem {
    /// `None` if no bundle can be named.
    pub connector: Option<String>,
    pub file: Option<String>,
    /// Counted from 1.
    pub line: Option<usize>,
    pub reason: String,
}

impl Problem {
    #[must_use]
    pub fn new(connector: &str, error: ConnectorError) -> Self {
        Self {
            connector: Some(connector.to_owned()),
            file: error.file,
            line: line(&error.reason),
            reason: error.reason,
        }
    }

    /// Reads messages that start with `connector/file: ` or
    /// `connector/file:line: `, one per line. A line without it belongs to the
    /// one before.
    fn read(text: &str) -> Vec<Self> {
        let mut problems: Vec<Self> = Vec::new();
        for one in text.lines() {
            let place = one.split_once(": ").and_then(|(place, reason)| {
                let (connector, file) = place.split_once('/')?;
                let (file, number) = match file.rsplit_once(':') {
                    Some((file, number)) => (file, Some(number.parse().ok()?)),
                    None => (file, None),
                };
                let is_file = file.ends_with(".yaml");
                is_file.then_some((connector, file, number, reason))
            });
            match (place, problems.last_mut()) {
                (Some((connector, file, number, reason)), _) => problems.push(Self {
                    connector: Some(connector.to_owned()),
                    file: Some(file.to_owned()),
                    line: number.or_else(|| line(reason)),
                    reason: reason.to_owned(),
                }),
                (None, Some(last)) => {
                    last.reason.push('\n');
                    last.reason.push_str(one);
                }
                (None, None) => problems.push(Self {
                    connector: None,
                    file: None,
                    line: None,
                    reason: one.to_owned(),
                }),
            }
        }
        problems
    }
}

impl fmt::Display for Problem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match (&self.connector, &self.file) {
            (Some(connector), Some(file)) => write!(f, "{connector}/{file}: {}", self.reason),
            (Some(connector), None) => write!(f, "{connector}: {}", self.reason),
            _ => f.write_str(&self.reason),
        }
    }
}

/// The line that a YAML error names, such as `... at line 3 column 5`.
fn line(reason: &str) -> Option<usize> {
    let (_, rest) = reason.rsplit_once("line ")?;
    let digits = rest.find(|c: char| !c.is_ascii_digit());
    rest[..digits.unwrap_or(rest.len())].parse().ok()
}

pub struct Setup {
    pub sources: BTreeMap<String, Source>,
    pub correlation: Correlation,
    pub playbooks: Playbooks,
    pub names: Names,
    /// Also those of what is not in use any more: old events and incidents still
    /// show it.
    pub known: Names,
    /// What does not keep the bundles from being used.
    pub warnings: Vec<Problem>,
    /// Connectors whose directory has other files than the server took.
    pub passed_over: BTreeSet<String>,
    lateness_seconds: u32,
}

impl Setup {
    /// Puts the bundles together: a rule can use the events of several
    /// connectors, and a playbook the actions of another one.
    pub fn new(
        sources: BTreeMap<String, Source>,
        lateness_seconds: u32,
    ) -> Result<Self, Vec<Problem>> {
        let connectors = || sources.values().map(|source| &*source.connector);
        let rules: Vec<_> = connectors()
            .flat_map(|connector| connector.rules().iter().cloned())
            .collect();
        let detector = Detector::new(&rules).map_err(|error| Problem::read(&error.to_string()))?;
        let with_address: Vec<_> = sources
            .values()
            .map(|source| (&*source.connector, source.actions.is_some()))
            .collect();
        let rules = detector.rules();
        let (playbooks, odd) =
            Playbooks::new(&with_address, &rules).map_err(|error| Problem::read(&error))?;
        let (names, unnamed) = Names::new(connectors(), &rules, &playbooks);
        let own = connectors().flat_map(|connector| {
            let warnings = connector.warnings().iter();
            warnings.map(|warning| format!("{}/{warning}", connector.name()))
        });
        let mut kinds: BTreeSet<&String> = connectors().flat_map(Connector::kinds).collect();
        kinds.extend(rules.iter().filter_map(|rule| rule.creates.as_ref()));
        let deaf = rules.iter().flat_map(|rule| {
            let unknown = rule.reads.iter().filter(|kind| !kinds.contains(kind));
            unknown.map(|kind| {
                let (file, name) = (&rule.file, &rule.name);
                format!("{file}: the rule `{name}` waits for `{kind}`, which no event is")
            })
        });
        let warnings = own.chain(deaf).chain(odd).chain(unnamed);
        let warnings = warnings.flat_map(|text| Problem::read(&text)).collect();
        Ok(Self {
            correlation: Correlation::new(detector, lateness_seconds),
            sources,
            playbooks,
            known: names.clone(),
            names,
            warnings,
            passed_over: BTreeSet::new(),
            lateness_seconds,
        })
    }

    /// Keeps the names of what is not in use any more. Something in use has only
    /// the name that its bundle gives.
    pub fn recall(&mut self, past: Names) {
        let connectors = || self.sources.values().map(|source| &*source.connector);
        let rules = self.correlation.rules();
        let mut kinds: BTreeSet<&String> = connectors().flat_map(Connector::kinds).collect();
        kinds.extend(rules.iter().flat_map(|rule| &rule.reads));
        kinds.extend(rules.iter().filter_map(|rule| rule.creates.as_ref()));
        let acts = |id: &str| {
            let (connector, action) = id.split_once('.').unwrap_or_default();
            let source = self.sources.get(connector);
            source.is_some_and(|source| source.connector.actions().contains_key(action))
        };
        self.known.add(past, |sort, id| {
            let in_use = match sort {
                Sort::Connector => self.sources.contains_key(id),
                Sort::Kind => kinds.iter().any(|kind| *kind == id),
                Sort::Rule => rules.iter().any(|rule| rule.name == id),
                Sort::Playbook => self.playbooks.names().contains(&id),
                Sort::Action => acts(id),
            };
            !in_use
        });
    }

    /// The same with another bundle for one connector.
    pub fn with(&self, connector: Connector) -> Result<Self, Vec<Problem>> {
        self.using(|sources| {
            if let Some(source) = sources.get_mut(connector.name()) {
                source.connector = Arc::new(connector);
            }
        })
    }

    /// The same with other connectors.
    pub fn using(
        &self,
        change: impl FnOnce(&mut BTreeMap<String, Source>),
    ) -> Result<Self, Vec<Problem>> {
        let mut sources = self.sources.clone();
        change(&mut sources);
        let mut setup = Self::new(sources, self.lateness_seconds)?;
        setup.passed_over.clone_from(&self.passed_over);
        setup.recall(self.known.clone());
        Ok(setup)
    }

    /// Playbooks that start without a person and did not in `before`, or that
    /// were others.
    #[must_use]
    pub fn newly_automatic(&self, before: &Self) -> Vec<Automatic> {
        let known = before.playbooks.automatic();
        let mut playbooks = self.playbooks.automatic();
        playbooks.retain(|one| !known.contains(one));
        playbooks
    }
}

/// The setup in use. Whoever does a piece of work takes it once, so that one
/// piece never uses two of them.
pub struct Current {
    setup: RwLock<Arc<Setup>>,
    changing: Mutex<()>,
}

impl Current {
    #[must_use]
    pub fn new(setup: Setup) -> Self {
        Self {
            setup: RwLock::new(Arc::new(setup)),
            changing: Mutex::new(()),
        }
    }

    #[must_use]
    pub fn get(&self) -> Arc<Setup> {
        Arc::clone(&self.setup.read().unwrap_or_else(PoisonError::into_inner))
    }

    pub(crate) fn replace(&self, setup: Setup) {
        *self.setup.write().unwrap_or_else(PoisonError::into_inner) = Arc::new(setup);
    }

    /// Held from the check of a change until it is in use.
    pub(crate) fn change(&self) -> MutexGuard<'_, ()> {
        self.changing.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_message_gives_the_file_and_the_line() {
        let text = "box/rules/a.yaml: expected a list at line 3 column 5\nmore\nother/playbooks/b.yaml: no step";
        let problems = Problem::read(text);
        assert_eq!(problems.len(), 2);
        assert_eq!(problems[0].connector.as_deref(), Some("box"));
        assert_eq!(problems[0].file.as_deref(), Some("rules/a.yaml"));
        assert_eq!(problems[0].line, Some(3));
        assert!(problems[0].reason.ends_with("\nmore"));
        assert_eq!(problems[1].file.as_deref(), Some("playbooks/b.yaml"));
        assert_eq!(problems[1].line, None);

        let problems = Problem::read("box/rules/a.yaml:6: a bracket is open");
        assert_eq!(problems[0].line, Some(6));
        assert_eq!(problems[0].reason, "a bracket is open");

        let problems = Problem::read("too many: rules");
        assert_eq!(problems[0].connector, None);
        assert_eq!(problems[0].reason, "too many: rules");
    }
}
