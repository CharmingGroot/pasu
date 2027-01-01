//! Checks a changed bundle and puts it to use while the server runs.

mod effects;

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Mutex;

use serde::{Deserialize, Serialize};

use crate::bus::lock;
use crate::event::{Millis, Outcome, Raw};
use crate::incident::By;
use crate::ingest::Source;
use crate::normalize::{Connector, ConnectorError, Files};
use crate::playbook::Automatic;
use crate::setup::{Current, Problem, Setup};
use crate::store::{Error, Revision, Store};
use crate::token::Token;
use crate::worker;

pub use effects::{Effect, How, Part};

/// Records that a changed bundle is tried with.
const MAX_TRIED: usize = 500;
const MAX_TRIED_BYTES: usize = 8 * 1024 * 1024;

/// What a changed bundle would do.
#[derive(Debug, Serialize)]
pub struct Check {
    /// Any of them keeps the bundle from being used.
    pub problems: Vec<Problem>,
    /// Those of all bundles together, with the changed one.
    pub warnings: Vec<Problem>,
    /// Playbooks that would start without a person from now on.
    pub automatic: Vec<Automatic>,
    /// In the order of their work. Without records of a kind, only a change of
    /// its name is known.
    pub effects: Vec<Effect>,
    /// `None` if the bundle cannot be used.
    pub trial: Option<Trial>,
}

/// The last records, read by the bundle in use and by the changed one.
#[derive(Debug, Default, PartialEq, Eq, Serialize)]
pub struct Trial {
    pub records: usize,
    /// Records that give another kind, most frequent first.
    pub kinds: Vec<Moved>,
    /// Records that give the same kind with another severity.
    pub severities: usize,
    /// Records that give the same kind and severity with other fields.
    pub fields: usize,
    /// Records that cannot be read.
    pub unread: Unread,
}

#[derive(Debug, PartialEq, Eq, Serialize)]
pub struct Moved {
    /// `None` for no kind.
    pub from: Option<String>,
    pub to: Option<String>,
    pub records: usize,
}

#[derive(Debug, Default, PartialEq, Eq, Serialize)]
pub struct Unread {
    pub before: usize,
    pub after: usize,
    /// Why, for the first one that only the changed bundle cannot read.
    pub reason: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Wanted {
    /// The revision that was changed.
    pub base: i64,
    pub files: BTreeMap<String, String>,
    /// The playbooks that the person saw would start on their own.
    #[serde(default)]
    pub automatic: Vec<String>,
}

/// A connector that is to be added. Its name is in `connector.yaml`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct New {
    pub files: BTreeMap<String, String>,
    /// The playbooks that the person saw would start on their own.
    #[serde(default)]
    pub automatic: Vec<String>,
}

#[derive(Debug)]
pub enum Refused {
    Problems(Vec<Problem>),
    /// A connector has the name already.
    Taken,
    /// No connector has the name.
    Unknown,
    /// Only the configuration file says whether there is this connector.
    Configured,
    /// Another change came first.
    Changed,
    /// These start without a person, which nobody has agreed to.
    Automatic(Vec<Automatic>),
    Store(Error),
}

impl From<Error> for Refused {
    fn from(error: Error) -> Self {
        Self::Store(error)
    }
}

/// Reads a bundle together with those of all other connectors. Without one of
/// this name yet, it is that of a new connector.
fn read(
    before: &Setup,
    name: &str,
    files: BTreeMap<String, String>,
) -> Result<Setup, Vec<Problem>> {
    let connector = Files::new(files).and_then(Connector::read);
    let connector = connector.and_then(|connector| {
        if connector.name() == name {
            return Ok(connector);
        }
        let reason = format!("the name must stay `{name}`");
        Err(ConnectorError::new(Some("connector.yaml"), reason))
    });
    let connector = connector.map_err(|error| vec![Problem::new(name, error)])?;
    if before.sources.contains_key(name) {
        return before.with(connector);
    }
    // Nobody knows this one.
    let (_, token) = Token::random().map_err(|reason| {
        let error = ConnectorError::new(None, reason);
        vec![Problem::new(name, error)]
    })?;
    adding(before, connector, token)
}

fn adding(before: &Setup, connector: Connector, token: Token) -> Result<Setup, Vec<Problem>> {
    let source = Source {
        connector: std::sync::Arc::new(connector),
        token,
        silent_after: None,
        actions: None,
        added: true,
    };
    before.using(|sources| {
        sources.insert(source.connector.name().to_owned(), source);
    })
}

/// Changes nothing.
pub fn check(
    before: &Setup,
    store: &Mutex<Store>,
    name: &str,
    files: BTreeMap<String, String>,
) -> Result<Check, Error> {
    let after = match read(before, name, files) {
        Ok(after) => after,
        Err(problems) => {
            return Ok(Check {
                problems,
                warnings: Vec::new(),
                automatic: Vec::new(),
                effects: Vec::new(),
                trial: None,
            })
        }
    };
    let automatic = after.newly_automatic(before);
    let (trial, touched) = match before.sources.get(name) {
        Some(old) => {
            let records = lock(store).last_records(name, MAX_TRIED, MAX_TRIED_BYTES)?;
            try_out(&old.connector, &after.sources[name].connector, &records)
        }
        None => Default::default(),
    };
    Ok(Check {
        problems: Vec::new(),
        effects: effects::effects(before, &after, &touched),
        trial: Some(trial),
        automatic,
        warnings: after.warnings,
    })
}

/// Also gives the kinds of the records that are read otherwise.
fn try_out(before: &Connector, after: &Connector, records: &[Raw]) -> (Trial, BTreeSet<String>) {
    let kind = |outcome: &Outcome| match outcome {
        Outcome::Event(event) => event.class.as_ref().map(|class| class.kind.clone()),
        _ => None,
    };
    let mut touched = BTreeSet::new();
    let mut trial = Trial {
        records: records.len(),
        ..Trial::default()
    };
    let mut moved: BTreeMap<(Option<String>, Option<String>), usize> = BTreeMap::new();
    for raw in records {
        let mut old = worker::outcome(before, raw);
        let new = worker::outcome(after, raw);
        if let (Outcome::Event(old), Outcome::Event(new)) = (&mut old, &new) {
            old.connector_version.clone_from(&new.connector_version);
        }
        if old == new {
            trial.unread.before += usize::from(matches!(old, Outcome::Quarantined { .. }));
            trial.unread.after += usize::from(matches!(new, Outcome::Quarantined { .. }));
            continue;
        }
        let (from, to) = (kind(&old), kind(&new));
        touched.extend(from.iter().chain(&to).cloned());
        let is_read = !matches!(old, Outcome::Quarantined { .. });
        trial.unread.before += usize::from(!is_read);
        if let Outcome::Quarantined { reason } = &new {
            trial.unread.after += 1;
            if is_read && trial.unread.reason.is_none() {
                trial.unread.reason = Some(reason.clone());
            }
        }
        let (Outcome::Event(old), Outcome::Event(new)) = (old, new) else {
            continue;
        };
        let severity = old.severity != new.severity;
        if from != to {
            *moved.entry((from, to)).or_default() += 1;
        } else if severity {
            trial.severities += 1;
        } else {
            trial.fields += 1;
        }
    }
    let moved = moved.into_iter();
    trial.kinds = moved
        .map(|((from, to), records)| Moved { from, to, records })
        .collect();
    trial
        .kinds
        .sort_by_key(|one| std::cmp::Reverse(one.records));
    (trial, touched)
}

/// Stores a changed bundle and uses it from now on. Events that are stored
/// keep what they were read as.
pub fn apply(
    current: &Current,
    store: &Mutex<Store>,
    name: &str,
    wanted: Wanted,
    by: &By,
    now: Millis,
) -> Result<Revision, Refused> {
    let _changing = current.change();
    let before = current.get();
    if !before.sources.contains_key(name) {
        return Err(Refused::Unknown);
    }
    let after = read(&before, name, wanted.files).map_err(Refused::Problems)?;
    agreed(&before, &after, &wanted.automatic)?;

    // Held until the setup is in use: whatever needs the store sees both.
    let mut store = lock(store);
    let newest = store.revision(name)?;
    if newest.is_none_or(|(revision, _)| revision.number != wanted.base) {
        return Err(Refused::Changed);
    }
    let files = after.sources[name].connector.files();
    let playbooks = after.playbooks.automatic();
    store.save_revisions(&[(name, files)], Some(by), &playbooks, now)?;
    let revision = store.revision(name)?.ok_or(Refused::Changed)?.0;
    current.replace(after);
    Ok(revision)
}

/// Whether a person saw every playbook that would start on its own from now on.
fn agreed(before: &Setup, after: &Setup, seen: &[String]) -> Result<(), Refused> {
    let automatic = after.newly_automatic(before);
    if automatic.iter().any(|one| !seen.contains(&one.name)) {
        return Err(Refused::Automatic(automatic));
    }
    Ok(())
}

/// Stores a new connector and takes its records from now on.
pub fn add(
    current: &Current,
    store: &Mutex<Store>,
    wanted: New,
    token: &Token,
    by: &By,
    now: Millis,
) -> Result<(String, Revision), Refused> {
    let _changing = current.change();
    let before = current.get();
    let mut name = String::new();
    let connector = Files::new(wanted.files).and_then(|files| {
        name = files.name()?;
        Connector::read(files)
    });
    let connector =
        connector.map_err(|error| Refused::Problems(vec![Problem::new(&name, error)]))?;
    if before.sources.contains_key(&name) {
        return Err(Refused::Taken);
    }
    let after = adding(&before, connector, token.clone()).map_err(Refused::Problems)?;
    agreed(&before, &after, &wanted.automatic)?;

    let mut store = lock(store);
    let bundle = (&*name, after.sources[&name].connector.files());
    store.add_connector(bundle, token, by, &after.playbooks.automatic(), now)?;
    let revision = store.revision(&name)?.ok_or(Refused::Changed)?.0;
    current.replace(after);
    Ok((name, revision))
}

/// The one that was added, as it is in use.
fn added<'a>(setup: &'a Setup, name: &str) -> Result<&'a Source, Refused> {
    let source = setup.sources.get(name).ok_or(Refused::Unknown)?;
    source.added.then_some(source).ok_or(Refused::Configured)
}

/// From now on only the new token opens the connector.
pub fn replace_token(
    current: &Current,
    store: &Mutex<Store>,
    name: &str,
    token: &Token,
) -> Result<(), Refused> {
    let _changing = current.change();
    let before = current.get();
    let source = Source {
        token: token.clone(),
        ..added(&before, name)?.clone()
    };
    let after = before
        .using(|sources| {
            sources.insert(name.to_owned(), source);
        })
        .map_err(Refused::Problems)?;
    let mut store = lock(store);
    store.replace_token(name, token)?;
    current.replace(after);
    Ok(())
}

/// Takes no more records of a connector. Its events stay.
pub fn remove(
    current: &Current,
    store: &Mutex<Store>,
    name: &str,
    by: &By,
    now: Millis,
) -> Result<(), Refused> {
    let _changing = current.change();
    let before = current.get();
    added(&before, name)?;
    let after = before
        .using(|sources| {
            sources.remove(name);
        })
        .map_err(Refused::Problems)?;
    let mut store = lock(store);
    store.remove_connector(name, by, &after.playbooks.automatic(), now)?;
    current.replace(after);
    Ok(())
}
