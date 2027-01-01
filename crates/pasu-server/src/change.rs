//! Checks a changed bundle and puts it to use while the server runs.

mod effects;

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Mutex;

use serde::{Deserialize, Serialize};

use crate::bus::lock;
use crate::event::{Millis, Outcome, Raw};
use crate::incident::By;
use crate::normalize::{Connector, ConnectorError, Files};
use crate::playbook::Automatic;
use crate::setup::{Current, Problem, Setup};
use crate::store::{Error, Revision, Store};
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

#[derive(Debug)]
pub enum Refused {
    Problems(Vec<Problem>),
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

/// Reads a changed bundle together with those of all other connectors.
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
    before.with(connector)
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
    let records = lock(store).last_records(name, MAX_TRIED, MAX_TRIED_BYTES)?;
    let with = |setup: &Setup| std::sync::Arc::clone(&setup.sources[name].connector);
    let automatic = after.newly_automatic(before);
    let (trial, touched) = try_out(&with(before), &with(&after), &records);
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
    let after = read(&before, name, wanted.files).map_err(Refused::Problems)?;
    let automatic = after.newly_automatic(&before);
    if automatic
        .iter()
        .any(|one| !wanted.automatic.contains(&one.name))
    {
        return Err(Refused::Automatic(automatic));
    }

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
