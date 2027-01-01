//! The settings a server starts with.

use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use serde::Deserialize;

use crate::backup::{self, Plan};
use crate::event::Millis;
use crate::health::Heartbeat;
use crate::ingest::{Actions, Source};
use crate::names::Names;
use crate::normalize::{Connector, ConnectorError, Files};
use crate::setup::Setup;
use crate::store::{Error, Origin, Store};
use crate::token::Token;
use crate::webhook::Endpoint;

const MIN_EVERY: u32 = 10;
const MAX_RETRY_FOR: u32 = 24 * 60 * 60;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    #[serde(default = "default_listen")]
    pub listen: SocketAddr,
    /// States that a proxy in front of the server ends TLS. Without it, the
    /// server listens on the loopback interface only.
    #[serde(default)]
    pub behind_tls_proxy: bool,
    pub database: PathBuf,
    pub api_token_file: PathBuf,
    /// Records that may wait for normalization before senders are held back.
    #[serde(default = "default_max_pending")]
    pub max_pending: u32,
    /// How long after its time an event may arrive and still count.
    #[serde(default = "default_lateness")]
    pub lateness_seconds: u32,
    /// How long records and events are kept. Those of a finding stay.
    #[serde(default = "default_retention")]
    pub retention_days: u32,
    #[serde(default)]
    pub backup: BackupConfig,
    /// Without it, nobody learns from the server that it stopped.
    pub heartbeat: Option<HeartbeatConfig>,
    /// Without it, alerts are in the API only.
    pub alerts: Option<EndpointConfig>,
    pub connectors: Vec<ConnectorConfig>,
}

/// Copies of the database that the server makes while it works.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct BackupConfig {
    /// Without it, `backups` beside the database. Another disk is better.
    pub directory: Option<PathBuf>,
    pub every_hours: u32,
    /// With 0, none are made, and those that are there stay.
    pub keep: u32,
}

impl Default for BackupConfig {
    fn default() -> Self {
        Self {
            directory: None,
            every_hours: 24,
            keep: 7,
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HeartbeatConfig {
    /// Has the address, which is a secret. Must use https outside this host.
    pub url_file: PathBuf,
    #[serde(default = "default_every")]
    pub every_seconds: u32,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConnectorConfig {
    pub bundle: PathBuf,
    pub token_file: PathBuf,
    /// Report the connector as silent when nothing arrives for this long.
    /// Without it, the server does not judge: some sources rarely send.
    pub silent_after_seconds: Option<u32>,
    /// Without it, no playbook can use the actions of the bundle.
    pub actions: Option<ActionsConfig>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActionsConfig {
    /// Receives the signed requests. Must use https outside this host.
    pub url: String,
    pub secret_file: PathBuf,
    /// How long a step is sent again that the connector did not take. With 0,
    /// it fails at once.
    #[serde(default = "default_retry_for")]
    pub retry_for_seconds: u32,
}

impl ActionsConfig {
    fn open(&self) -> Result<Actions, String> {
        Ok(Actions {
            endpoint: Endpoint::from_file(&self.url, &self.secret_file)?,
            retry_for: Millis::from(self.retry_for_seconds) * 1000,
        })
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EndpointConfig {
    /// Receives the signed requests. Must use https outside this host.
    pub url: String,
    pub secret_file: PathBuf,
}

impl EndpointConfig {
    fn open(&self) -> Result<Endpoint, String> {
        Endpoint::from_file(&self.url, &self.secret_file)
    }
}

fn default_listen() -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], 8787))
}

fn default_max_pending() -> u32 {
    100_000
}

fn default_lateness() -> u32 {
    60
}

fn default_every() -> u32 {
    60
}

fn default_retry_for() -> u32 {
    15 * 60
}

fn default_retention() -> u32 {
    90
}

impl Config {
    /// Paths in the file are relative to its directory.
    pub fn load(path: &Path) -> Result<Self, String> {
        let text = std::fs::read_to_string(path)
            .map_err(|error| format!("{}: {error}", path.display()))?;
        let mut config: Self =
            yaml_serde::from_str(&text).map_err(|error| format!("{}: {error}", path.display()))?;
        if !config.listen.ip().is_loopback() && !config.behind_tls_proxy {
            return Err(format!(
                "{}: `listen` is reachable from other hosts, which needs a TLS proxy and `behind_tls_proxy: true`",
                path.display()
            ));
        }
        if config.retention_days == 0 {
            return Err(format!(
                "{}: `retention_days` must be at least 1",
                path.display()
            ));
        }
        if config.backup.every_hours == 0 {
            return Err(format!(
                "{}: `every_hours` must be at least 1",
                path.display()
            ));
        }
        let base = path.parent().unwrap_or(Path::new("."));
        config.database = base.join(&config.database);
        config.api_token_file = base.join(&config.api_token_file);
        if let Some(directory) = &mut config.backup.directory {
            *directory = base.join(&*directory);
        }
        if let Some(heartbeat) = &mut config.heartbeat {
            heartbeat.url_file = base.join(&heartbeat.url_file);
            if heartbeat.every_seconds < MIN_EVERY {
                return Err(format!(
                    "{}: `every_seconds` must be at least {MIN_EVERY}",
                    path.display()
                ));
            }
        }
        if let Some(alerts) = &mut config.alerts {
            alerts.secret_file = base.join(&alerts.secret_file);
        }
        for connector in &mut config.connectors {
            connector.bundle = base.join(&connector.bundle);
            connector.token_file = base.join(&connector.token_file);
            if let Some(actions) = &mut connector.actions {
                actions.secret_file = base.join(&actions.secret_file);
                if actions.retry_for_seconds > MAX_RETRY_FOR {
                    return Err(format!(
                        "{}: `retry_for_seconds` must be at most {MAX_RETRY_FOR}",
                        path.display()
                    ));
                }
            }
        }
        Ok(config)
    }

    /// How to copy the database. `None` when nobody wants copies.
    #[must_use]
    pub fn backup(&self) -> Option<Plan> {
        let BackupConfig {
            directory,
            every_hours,
            keep,
        } = &self.backup;
        (*keep > 0).then(|| Plan {
            database: self.database.clone(),
            directory: directory
                .clone()
                .unwrap_or_else(|| backup::beside(&self.database)),
            every: Millis::from(*every_hours) * 60 * 60 * 1000,
            keep: usize::try_from(*keep).unwrap_or(usize::MAX),
        })
    }

    pub fn heartbeat(&self) -> Result<Option<Heartbeat>, String> {
        let read = |one: &HeartbeatConfig| {
            Heartbeat::from_file(&one.url_file, Duration::from_secs(one.every_seconds.into()))
        };
        self.heartbeat.as_ref().map(read).transpose()
    }

    /// Where alerts go.
    pub fn alerts(&self) -> Result<Option<Endpoint>, String> {
        self.alerts.as_ref().map(EndpointConfig::open).transpose()
    }

    /// Loads every bundle and token. One token opens one thing only.
    ///
    /// Without a `store`, the bundles are those of the directories. With one,
    /// a bundle that a person changed is used as it was stored, unless it is
    /// one of those to `take` from its directory.
    pub fn start(
        &self,
        api: &Token,
        store: Option<&Store>,
        take: impl Fn(&str) -> bool,
    ) -> Result<Start, String> {
        let mut sources: BTreeMap<String, Source> = BTreeMap::new();
        let (mut taken, mut passed_over) = (Vec::new(), BTreeSet::new());
        for entry in &self.connectors {
            let place = |error: ConnectorError| format!("{}: {error}", entry.bundle.display());
            let files = Files::open(&entry.bundle).map_err(place)?;
            let name = files.name().map_err(place)?;
            if sources.contains_key(&name) {
                return Err(format!("two connectors are named `{name}`"));
            }
            let choice = match store {
                Some(store) => choose(store, &name, &files, take(&name))
                    .map_err(|error| format!("the stored bundle of `{name}`: {error}"))?,
                None => Choice::Taken,
            };
            let connector = match choice {
                Choice::Taken => {
                    taken.push((name.clone(), files.clone()));
                    Connector::read(files).map_err(place)?
                }
                Choice::Stored(revision, files, is_passed_over) => {
                    if is_passed_over {
                        passed_over.insert(name.clone());
                    }
                    Connector::read(files).map_err(|error| {
                        format!(
                            "revision {revision} of `{name}`: {error}\n\
                             `pasu-server import` takes the files of the directory instead"
                        )
                    })?
                }
            };
            let token = Token::from_file(&entry.token_file)?;
            if token.same(api) || sources.values().any(|other| other.token.same(&token)) {
                return Err(format!(
                    "{}: the token is used elsewhere",
                    entry.token_file.display()
                ));
            }
            let actions = entry
                .actions
                .as_ref()
                .map(ActionsConfig::open)
                .transpose()?;
            let silent_after = entry.silent_after_seconds;
            let source = Source {
                connector: Arc::new(connector),
                token,
                silent_after: silent_after.map(|seconds| Millis::from(seconds) * 1000),
                actions,
                added: false,
            };
            sources.insert(name, source);
        }
        if let Some(store) = store {
            add_stored(&mut sources, store)?;
        }
        let mut setup = Setup::new(sources, self.lateness_seconds).map_err(|problems| {
            let problems: Vec<_> = problems.iter().map(ToString::to_string).collect();
            problems.join("\n")
        })?;
        setup.passed_over = passed_over;
        if let Some(store) = store {
            let past = store.past_names();
            let past = past.map_err(|error| format!("the names of earlier bundles: {error}"))?;
            setup.recall(Names::past(&past));
        }
        Ok(Start { setup, taken })
    }
}

/// What a server starts with.
pub struct Start {
    pub setup: Setup,
    /// The bundles that were taken from their directories and that the store
    /// does not have yet.
    pub taken: Vec<(String, Files)>,
}

impl Start {
    /// Stores the bundles that were taken, and which playbooks start without a
    /// person.
    pub fn save(&self, store: &mut Store, now: Millis) -> Result<(), Error> {
        let taken = self.taken.iter().map(|(name, files)| (&**name, files));
        let taken: Vec<_> = taken.collect();
        let automatic = self.setup.playbooks.automatic();
        store.save_revisions(&taken, None, &automatic, now)
    }
}

enum Choice {
    /// The files of the directory, which are to be stored.
    Taken,
    /// The bundle that is stored, with its revision and whether the directory
    /// has files that the server never took.
    Stored(i64, Files, bool),
}

/// Adds the connectors that were added while a server ran.
fn add_stored(sources: &mut BTreeMap<String, Source>, store: &Store) -> Result<(), String> {
    let stored = |error: Error| format!("the connectors of the database: {error}");
    for (name, token) in store.added_connectors().map_err(stored)? {
        if sources.contains_key(&name) {
            return Err(format!(
                "`{name}` is in the configuration file and was also added to the running server"
            ));
        }
        let (revision, files) = store
            .revision(&name)
            .map_err(stored)?
            .ok_or_else(|| format!("`{name}` has no stored bundle"))?;
        let connector = Connector::read(files)
            .map_err(|error| format!("revision {} of `{name}`: {error}", revision.number))?;
        let source = Source {
            connector: Arc::new(connector),
            token,
            silent_after: None,
            actions: None,
            added: true,
        };
        sources.insert(name, source);
    }
    Ok(())
}

/// The directory counts until a person changes the bundle over the API.
fn choose(store: &Store, name: &str, files: &Files, take: bool) -> Result<Choice, Error> {
    let Some((revision, stored)) = store.revision(name)? else {
        return Ok(Choice::Taken);
    };
    if stored.is_empty() {
        return Ok(Choice::Taken);
    }
    if stored == *files {
        return Ok(Choice::Stored(revision.number, stored, false));
    }
    if take || revision.origin == Origin::Files {
        return Ok(Choice::Taken);
    }
    let last = store.revision_of_files(name)?;
    let is_passed_over = last.is_none_or(|(_, last)| last != *files);
    Ok(Choice::Stored(revision.number, stored, is_passed_over))
}
