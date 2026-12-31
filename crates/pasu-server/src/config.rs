//! The settings a server starts with.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use serde::Deserialize;

use crate::detect::Detector;
use crate::event::Millis;
use crate::ingest::Source;
use crate::normalize::Connector;
use crate::playbook::Playbooks;
use crate::token::Token;
use crate::webhook::Endpoint;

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
    pub connectors: Vec<ConnectorConfig>,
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
        let base = path.parent().unwrap_or(Path::new("."));
        config.database = base.join(&config.database);
        config.api_token_file = base.join(&config.api_token_file);
        for connector in &mut config.connectors {
            connector.bundle = base.join(&connector.bundle);
            connector.token_file = base.join(&connector.token_file);
            if let Some(actions) = &mut connector.actions {
                actions.secret_file = base.join(&actions.secret_file);
            }
        }
        Ok(config)
    }

    /// Loads every bundle and token. One token opens one thing only.
    pub fn sources(&self, api: &Token) -> Result<BTreeMap<String, Source>, String> {
        let mut sources: BTreeMap<String, Source> = BTreeMap::new();
        for entry in &self.connectors {
            let connector = Connector::load(&entry.bundle)
                .map_err(|error| format!("{}: {}", entry.bundle.display(), error.0))?;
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
                .map(|one| Endpoint::from_file(&one.url, &one.secret_file))
                .transpose()?;
            let name = connector.name().to_owned();
            if sources
                .insert(
                    name.clone(),
                    Source {
                        connector,
                        token,
                        silent_after: entry
                            .silent_after_seconds
                            .map(|seconds| Millis::from(seconds) * 1000),
                        actions,
                    },
                )
                .is_some()
            {
                return Err(format!("two connectors are named `{name}`"));
            }
        }
        Ok(sources)
    }

    /// The playbooks of all connectors, and what is odd about them.
    pub fn playbooks(
        sources: &BTreeMap<String, Source>,
        detector: &Detector,
    ) -> Result<(Playbooks, Vec<String>), String> {
        let sources = sources.values();
        let connectors: Vec<_> = sources
            .map(|source| (&source.connector, source.actions.is_some()))
            .collect();
        Playbooks::new(&connectors, &detector.rules())
    }

    /// Reads the rules of all connectors together: a rule can use the events
    /// of several ones.
    pub fn detector(sources: &BTreeMap<String, Source>) -> Result<Detector, String> {
        let rules: Vec<_> = sources
            .values()
            .flat_map(|source| source.connector.rules().iter().cloned())
            .collect();
        Detector::new(&rules).map_err(|error| error.to_string())
    }
}
