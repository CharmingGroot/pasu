//! Connector bundles. The only module that uses moldette.
//!
//! A bundle is a directory:
//!
//! ```text
//! connector.yaml   name, version, group, records, event_id
//! normalize.yaml   moldette: which value of a record goes into which field
//! classifier.yaml  moldette: kind, rule, techniques and severity
//! examples.yaml    records and the values expected of them
//! rules/*.yaml     correlation rules, returned as they are
//! playbooks/*.yaml what can be done about an incident, returned as it is
//! names.yaml       what a screen calls them, optional
//! ```
//!
//! With `assets` in `connector.yaml` the records describe assets and not
//! events, and there is no `classifier.yaml`.

mod assets;
mod check;
mod configuration;
mod convert;
pub mod draft;
mod examples;
mod files;
mod records;

use std::collections::BTreeMap;
use std::fmt;
use std::path::Path;

use moldette::{Context, Pipeline, Response, Timestamp};
use serde::{Deserialize, Serialize};

use crate::asset::Kind;
use crate::event::{Millis, Outcome, Raw};
use crate::names::Bundle;
use crate::playbook::Action;
use files::error;
pub use files::Files;
use records::Framing;

const MANIFEST: &str = "connector.yaml";
const CONFIGURATION: &str = "normalize.yaml";
const CLASSIFIER: &str = "classifier.yaml";
const EXAMPLES: &str = "examples.yaml";
const NAMES: &str = "names.yaml";
const MAX_LABEL: usize = 64;

/// One loaded connector bundle.
#[derive(Debug)]
pub struct Connector {
    manifest: Manifest,
    files: Files,
    pipeline: Pipeline,
    rules: Vec<(String, String)>,
    playbooks: Vec<(String, String)>,
    kinds: Vec<String>,
    names: Bundle,
    warnings: Vec<String>,
}

/// Where the events of a connector come from, to show similar ones together.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Group {
    /// Records of AI agents.
    Agent,
    /// Other systems.
    External,
    /// A bundle that does not name a group.
    #[default]
    Custom,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    name: String,
    version: String,
    #[serde(default)]
    group: Group,
    records: Framing,
    /// JSON pointer to the id that the source gave a record.
    event_id: Option<String>,
    /// The records describe assets.
    assets: Option<Assets>,
    /// What the system behind the connector can be asked to do.
    #[serde(default)]
    actions: BTreeMap<String, Action>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Assets {
    /// The kinds of which the source should know every asset. One that it does
    /// not have needs a look.
    #[serde(default)]
    pub covers: Vec<Kind>,
}

/// Why a bundle cannot be used.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConnectorError {
    /// The path in the bundle. `None` if the bundle as a whole is meant.
    pub file: Option<String>,
    pub reason: String,
}

impl ConnectorError {
    pub(crate) fn new(file: Option<&str>, reason: impl fmt::Display) -> Self {
        Self {
            file: file.filter(|file| !file.is_empty()).map(str::to_owned),
            reason: reason.to_string(),
        }
    }
}

impl fmt::Display for ConnectorError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.file {
            Some(file) => write!(f, "{file}: {}", self.reason),
            None => f.write_str(&self.reason),
        }
    }
}

impl std::error::Error for ConnectorError {}

impl Connector {
    /// Reads and checks a bundle directory, and runs its examples.
    pub fn load(directory: &Path) -> Result<Self, ConnectorError> {
        Self::read(Files::open(directory)?)
    }

    /// Checks a bundle and runs its examples.
    pub fn read(files: Files) -> Result<Self, ConnectorError> {
        let manifest: Manifest = yaml_serde::from_str(files.text(MANIFEST)?)
            .map_err(|reason| error(MANIFEST, reason))?;
        manifest.check().map_err(|reason| error(MANIFEST, reason))?;

        let fields = files.text(CONFIGURATION)?;
        let (pipeline, checked) = if manifest.assets.is_none() {
            configuration::read(fields, files.text(CLASSIFIER)?)
                .map_err(|refused| error(refused.file, refused.reason))?
        } else if files.optional(CLASSIFIER).is_some() {
            return Err(error(
                CLASSIFIER,
                "a connector for assets has no classifier",
            ));
        } else {
            assets::read(fields).map_err(|reason| error(CONFIGURATION, reason))?
        };
        if pipeline.has_header() && manifest.records != Framing::Lines {
            let reason = "parser.header needs `records: lines` in connector.yaml";
            return Err(error(CONFIGURATION, reason));
        }

        let rules = files.rules(&manifest.name);
        let playbooks = files.playbooks(&manifest.name);
        let names = match files.optional(NAMES) {
            Some(text) => Bundle::read(text).map_err(|reason| error(NAMES, reason))?,
            None => Bundle::default(),
        };
        let connector = Self {
            manifest,
            files,
            pipeline,
            rules,
            playbooks,
            kinds: checked.kinds.iter().cloned().collect(),
            names,
            warnings: Vec::new(),
        };
        let untested = examples::run(&connector, connector.files.text(EXAMPLES)?, &checked)
            .map_err(|reason| error(EXAMPLES, reason))?;
        Ok(Self {
            warnings: [checked.warnings, untested].concat(),
            ..connector
        })
    }

    #[must_use]
    pub fn name(&self) -> &str {
        &self.manifest.name
    }

    /// What the bundle was read from.
    #[must_use]
    pub fn files(&self) -> &Files {
        &self.files
    }

    #[must_use]
    pub fn version(&self) -> &str {
        &self.manifest.version
    }

    #[must_use]
    pub fn group(&self) -> Group {
        self.manifest.group
    }

    #[must_use]
    pub(crate) fn names(&self) -> &Bundle {
        &self.names
    }

    /// The kinds that its classification rules give, sorted.
    #[must_use]
    pub fn kinds(&self) -> &[String] {
        &self.kinds
    }

    /// Texts of the correlation rule files of the bundle, with their names.
    #[must_use]
    pub fn rules(&self) -> &[(String, String)] {
        &self.rules
    }

    /// Texts of the playbook files of the bundle, with their names.
    #[must_use]
    pub fn playbooks(&self) -> &[(String, String)] {
        &self.playbooks
    }

    #[must_use]
    pub fn actions(&self) -> &BTreeMap<String, Action> {
        &self.manifest.actions
    }

    /// Findings that do not stop the bundle from loading, such as a
    /// classification rule that never applies or that no example covers.
    #[must_use]
    pub fn warnings(&self) -> &[String] {
        &self.warnings
    }

    /// `None` for a connector of events.
    #[must_use]
    pub fn assets(&self) -> Option<&Assets> {
        self.manifest.assets.as_ref()
    }

    /// Divides a request body into records. An error rejects the whole body.
    pub fn records(&self, body: &[u8]) -> Result<Vec<String>, String> {
        let mut records = self.manifest.records.divide(body)?;
        if self.pipeline.has_header() {
            // Columns in another order would fill the wrong fields.
            let header = records.remove(0);
            self.pipeline
                .check_header(&header)
                .map_err(|_| "the first line does not name the expected columns".to_owned())?;
        }
        Ok(records)
    }

    /// Whether the records arrive as OTLP, already divided.
    #[must_use]
    pub fn takes_otlp(&self) -> bool {
        self.manifest.records == Framing::Otlp
    }

    /// The id the source gave a record, or `None` if the bundle names none or
    /// the record has no text or whole number there.
    #[must_use]
    pub fn source_id(&self, record: &str) -> Option<String> {
        let pointer = self.manifest.event_id.as_deref()?;
        let record: serde_json::Value = serde_json::from_str(record).ok()?;
        match record.pointer(pointer)? {
            serde_json::Value::String(id) if !id.trim().is_empty() => Some(id.clone()),
            // A larger number is read as a float, which two ids could share.
            serde_json::Value::Number(id) if !id.is_f64() => Some(id.to_string()),
            _ => None,
        }
    }

    #[must_use]
    pub fn normalize(&self, raw: &Raw) -> Outcome {
        let Some(context) = context(raw.received_at) else {
            return convert::quarantined("received_at is out of range");
        };
        self.outcome(&self.pipeline.process_with(&raw.body, &context), raw)
    }

    fn outcome(&self, response: &Response<'_>, raw: &Raw) -> Outcome {
        if self.manifest.assets.is_some() {
            return assets::outcome(response);
        }
        convert::outcome(response, raw, self.version())
    }
}

impl Manifest {
    fn check(&self) -> Result<(), String> {
        let is_name = |c: char| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-';
        if !is_label(&self.name, is_name) {
            return Err(format!(
                "name must be 1 to {MAX_LABEL} of the characters a-z, 0-9 and -"
            ));
        }
        if let Some(action) = self.actions.keys().find(|one| !is_label(one, is_name)) {
            return Err(format!(
                "the action `{action}` must be 1 to {MAX_LABEL} of the characters a-z, 0-9 and -"
            ));
        }
        for (name, action) in &self.actions {
            let Some(undo) = &action.undo else { continue };
            let same = |other: &Action| other.target == action.target;
            if undo == name || !self.actions.get(undo).is_some_and(same) {
                return Err(format!(
                    "`undo` of `{name}` must be another action with the same target"
                ));
            }
        }
        let is_version = |c: char| c.is_ascii_alphanumeric() || ".-+_".contains(c);
        if !is_label(&self.version, is_version) {
            return Err(format!(
                "version must be 1 to {MAX_LABEL} letters, digits or . - + _"
            ));
        }
        if self
            .event_id
            .as_ref()
            .is_some_and(|pointer| !pointer.starts_with('/'))
        {
            return Err("event_id must be a JSON pointer such as /id".to_owned());
        }
        if self.assets.is_some() && self.event_id.is_some() {
            return Err("event_id is for events: an asset has its id in normalize.yaml".to_owned());
        }
        Ok(())
    }
}

fn is_label(text: &str, allowed: impl Fn(char) -> bool) -> bool {
    (1..=MAX_LABEL).contains(&text.len()) && text.chars().all(allowed)
}

/// A time without a year is read as the one closest to `received_at`.
fn context(received_at: Millis) -> Option<Context> {
    let nanos = u32::try_from(received_at.rem_euclid(1000)).ok()? * 1_000_000;
    Timestamp::new(received_at.div_euclid(1000), nanos, 0).map(Context::with_reference)
}
