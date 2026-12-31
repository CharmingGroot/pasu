//! Connector bundles. The only module that uses moldette.
//!
//! A bundle is a directory:
//!
//! ```text
//! connector.yaml   name, version, group, records, event_id
//! normalize.yaml   one moldette configuration
//! examples.yaml    records and the values expected of them
//! rules/*.yaml     correlation rules, returned as they are
//! ```

mod check;
mod convert;
mod examples;
mod files;
mod records;

use std::fmt;
use std::path::Path;

use moldette::config::{Config, Registry};
use moldette::{Context, Pipeline, Response, Timestamp};
use serde::{Deserialize, Serialize};

use crate::event::{Millis, Outcome, Raw};
use files::Files;
use records::Framing;

const MANIFEST: &str = "connector.yaml";
const CONFIGURATION: &str = "normalize.yaml";
const EXAMPLES: &str = "examples.yaml";
const MAX_LABEL: usize = 64;

/// One loaded connector bundle.
#[derive(Debug)]
pub struct Connector {
    manifest: Manifest,
    pipeline: Pipeline,
    rules: Vec<(String, String)>,
    kinds: Vec<String>,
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
}

#[derive(Debug)]
pub struct ConnectorError(pub String);

impl fmt::Display for ConnectorError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for ConnectorError {}

impl Connector {
    /// Reads and checks a bundle directory, and runs its examples.
    pub fn load(directory: &Path) -> Result<Self, ConnectorError> {
        let files = Files::open(directory)?;

        let manifest: Manifest = yaml_serde::from_str(&files.read(MANIFEST)?)
            .map_err(|error| files.error(MANIFEST, error))?;
        manifest
            .check()
            .map_err(|reason| files.error(MANIFEST, reason))?;

        let text = files.read(CONFIGURATION)?;
        let (pipeline, checked) =
            read_configuration(&text).map_err(|reason| files.error(CONFIGURATION, reason))?;

        let rules = files.rules(&manifest.name)?;
        let connector = Self {
            manifest,
            pipeline,
            rules,
            kinds: checked.kinds.iter().cloned().collect(),
            warnings: Vec::new(),
        };
        let untested = examples::run(&connector, &files.read(EXAMPLES)?, &checked)
            .map_err(|reason| files.error(EXAMPLES, reason))?;
        Ok(Self {
            warnings: [checked.warnings, untested].concat(),
            ..connector
        })
    }

    #[must_use]
    pub fn name(&self) -> &str {
        &self.manifest.name
    }

    #[must_use]
    pub fn version(&self) -> &str {
        &self.manifest.version
    }

    #[must_use]
    pub fn group(&self) -> Group {
        self.manifest.group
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

    /// Findings that do not stop the bundle from loading, such as a
    /// classification rule that never applies or that no example covers.
    #[must_use]
    pub fn warnings(&self) -> &[String] {
        &self.warnings
    }

    /// Divides a request body into records. An error rejects the whole body.
    pub fn records(&self, body: &[u8]) -> Result<Vec<String>, String> {
        self.manifest.records.divide(body)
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
        Ok(())
    }
}

fn is_label(text: &str, allowed: impl Fn(char) -> bool) -> bool {
    (1..=MAX_LABEL).contains(&text.len()) && text.chars().all(allowed)
}

fn read_configuration(text: &str) -> Result<(Pipeline, check::Checked), String> {
    let config = Config::from_yaml(text).map_err(|error| error.to_string())?;
    let specs = config
        .build(&Registry::new())
        .map_err(|error| error.to_string())?;
    let pipeline = Pipeline::from_specs(&specs).map_err(|error| error.to_string())?;
    let checked = check::check(&config, &specs)?;
    Ok((pipeline, checked))
}

/// A time without a year is read as the one closest to `received_at`.
fn context(received_at: Millis) -> Option<Context> {
    let nanos = u32::try_from(received_at.rem_euclid(1000)).ok()? * 1_000_000;
    Timestamp::new(received_at.div_euclid(1000), nanos, 0).map(Context::with_reference)
}
