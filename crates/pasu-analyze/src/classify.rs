//! Labels for the records of a run, from an operator's moldette configuration.
//!
//! A chainette rule compares no path or host with a text. The configuration
//! does, and gives a record tags and values that rules can ask for. It only
//! adds: the kind and the values the analysis gave stay as they are, so no
//! configuration can hide a record from a rule.

use std::path::Path;

use anyhow::Context as _;
use moldette::config::{Config, Registry};
use moldette::{Pipeline, Response, Type, Value};
use serde_json::json;

/// The classifier, as a report names it. The dependency is pinned to it.
pub const ENGINE: &str = "moldette/0.28.0";
/// The schema field whose text, or texts, become tags.
const TAG: &str = "tag";
/// What the analysis gives, and the names a rule already has a meaning for.
const RESERVED: [&str; 6] = ["kind", "entity", "path", "host", "port", "call"];

/// A checked configuration.
#[derive(Debug, Clone)]
pub struct Classifier {
    pipeline: Pipeline,
    name: String,
    version: u32,
}

/// What a configuration gives one record.
#[derive(Debug, Default, PartialEq)]
pub(crate) struct Labels {
    pub tags: Vec<String>,
    pub values: Vec<(String, Label)>,
}

#[derive(Debug, PartialEq)]
pub(crate) enum Label {
    Text(String),
    Number(f64),
}

impl Classifier {
    /// Read a configuration.
    ///
    /// # Errors
    /// When it cannot be read, is over [`crate::rules::FILE_LIMIT`] or is
    /// refused by the engine, or when its schema has a field that rules
    /// cannot use.
    pub fn read(path: &Path) -> anyhow::Result<Self> {
        let text = crate::rules::read_limited(path, "classification")?;
        Self::parse(&text)
            .with_context(|| format!("read the classification file {}", path.display()))
    }

    fn parse(text: &str) -> anyhow::Result<Self> {
        let config = Config::from_yaml(text)?;
        // Over the step limit a condition does not hold, and nothing says so.
        anyhow::ensure!(
            config
                .limits
                .as_ref()
                .is_none_or(|limits| limits.backtrack_steps.is_none()),
            "backtrack_steps is not supported: a record over it would lose its labels unnoticed"
        );
        let specs = config.build(&Registry::new())?;
        let pipeline = Pipeline::from_specs(&specs)?;
        let schema = specs
            .resp()
            .context("the configuration has no resp section")?
            .schema();
        for field in schema.fields() {
            let name = field.name();
            anyhow::ensure!(
                !RESERVED.contains(&name),
                "the schema field {name} is reserved: a configuration cannot replace it"
            );
            // A time would be on no clock the analysis knows.
            anyhow::ensure!(
                matches!(
                    field.ty(),
                    Type::String | Type::Int | Type::Float | Type::Bool | Type::Ip
                ),
                "the schema field {name} has the type {}, which rules cannot compare",
                field.ty()
            );
            if name == TAG {
                anyhow::ensure!(field.ty() == Type::String, "the field tag must be a string");
            } else {
                anyhow::ensure!(
                    !field.is_list(),
                    "the schema field {name} is a list, and only tag can be one"
                );
            }
        }
        Ok(Self {
            pipeline,
            name: schema.name().to_string(),
            version: schema.version(),
        })
    }

    pub(crate) fn describe(&self) -> serde_json::Value {
        json!({"engine": ENGINE, "schema": self.name, "version": self.version})
    }

    /// The labels of one record, or none when the configuration could not
    /// read it. A record that no rule applies to has empty labels.
    pub(crate) fn labels(&self, record: &serde_json::Value) -> Option<Labels> {
        let raw = record.to_string();
        let Response::Ok(mapped) = self.pipeline.process(&raw) else {
            return None;
        };
        let mut out = Labels::default();
        for (name, value) in mapped.iter() {
            if name == TAG {
                let items = match value {
                    Value::List(items) => items.as_slice(),
                    one => std::slice::from_ref(one),
                };
                out.tags.extend(items.iter().filter_map(text));
            } else if let Some(label) = label(value) {
                out.values.push((name.to_string(), label));
            }
        }
        Some(out)
    }
}

/// None for a type that [`Classifier::read`] refuses.
fn label(value: &Value<'_>) -> Option<Label> {
    match value {
        #[allow(clippy::cast_precision_loss)] // Exact up to 2^53.
        Value::Int(number) => Some(Label::Number(*number as f64)),
        Value::Float(number) => Some(Label::Number(*number)),
        other => text(other).map(Label::Text),
    }
}

fn text(value: &Value<'_>) -> Option<String> {
    match value {
        Value::Str(text) => Some(text.to_string()),
        Value::Bool(flag) => Some(flag.to_string()),
        Value::Ip(address) => Some(address.to_string()),
        _ => None,
    }
}
