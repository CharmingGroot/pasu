//! What every configuration has in common: the output fields, and one
//! classifier that names the rule that applied.

use std::collections::BTreeSet;

use moldette::config::{ClassifierEntry, Config, DiagnosticKind, Specs};
use moldette::{Field, OutputSchema, Type};

use super::convert::severity;

pub(super) mod field {
    pub(in crate::normalize) const OCCURRED_AT: &str = "occurred_at";
    pub(in crate::normalize) const SEVERITY: &str = "severity";
    pub(in crate::normalize) const SOURCE_SEVERITY: &str = "source_severity";
    pub(in crate::normalize) const KIND: &str = "kind";
    pub(in crate::normalize) const RULE: &str = "rule";
    pub(in crate::normalize) const TECHNIQUES: &str = "techniques";
    pub(in crate::normalize) const HOST: &str = "host";
    pub(in crate::normalize) const USER: &str = "user";
    pub(in crate::normalize) const PROCESS: &str = "process";
    pub(in crate::normalize) const SRC_IP: &str = "src_ip";
    pub(in crate::normalize) const DST_IP: &str = "dst_ip";
    pub(in crate::normalize) const RUN: &str = "run";
}

/// Every schema declares all of them, also those its source does not have:
/// a misspelled name would otherwise become one of the other values.
const FIELDS: [(&str, Type); 12] = [
    (field::OCCURRED_AT, Type::Timestamp),
    (field::SEVERITY, Type::String),
    (field::SOURCE_SEVERITY, Type::String),
    (field::KIND, Type::String),
    (field::RULE, Type::String),
    (field::TECHNIQUES, Type::String),
    (field::HOST, Type::String),
    (field::USER, Type::String),
    (field::PROCESS, Type::String),
    (field::SRC_IP, Type::Ip),
    (field::DST_IP, Type::Ip),
    (field::RUN, Type::String),
];

/// Names with a meaning of their own in a correlation rule.
const RESERVED: [&str; 2] = ["entity", "tag"];

pub(super) struct Checked {
    pub(super) schema: OutputSchema,
    /// The names of the classification rules.
    pub(super) rules: BTreeSet<String>,
    /// The kinds they give.
    pub(super) kinds: BTreeSet<String>,
    pub(super) warnings: Vec<String>,
}

pub(super) fn is_fixed(name: &str) -> bool {
    FIELDS.iter().any(|(fixed, _)| *fixed == name)
}

pub(super) fn check(config: &Config, specs: &Specs) -> Result<Checked, String> {
    let checked = check_common(config, specs, is_fixed)?;
    check_schema(&checked.schema)?;
    Ok(checked)
}

/// What events and assets have in common. A field that `is_fixed` can have no
/// value without a warning.
pub(super) fn check_common(
    config: &Config,
    specs: &Specs,
    is_fixed: impl Fn(&str) -> bool,
) -> Result<Checked, String> {
    let (Some(_), Some(_), Some(resp)) = (&config.parser, &config.mapper, specs.resp()) else {
        return Err("parser, mapper and resp are required".to_owned());
    };
    // Over the limit a rule does not apply, and no response says so.
    if config
        .limits
        .as_ref()
        .is_some_and(|limits| limits.backtrack_steps.is_some())
    {
        return Err("limits.backtrack_steps is not supported".to_owned());
    }
    let warnings = specs.report().diagnostics().iter().filter(|diagnostic| {
        !matches!(diagnostic.kind(), DiagnosticKind::AbsentField(name) if is_fixed(name))
    });
    Ok(Checked {
        schema: resp.schema().clone(),
        rules: BTreeSet::new(),
        kinds: BTreeSet::new(),
        warnings: warnings.map(ToString::to_string).collect(),
    })
}

fn check_schema(schema: &OutputSchema) -> Result<(), String> {
    for (name, ty) in FIELDS {
        let Some(field) = schema.field(name) else {
            return Err(format!("the schema has no field `{name}`"));
        };
        let is_list = name == field::TECHNIQUES;
        if field.ty() != ty || field.is_list() != is_list {
            let list = if is_list { "a list of" } else { "a single" };
            return Err(format!("the schema field `{name}` must be {list} {ty}"));
        }
    }
    if !schema
        .field(field::SEVERITY)
        .is_some_and(Field::is_required)
    {
        return Err("the schema field `severity` must be required".to_owned());
    }
    for name in [field::KIND, field::RULE, field::TECHNIQUES] {
        if schema.field(name).is_some_and(Field::is_required) {
            return Err(format!(
                "the schema field `{name}` must not be required: a record that no rule applies to is kept"
            ));
        }
    }
    schema
        .fields()
        .iter()
        .filter(|field| !is_fixed(field.name()))
        .try_for_each(check_value_field)
}

fn check_value_field(field: &Field) -> Result<(), String> {
    let name = field.name();
    if RESERVED.contains(&name) {
        return Err(format!("the schema field name `{name}` is reserved"));
    }
    if field.is_list() {
        return Err(format!("the schema field `{name}` must not be a list"));
    }
    match field.ty() {
        Type::String | Type::Int | Type::Float | Type::Bool | Type::Ip => Ok(()),
        ty => Err(format!(
            "the schema field `{name}` has the type {ty}, which an event has no value for"
        )),
    }
}

/// Kind and rule are given together or not at all, by one classifier. Adds
/// the names of its rules and the kinds to `checked`.
pub(super) fn check_classifier(config: &Config, checked: &mut Checked) -> Result<(), String> {
    let mapper = config.mapper.as_ref().ok_or("mapper is required")?;
    let is_class = |name: &str| name == field::KIND || name == field::RULE;
    let mut classifiers = mapper
        .classifiers
        .iter()
        .filter(|classifier| classifier.fields.iter().any(|name| is_class(name)));
    let (Some(classifier), None) = (classifiers.next(), classifiers.next()) else {
        return Err("exactly one classifier must give the fields `kind` and `rule`".to_owned());
    };
    if mapper.explicit_rules || mapper.rules.iter().any(|rule| is_class(&rule.target)) {
        return Err("`kind` and `rule` must come from the classifier without a rule".to_owned());
    }
    if classifier.default.iter().any(|(name, _)| is_class(name)) {
        return Err("the default of the classifier must not give `kind` or `rule`".to_owned());
    }

    let mut names = BTreeSet::new();
    let mut kinds = BTreeSet::new();
    for (index, rule) in classifier.rules.iter().enumerate() {
        let (Some(kind), Some(name)) = (
            value(&rule.values, field::KIND),
            value(&rule.values, field::RULE),
        ) else {
            return Err(format!(
                "classifier rule {index} must give both `kind` and `rule`"
            ));
        };
        if !is_kind(kind) {
            return Err(format!(
                "classifier rule {index}: the kind `{kind}` must consist of a-z, 0-9 and _"
            ));
        }
        if name.trim().is_empty() {
            return Err(format!("classifier rule {index}: the name is empty"));
        }
        if !names.insert(name.to_owned()) {
            return Err(format!("two classifier rules have the name `{name}`"));
        }
        kinds.insert(kind.to_owned());
    }

    if !mapper
        .rules
        .iter()
        .any(|rule| rule.target == field::SEVERITY)
    {
        check_severities(classifier)?;
    }
    checked.rules = names;
    checked.kinds = kinds;
    Ok(())
}

fn check_severities(classifier: &ClassifierEntry) -> Result<(), String> {
    let values = classifier.rules.iter().map(|rule| &rule.values);
    values
        .chain([&classifier.default])
        .filter_map(|values| value(values, field::SEVERITY))
        .find(|text| severity(text).is_none())
        .map_or(Ok(()), |text| {
            Err(format!("the classifier gives the severity `{text}`"))
        })
}

fn value<'v>(values: &'v [(String, String)], name: &str) -> Option<&'v str> {
    values
        .iter()
        .find(|(field, _)| field == name)
        .map(|(_, value)| value.as_str())
}

fn is_kind(kind: &str) -> bool {
    !kind.is_empty()
        && kind
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
}
