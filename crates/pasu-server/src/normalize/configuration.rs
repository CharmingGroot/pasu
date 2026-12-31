//! Puts the two moldette files of a bundle together. `normalize.yaml` reads
//! the fields of a record and `classifier.yaml` decides from them, but a
//! record passes through one pipeline only.

use moldette::config::{Config, MapperSection, ParserSection, Registry};
use moldette::Pipeline;

use super::check::{self, field, Checked};
use super::{CLASSIFIER, CONFIGURATION};

/// The fields that `classifier.yaml` decides, and `normalize.yaml` must not.
const DECIDED: [&str; 4] = [field::KIND, field::RULE, field::TECHNIQUES, field::SEVERITY];
const RULES: &str = "mapper.rules[";

#[derive(Debug)]
pub(super) struct Refused {
    /// The file to correct.
    pub(super) file: &'static str,
    pub(super) reason: String,
}

fn normalize(reason: impl ToString) -> Refused {
    Refused {
        file: CONFIGURATION,
        reason: reason.to_string(),
    }
}

fn classifier(reason: impl ToString) -> Refused {
    Refused {
        file: CLASSIFIER,
        reason: reason.to_string(),
    }
}

pub(super) fn read(fields: &str, classes: &str) -> Result<(Pipeline, Checked), Refused> {
    let mut config = Config::from_yaml(fields).map_err(normalize)?;
    let classes = Config::from_yaml(classes).map_err(classifier)?;
    let classes = only_mapper(classes).map_err(classifier)?;
    check_fields(&config).map_err(normalize)?;

    let mapper = config
        .mapper
        .as_mut()
        .ok_or_else(|| normalize("parser, mapper and resp are required"))?;
    if mapper.schema != classes.schema {
        return Err(classifier("mapper.schema is not the one of normalize.yaml"));
    }
    let own_rules = mapper.rules.len();
    mapper.classifiers = classes.classifiers;
    mapper.rules.extend(classes.rules);
    mapper.explicit_rules |= classes.explicit_rules;

    let specs = config
        .build(&Registry::new())
        .map_err(|error| locate(error.to_string(), own_rules))?;
    let pipeline =
        Pipeline::from_specs(&specs).map_err(|error| locate(error.to_string(), own_rules))?;
    let mut checked = check::check(&config, &specs).map_err(normalize)?;
    check::check_classifier(&config, &mut checked).map_err(classifier)?;
    for warning in &mut checked.warnings {
        let Refused { file, reason } = locate(std::mem::take(warning), own_rules);
        *warning = format!("{file}: {reason}");
    }
    Ok((pipeline, checked))
}

fn only_mapper(config: Config) -> Result<MapperSection, String> {
    if !config.schemas.is_empty()
        || config.parser.is_some()
        || config.resp.is_some()
        || config.limits.is_some()
    {
        return Err("only mapper is allowed, the rest belongs to normalize.yaml".to_owned());
    }
    let mapper = config.mapper.ok_or("mapper is required")?;
    match mapper
        .rules
        .iter()
        .find(|rule| !DECIDED.contains(&rule.target.as_str()))
    {
        Some(rule) => Err(format!(
            "the field `{}` belongs to normalize.yaml",
            rule.target
        )),
        None => Ok(mapper),
    }
}

fn check_fields(config: &Config) -> Result<(), String> {
    if let Some(mapper) = &config.mapper {
        if !mapper.classifiers.is_empty() {
            return Err("mapper.classifiers belongs to classifier.yaml".to_owned());
        }
        if let Some(rule) = mapper
            .rules
            .iter()
            .find(|rule| DECIDED.contains(&rule.target.as_str()))
        {
            return Err(belongs_to_classifier(&rule.target));
        }
    }
    config.parser.as_ref().map_or(Ok(()), check_parser)
}

/// A field of the parser gives the output field with its name a value.
fn check_parser(parser: &ParserSection) -> Result<(), String> {
    if let Some((name, _)) = parser
        .fields
        .iter()
        .find(|(name, _)| DECIDED.contains(&name.as_str()))
    {
        return Err(belongs_to_classifier(name));
    }
    parser
        .bodies
        .iter()
        .try_for_each(|body| check_parser(&body.parser))
}

fn belongs_to_classifier(field: &str) -> String {
    format!("the field `{field}` belongs to classifier.yaml")
}

/// The file that a message about both together is about, with the number that
/// the rule has there.
fn locate(message: String, own_rules: usize) -> Refused {
    if message.starts_with("mapper.classifiers") {
        return classifier(message);
    }
    let number = message.strip_prefix(RULES).and_then(|rest| {
        let (number, rest) = rest.split_once(']')?;
        Some((number.parse::<usize>().ok()?.checked_sub(own_rules)?, rest))
    });
    match number {
        Some((number, rest)) => classifier(format!("{RULES}{number}]{rest}")),
        None => normalize(message),
    }
}
