//! Bundles that describe assets. They have no classifier: `normalize.yaml`
//! gives the fields of [`Record`] and nothing else.

use moldette::config::{Config, Registry};
use moldette::{Mapped, Pipeline, Response, Type, Value as Field};

use super::check::{self, Checked};
use super::convert::{quarantined, refused, text};
use crate::asset::{mac, Kind, Record};
use crate::event::Outcome;

/// Every schema declares all of them, as for events.
const FIELDS: [(&str, Type, bool); 7] = [
    ("id", Type::String, false),
    ("kind", Type::String, false),
    ("name", Type::String, false),
    ("mac", Type::String, true),
    ("ip", Type::Ip, true),
    ("team", Type::String, false),
    ("uses", Type::String, true),
];
const REQUIRED: [&str; 2] = ["id", "name"];

pub(super) fn read(text: &str) -> Result<(Pipeline, Checked), String> {
    let config = Config::from_yaml(text).map_err(|error| error.to_string())?;
    let specs = config
        .build(&Registry::new())
        .map_err(|error| error.to_string())?;
    let pipeline = Pipeline::from_specs(&specs).map_err(|error| error.to_string())?;
    let is_fixed = |name: &str| FIELDS.iter().any(|(fixed, ..)| *fixed == name);
    let checked = check::check_common(&config, &specs, is_fixed)?;
    for (name, ty, is_list) in FIELDS {
        let field = checked.schema.field(name);
        let field = field.ok_or_else(|| format!("the schema has no field `{name}`"))?;
        if field.ty() != ty || field.is_list() != is_list {
            let list = if is_list { "a list of" } else { "a single" };
            return Err(format!("the schema field `{name}` must be {list} {ty}"));
        }
        if REQUIRED.contains(&name) && !field.is_required() {
            return Err(format!("the schema field `{name}` must be required"));
        }
    }
    let mut fields = checked.schema.fields().iter();
    match fields.find(|field| !is_fixed(field.name())) {
        Some(other) => Err(format!("an asset has no field `{}`", other.name())),
        None => Ok((pipeline, checked)),
    }
}

pub(super) fn outcome(response: &Response<'_>) -> Outcome {
    match response {
        Response::Ok(mapped) => match record(mapped) {
            Ok(record) => Outcome::Asset(Box::new(record)),
            Err(reason) => quarantined(reason),
        },
        other => refused(other),
    }
}

fn record(mapped: &Mapped<'_>) -> Result<Record, &'static str> {
    let one = |name| mapped.get(name).and_then(text);
    let many = |name| match mapped.get(name) {
        Some(Field::List(items)) => items.iter().filter_map(text).collect(),
        _ => Vec::new(),
    };
    let kind = match one("kind") {
        Some(kind) => Kind::read(&kind).ok_or("kind: not one of host, user and agent")?,
        None => Kind::default(),
    };
    let mut macs: Vec<String> = many("mac").iter().filter_map(|text| mac(text)).collect();
    let mut ips = many("ip");
    for list in [&mut macs, &mut ips] {
        list.sort_unstable();
        list.dedup();
    }
    Ok(Record {
        id: one("id").ok_or("id: no value")?,
        kind,
        name: one("name").ok_or("name: no value")?,
        macs,
        ips,
        team: one("team"),
        uses: many("uses"),
    })
}
