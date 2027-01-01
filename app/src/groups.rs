//! The rows of an incident list: a group of incidents that go by the same rule
//! is one row, and a few are a row each.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};

use crate::api::{Group, Incident, Named, State};
use crate::names;

/// Subjects that a list shows. A process or a run is not an asset.
pub const ASSETS: [&str; 4] = ["host", "user", "src_ip", "dst_ip"];

#[derive(Clone, PartialEq, Eq, Hash)]
pub enum Entry {
    One(Incident),
    /// The state and the rule of a group, which stay while its numbers change.
    Many(State, String),
}

/// Waiting before running before resolved. What is not resolved has the most
/// severe first, and of those the one with the newest event. What is resolved
/// has the newest first.
pub fn entries(groups: &[Group]) -> Vec<Entry> {
    let place = |state: State, severity: usize, last_at: i64, number: i64| {
        let (at, severity, last_at) = match state {
            State::Waiting => (0, severity, last_at),
            State::Running => (1, severity, last_at),
            State::Resolved => (2, 0, 0),
        };
        (at, Reverse((severity, last_at, number)))
    };
    let mut rows = Vec::new();
    for group in groups {
        if group.incidents.is_empty() {
            let severity = group.worst().map_or(0, |id| names::severity(id).1);
            let at = place(group.state, severity, group.last_at, group.newest);
            rows.push((at, Entry::Many(group.state, group.rule.clone())));
        }
        rows.extend(group.incidents.iter().map(|one| {
            let severity = names::severity(&one.severity).1;
            let at = place(one.state, severity, one.last_at, one.number);
            (at, Entry::One(one.clone()))
        }));
    }
    rows.sort_by_key(|(at, _)| *at);
    rows.into_iter().map(|(_, entry)| entry).collect()
}

/// Who and what an incident is about besides the asset with these names and
/// addresses, which are in small letters.
pub fn others(targets: &BTreeMap<String, Named>, own: &BTreeSet<String>) -> String {
    let is_own = |value: &str| {
        let value = value.to_lowercase();
        let first = value.split('.').next().unwrap_or_default();
        own.contains(&value) || own.contains(first)
    };
    let of_field = |id: &&str| {
        let named = targets.get(*id)?;
        let values: Vec<_> = named.values.iter().filter(|one| !is_own(one)).collect();
        let first = values.first()?;
        let left = named.count - (named.values.len() - values.len()) as i64 - 1;
        let arrow = if *id == "dst_ip" { "→ " } else { "" };
        Some(match left {
            0 => format!("{arrow}{first}"),
            left => format!("{arrow}{first} 외 {left}"),
        })
    };
    let parts: Vec<_> = ASSETS.iter().filter_map(of_field).collect();
    parts.join(", ")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn group(state: &str, rule: &str, severities: &str, last_at: i64, ones: &[i64]) -> Group {
        let ones = ones.iter().map(|number| {
            format!(
                r#"{{"number":{number},"entity":"ip:::1","severity":"high","state":"{state}",
                    "state_since":0,"verdict":null,"first_at":0,"last_at":{last_at},
                    "previous":null,"rules":["{rule}"],"event_count":1}}"#
            )
        });
        let ones = ones.collect::<Vec<_>>().join(",");
        serde_json::from_str(&format!(
            r#"{{"state":"{state}","rule":"{rule}","count":9,"severities":{severities},
                "runs":{{}},"last_at":{last_at},"newest":{last_at},"targets":{{}},
                "incidents":[{ones}]}}"#
        ))
        .unwrap()
    }

    #[test]
    fn an_asset_is_not_named_among_the_others() {
        let targets = serde_json::from_str(
            r#"{"host":{"values":["WEB-01.example.com"],"count":1},
                "user":{"values":["deploy","kim"],"count":5},
                "src_ip":{"values":["192.0.2.7"],"count":1},
                "dst_ip":{"values":["192.0.2.7","203.0.113.9"],"count":2},
                "run":{"values":["r1"],"count":1}}"#,
        )
        .unwrap();
        let own = ["web-01", "192.0.2.7"].map(str::to_owned).into();
        assert_eq!(others(&targets, &own), "deploy 외 4, → 203.0.113.9");
        assert_eq!(others(&BTreeMap::new(), &own), "");
    }

    #[test]
    fn a_group_stands_where_its_worst_incident_would() {
        let groups = [
            group("resolved", "a", r#"{"critical":9}"#, 70, &[]),
            group("resolved", "b", r#"{"low":9}"#, 80, &[]),
            group("waiting", "a", r#"{"critical":1,"low":8}"#, 10, &[]),
            group("waiting", "b", r#"{"medium":9}"#, 50, &[]),
            group("waiting", "c", r#"{"high":2}"#, 20, &[4, 5]),
            group("running", "a", r#"{"critical":9}"#, 60, &[]),
        ];
        let rows: Vec<_> = entries(&groups)
            .into_iter()
            .map(|entry| match entry {
                Entry::One(one) => one.number.to_string(),
                Entry::Many(state, rule) => format!("{rule} {}", names::state(state).0),
            })
            .collect();
        let expected = [
            "a 대기",
            "5",
            "4",
            "b 대기",
            "a 실행 중",
            "b 해결",
            "a 해결",
        ];
        assert_eq!(rows, expected);
    }
}
