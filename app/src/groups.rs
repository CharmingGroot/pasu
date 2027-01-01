//! The rows of an incident list: a group of incidents that go by the same rule
//! is one row, and a few are a row each.

use std::cmp::Reverse;

use crate::api::{Group, Incident, State};
use crate::names;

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
