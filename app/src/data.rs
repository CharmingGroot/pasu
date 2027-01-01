//! The overview as the main screen draws it: lists, and lines between them.

use crate::api::Overview;
use crate::names;

#[derive(Clone, PartialEq)]
pub struct Connector {
    pub id: String,
    pub name: String,
    pub icon: &'static str,
    pub group: usize,
    pub silent: bool,
    /// Steps of playbooks wait for it.
    pub held: bool,
    pub quarantined: i64,
    pub last: Option<i64>,
    pub bars: Vec<i64>,
}

#[derive(Clone, PartialEq)]
pub struct Kind {
    pub id: String,
    pub name: String,
    pub icon: &'static str,
    pub bars: Vec<i64>,
}

#[derive(Clone, PartialEq)]
pub struct Rule {
    pub id: String,
    pub name: String,
    /// Kinds of events that lead to a result, also through another rule.
    pub kinds: Vec<usize>,
    pub icons: Vec<&'static str>,
    /// What the kinds of its conditions are called, in their order.
    pub conditions: Vec<String>,
    pub findings: u64,
    /// Incidents by state, in the order of `names::STATES`.
    pub incidents: [u64; 3],
    pub waiting: i64,
    pub bars: Vec<i64>,
    pub grew: bool,
}

#[derive(Clone, PartialEq)]
pub struct Flow {
    pub from: usize,
    /// `None` is an event no classification rule matched.
    pub to: Option<usize>,
    pub count: u64,
    pub grew: bool,
}

#[derive(Clone, Default, PartialEq)]
pub struct Model {
    pub connectors: Vec<Connector>,
    pub kinds: Vec<Kind>,
    pub rules: Vec<Rule>,
    pub flows: Vec<Flow>,
    /// Events without a kind.
    pub unclassified: Vec<i64>,
}

impl Model {
    pub fn new(now: &Overview, before: Option<&Overview>) -> Self {
        let bars = |of: &dyn Fn(&crate::api::Flow) -> bool| {
            sum(now
                .flows
                .iter()
                .filter(|flow| of(flow))
                .map(|flow| &flow.bars))
        };
        let mut connectors: Vec<_> = now
            .connectors
            .iter()
            .map(|one| {
                let (name, icon) = now.names.connector(&one.name);
                Connector {
                    id: one.name.clone(),
                    name,
                    icon,
                    group: names::group(&one.group),
                    silent: one.silent,
                    held: one.held.is_some(),
                    quarantined: one.quarantined,
                    last: one.last_received_at,
                    bars: bars(&|flow| flow.connector == one.name),
                }
            })
            .collect();
        connectors.sort_by_key(|one| one.group);

        let mut ids: Vec<&String> = Vec::new();
        for connector in &connectors {
            let configured = now
                .connectors
                .iter()
                .filter(|one| one.name == connector.id)
                .flat_map(|one| &one.kinds);
            // A connector that was changed can have events of an old kind.
            let received = now
                .flows
                .iter()
                .filter(|flow| flow.connector == connector.id)
                .filter_map(|flow| flow.kind.as_ref());
            for id in configured.chain(received) {
                if !ids.contains(&id) {
                    ids.push(id);
                }
            }
        }
        let kinds: Vec<_> = ids
            .iter()
            .map(|id| {
                let (name, icon) = now.names.kind(id);
                Kind {
                    id: (*id).clone(),
                    name,
                    icon,
                    bars: bars(&|flow| flow.kind.as_ref() == Some(*id)),
                }
            })
            .collect();

        let rules = now
            .rules
            .iter()
            .map(|rule| {
                let mut reads: Vec<&String> = rule.reads.iter().collect();
                let mut next = 0;
                while let Some(id) = reads.get(next).copied() {
                    next += 1;
                    for source in now.rules.iter().filter(|one| one.creates == *id) {
                        for read in &source.reads {
                            if !reads.contains(&read) {
                                reads.push(read);
                            }
                        }
                    }
                }
                Rule {
                    id: rule.name.clone(),
                    name: now.names.rule(&rule.name),
                    kinds: reads
                        .iter()
                        .filter_map(|id| ids.iter().position(|kind| kind == id))
                        .collect(),
                    icons: rule.reads.iter().map(|id| now.names.kind(id).1).collect(),
                    conditions: rule.reads.iter().map(|id| now.names.kind(id).0).collect(),
                    findings: count(rule.findings),
                    incidents: [
                        count(rule.incidents.waiting),
                        count(rule.incidents.running),
                        count(rule.incidents.resolved),
                    ],
                    waiting: rule.waiting,
                    bars: rule.bars.clone(),
                    grew: before.is_some_and(|before| {
                        let same = before.rules.iter().find(|one| one.name == rule.name);
                        same.map_or(0, |one| one.findings) < rule.findings
                    }),
                }
            })
            .collect();

        let flows = now
            .flows
            .iter()
            .filter_map(|flow| {
                let from = connectors.iter().position(|one| one.id == flow.connector)?;
                let to = match &flow.kind {
                    Some(id) => Some(ids.iter().position(|kind| *kind == id)?),
                    None => None,
                };
                let same = |one: &&crate::api::Flow| {
                    one.connector == flow.connector && one.kind == flow.kind
                };
                let grew = before.is_some_and(|before| {
                    before.flows.iter().find(same).map_or(0, |one| one.events) < flow.events
                });
                Some(Flow {
                    from,
                    to,
                    count: count(flow.events),
                    grew,
                })
            })
            .collect();
        let unclassified = bars(&|flow| flow.kind.is_none());
        Self {
            connectors,
            kinds,
            rules,
            flows,
            unclassified,
        }
    }
}

fn count(value: i64) -> u64 {
    u64::try_from(value).unwrap_or(0)
}

/// Adds up lists of the same length.
pub fn sum<'a>(lists: impl Iterator<Item = &'a Vec<i64>>) -> Vec<i64> {
    let mut out: Vec<i64> = Vec::new();
    for list in lists {
        out.resize(out.len().max(list.len()), 0);
        for (total, one) in out.iter_mut().zip(list) {
            *total += one;
        }
    }
    out
}

#[cfg(test)]
pub mod tests {
    use super::*;

    /// `scale` 0 is the size of the shipped connectors, 1 is a large setup.
    pub fn model(large: bool, step: u64) -> Model {
        let (connectors, kinds, rules) = if large { (40, 60, 50) } else { (8, 8, 6) };
        let text = |i: usize| format!("name {i}");
        Model {
            connectors: (0..connectors)
                .map(|i| Connector {
                    id: text(i),
                    name: text(i),
                    icon: "",
                    group: i * 3 / connectors,
                    silent: i == 3,
                    held: false,
                    quarantined: 0,
                    last: None,
                    bars: vec![1, 2],
                })
                .collect(),
            kinds: (0..kinds)
                .map(|i| Kind {
                    id: text(i),
                    name: text(i),
                    icon: "",
                    bars: vec![1, 2],
                })
                .collect(),
            rules: (0..rules)
                .map(|i| Rule {
                    id: text(i),
                    name: text(i),
                    kinds: vec![(i + 1) % kinds, (i + 2) % kinds],
                    icons: vec!["", ""],
                    conditions: vec![text(i + 1), text(i + 2)],
                    findings: i as u64,
                    incidents: [i as u64, 0, u64::from(i == 0)],
                    waiting: 0,
                    bars: vec![0, i as i64],
                    grew: false,
                })
                .collect(),
            unclassified: vec![1, 2],
            flows: (0..connectors)
                .flat_map(|from| {
                    [Some(from % kinds), Some((from * 7 + 2) % kinds), None]
                        .into_iter()
                        .enumerate()
                        .map(move |(i, to)| Flow {
                            from,
                            to,
                            count: (from as u64 + 1) * 97 * (i as u64 + 1) + step * 13,
                            grew: false,
                        })
                })
                .collect(),
        }
    }

    #[test]
    fn an_overview_becomes_lists_with_lines_between_them() {
        let read = |text: &str| -> Overview { serde_json::from_str(text).unwrap() };
        let overview = |events: i64| {
            read(&format!(
                r#"{{"since":0,"now":9,"bar_width":5,"evaluated":null,
                "connectors":[
                    {{"name":"mine","version":null,"group":"custom","kinds":[],"quarantined":0,"last_received_at":null,"silent":true}},
                    {{"name":"generic-alert","version":"1","group":"external","kinds":["login_failed"],"quarantined":1,"last_received_at":7,"silent":false}}],
                "flows":[
                    {{"connector":"generic-alert","kind":"login_failed","events":{events},"bars":[{events}]}},
                    {{"connector":"generic-alert","kind":null,"events":2,"bars":[2]}},
                    {{"connector":"mine","kind":"old","events":1,"bars":[1]}}],
                "rules":[
                    {{"name":"first","reads":["login_failed"],"creates":"repeated","findings":3,"bars":[3],"waiting":0,"skipped":null}},
                    {{"name":"second","reads":["repeated"],"creates":"x","findings":0,"bars":[0],"waiting":0,"skipped":null}}],
                "incidents":{{"waiting":0,"running":0,"resolved":0,"bars":[0]}},
                "names":{{"connectors":{{"generic-alert":{{"name":"Alerts"}}}},"kinds":{{}},"rules":{{}}}}}}"#
            ))
        };
        let model = Model::new(&overview(5), Some(&overview(4)));
        // Groups come in a fixed order.
        assert_eq!(model.connectors[0].id, "generic-alert");
        assert_eq!(model.connectors[0].name, "Alerts");
        assert_eq!(model.connectors[1].name, "mine");
        let kinds: Vec<_> = model.kinds.iter().map(|kind| kind.id.as_str()).collect();
        assert_eq!(kinds, ["login_failed", "old"]);
        assert_eq!(model.rules[0].findings, 3);
        assert_eq!(model.rules[0].conditions, ["login_failed"]);
        assert_eq!(model.connectors[0].bars, [7]);
        assert_eq!(model.kinds[0].bars, [5]);
        assert!(!model.rules[0].grew);
        // The second rule needs what the first one makes of failed logins.
        assert_eq!(model.rules[1].kinds, [0]);
        let grew: Vec<_> = model
            .flows
            .iter()
            .map(|flow| (flow.to, flow.grew))
            .collect();
        assert_eq!(grew, [(Some(0), true), (None, false), (Some(1), false)]);
    }

    #[test]
    fn lists_of_bars_are_added_up() {
        assert_eq!(sum([vec![1, 2], vec![3, 4]].iter()), [4, 6]);
        assert!(sum([].iter()).is_empty());
    }
}
