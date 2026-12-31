//! Which connectors, kinds, rules and playbooks belong together.

use std::collections::BTreeSet;

use crate::api::Setup;

/// The columns, in the order in which one works on what the other gives.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Stage {
    Connector,
    Kind,
    Rule,
    Playbook,
}

pub const STAGES: [Stage; 4] = [Stage::Connector, Stage::Kind, Stage::Rule, Stage::Playbook];

/// One thing that has settings.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Node {
    pub stage: Stage,
    pub id: String,
}

impl Node {
    pub fn new(stage: Stage, id: impl Into<String>) -> Self {
        let id = id.into();
        Self { stage, id }
    }
}

/// What comes before and after one node.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Web {
    pub nodes: BTreeSet<Node>,
    pub links: Vec<(Node, Node)>,
}

impl Web {
    pub fn around(setup: &Setup, node: &Node) -> Self {
        let all = links(setup);
        let mut nodes = BTreeSet::from([node.clone()]);
        for forward in [true, false] {
            let mut next = vec![node.clone()];
            while let Some(from) = next.pop() {
                let found = all.iter().filter_map(|(before, after)| {
                    let (here, there) = if forward {
                        (before, after)
                    } else {
                        (after, before)
                    };
                    (*here == from).then_some(there)
                });
                let found: Vec<_> = found.cloned().collect();
                next.extend(found.into_iter().filter(|one| nodes.insert(one.clone())));
            }
        }
        // Without those between two that only share the chosen one.
        let links = all
            .into_iter()
            .filter(|(from, to)| nodes.contains(from) && nodes.contains(to));
        Self {
            links: links.collect(),
            nodes,
        }
    }

    pub fn of(&self, stage: Stage) -> impl Iterator<Item = &Node> {
        self.nodes.iter().filter(move |node| node.stage == stage)
    }
}

fn links(setup: &Setup) -> Vec<(Node, Node)> {
    let mut links = Vec::new();
    for connector in &setup.connectors {
        for kind in &connector.kinds {
            links.push((
                Node::new(Stage::Connector, &connector.id),
                Node::new(Stage::Kind, kind),
            ));
        }
    }
    for rule in &setup.rules {
        for kind in &rule.reads {
            links.push((
                Node::new(Stage::Kind, kind),
                Node::new(Stage::Rule, &rule.id),
            ));
        }
    }
    for playbook in &setup.playbooks {
        let to = Node::new(Stage::Playbook, &playbook.name);
        for rule in &playbook.rules {
            links.push((Node::new(Stage::Rule, rule), to.clone()));
        }
        // With rules, the kinds are one more condition for the same incident.
        if playbook.rules.is_empty() {
            for kind in &playbook.kinds {
                links.push((Node::new(Stage::Kind, kind), to.clone()));
            }
        }
    }
    links
}

#[cfg(test)]
mod tests {
    use super::*;

    fn setup() -> Setup {
        serde_json::from_str(
            r#"{"connectors":[
                {"id":"a","group":"external","assets":false,"kinds":["scan","login"],"revision":null,"passed_over":false},
                {"id":"b","group":"external","assets":false,"kinds":["login"],"revision":null,"passed_over":false}],
            "rules":[{"id":"r1","file":"a/rules/x.yaml","reads":["login"],"creates":null},
                {"id":"r2","file":"a/rules/x.yaml","reads":["scan"],"creates":null}],
            "playbooks":[{"name":"p1","file":"a/playbooks/x.yaml","rules":["r1"],"kinds":["scan"],"automatic":null},
                {"name":"p2","file":"b/playbooks/x.yaml","rules":[],"kinds":["scan"],"automatic":5}],
            "names":{"connectors":{},"kinds":{},"rules":{}},"warnings":[]}"#,
        )
        .unwrap()
    }

    fn ids(web: &Web, stage: Stage) -> Vec<&str> {
        web.of(stage).map(|node| node.id.as_str()).collect()
    }

    #[test]
    fn a_connector_leads_to_what_uses_its_events() {
        let web = Web::around(&setup(), &Node::new(Stage::Connector, "b"));
        assert_eq!(ids(&web, Stage::Connector), ["b"]);
        assert_eq!(ids(&web, Stage::Kind), ["login"]);
        assert_eq!(ids(&web, Stage::Rule), ["r1"]);
        assert_eq!(ids(&web, Stage::Playbook), ["p1"]);
        assert_eq!(web.links.len(), 3);
    }

    #[test]
    fn a_playbook_leads_back_to_the_connectors() {
        let web = Web::around(&setup(), &Node::new(Stage::Playbook, "p1"));
        assert_eq!(ids(&web, Stage::Connector), ["a", "b"]);
        assert_eq!(ids(&web, Stage::Kind), ["login"]);
        let web = Web::around(&setup(), &Node::new(Stage::Playbook, "p2"));
        assert_eq!(ids(&web, Stage::Kind), ["scan"]);
        assert!(ids(&web, Stage::Rule).is_empty());
    }

    #[test]
    fn what_is_not_known_stands_alone() {
        let web = Web::around(&setup(), &Node::new(Stage::Kind, "new"));
        assert_eq!(web.nodes.len(), 1);
        assert!(web.links.is_empty());
    }
}
