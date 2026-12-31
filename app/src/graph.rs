//! Who acted on what in the events of a finding, as a graph. No DOM.

use std::collections::BTreeMap;

use crate::api::Event;
use crate::names::SUBJECTS;

pub const WIDTH: f64 = 760.0;
pub const HEIGHT: f64 = 520.0;
/// The value of a field, and the events that have it.
type Value = (String, Vec<usize>);
/// More values than this in one column become one node.
const MAX_ROWS: usize = 7;

#[derive(Clone, PartialEq, Debug)]
pub struct Node {
    pub name: String,
    /// Index into [`SUBJECTS`].
    pub field: usize,
    pub x: f64,
    pub y: f64,
    /// Events, by their place in the list.
    pub events: Vec<usize>,
}

#[derive(Clone, PartialEq, Debug)]
pub struct Edge {
    pub from: usize,
    pub to: usize,
    pub events: Vec<usize>,
}

#[derive(Clone, Default, PartialEq, Debug)]
pub struct Graph {
    pub nodes: Vec<Node>,
    pub edges: Vec<Edge>,
}

impl Graph {
    pub fn new(events: &[&Event]) -> Self {
        // Each field with its values, in the order of the events.
        let mut columns: Vec<(usize, Vec<Value>)> = Vec::new();
        for (field, (id, ..)) in SUBJECTS.iter().enumerate() {
            let mut values: Vec<Value> = Vec::new();
            for (at, event) in events.iter().enumerate() {
                let Some(value) = event.subject(id) else {
                    continue;
                };
                match values.iter_mut().find(|(name, _)| name == value) {
                    Some((_, places)) => places.push(at),
                    None => values.push((value.to_owned(), vec![at])),
                }
            }
            if values.len() > MAX_ROWS {
                let rest = values.split_off(MAX_ROWS - 1);
                let name = format!("그 외 {}개", rest.len());
                let mut places: Vec<_> = rest.into_iter().flat_map(|(_, places)| places).collect();
                places.sort_unstable();
                values.push((name, places));
            }
            if !values.is_empty() {
                columns.push((field, values));
            }
        }

        let mut graph = Self::default();
        let mut passed: Vec<Vec<usize>> = vec![Vec::new(); events.len()];
        let across = WIDTH / columns.len().max(1) as f64;
        for (column, (field, values)) in columns.into_iter().enumerate() {
            let down = HEIGHT / values.len() as f64;
            for (row, (name, places)) in values.into_iter().enumerate() {
                for at in &places {
                    passed[*at].push(graph.nodes.len());
                }
                graph.nodes.push(Node {
                    name,
                    field,
                    x: across * (column as f64 + 0.5),
                    y: down * (row as f64 + 0.5),
                    events: places,
                });
            }
        }
        let mut edges: BTreeMap<(usize, usize), Vec<usize>> = BTreeMap::new();
        for (at, nodes) in passed.iter().enumerate() {
            for pair in nodes.windows(2) {
                edges.entry((pair[0], pair[1])).or_default().push(at);
            }
        }
        graph.edges = edges
            .into_iter()
            .map(|((from, to), events)| Edge { from, to, events })
            .collect();
        graph
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn event(subject: &str) -> Event {
        serde_json::from_str(&format!(
            r#"{{"id":"1","connector":"c","occurred_at":0,"severity":"info","class":null,"subject":{subject},"values":{{}}}}"#
        ))
        .unwrap()
    }

    #[test]
    fn equal_values_are_one_node_and_each_event_is_a_path() {
        let events = [
            event(r#"{"run":"r1","host":"h"}"#),
            event(r#"{"run":"r1","host":"h","dst_ip":"10.0.0.1"}"#),
        ];
        let graph = Graph::new(&events.iter().collect::<Vec<_>>());
        let names: Vec<_> = graph.nodes.iter().map(|node| node.name.as_str()).collect();
        assert_eq!(names, ["r1", "h", "10.0.0.1"]);
        assert_eq!(graph.edges.len(), 2);
        assert_eq!(graph.edges[0].events, [0, 1]);
        assert_eq!(graph.edges[1].events, [1]);
    }

    #[test]
    fn a_long_column_is_folded_without_losing_events() {
        let events: Vec<_> = (0..40)
            .map(|i| event(&format!(r#"{{"src_ip":"10.0.0.{i}"}}"#)))
            .collect();
        let graph = Graph::new(&events.iter().collect::<Vec<_>>());
        assert_eq!(graph.nodes.len(), MAX_ROWS);
        let places: usize = graph.nodes.iter().map(|node| node.events.len()).sum();
        assert_eq!(places, 40);
        assert!(Graph::new(&[]).nodes.is_empty());
    }
}
