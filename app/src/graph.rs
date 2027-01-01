//! Who acted on what in the events of a finding, as a graph. No DOM.

use std::collections::BTreeMap;

use crate::api::Event;
use crate::map::Size;
use crate::names::SUBJECTS;

/// What a node takes with the two lines under it, in pixels.
const ROW: f64 = 84.0;
/// Columns closer than this have their names in turn below and above.
const APART: f64 = 105.0;
/// Columns are not closer than this.
const NARROW: f64 = 56.0;
/// From the sides to the first and the last node: half a name, and two lines.
const SIDE: f64 = 50.0;
const END: f64 = 62.0;

/// Where one of several is in a length, evenly apart.
fn spread(at: usize, count: usize, length: f64, side: f64) -> f64 {
    if count < 2 {
        return length / 2.0;
    }
    let side = (length / count as f64 / 2.0).max(side);
    side + (length - 2.0 * side) * at as f64 / (count - 1) as f64
}

/// The value of a field, and the events that have it.
type Value = (String, Vec<usize>);
/// At most this many nodes in one column. What is left becomes one node.
const MAX_ROWS: usize = 7;

#[derive(Clone, PartialEq, Debug)]
pub struct Node {
    pub name: String,
    /// Index into [`SUBJECTS`].
    pub field: usize,
    pub x: f64,
    pub y: f64,
    /// The name is above the node, clear of the names beside it.
    pub above: bool,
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
    /// It can be wider than its place.
    pub width: f64,
    /// Room for a name.
    pub room: f64,
}

impl Graph {
    /// The size is that of its place, so text keeps its size in a small one.
    pub fn new(events: &[Event], size: Size) -> Self {
        let most = (((size.height - 2.0 * END) / ROW) as usize + 1).clamp(2, MAX_ROWS);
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
            if values.len() > most {
                let rest = values.split_off(most - 1);
                let name = format!("그 외 {}개", rest.len());
                let mut places: Vec<_> = rest.into_iter().flat_map(|(_, places)| places).collect();
                places.sort_unstable();
                values.push((name, places));
            }
            if !values.is_empty() {
                columns.push((field, values));
            }
        }

        let mut passed: Vec<Vec<usize>> = vec![Vec::new(); events.len()];
        let count = columns.len();
        let least = 2.0 * SIDE + count.saturating_sub(1) as f64 * NARROW;
        let width = size.width.max(least);
        let across = spread(1, count, width, SIDE) - spread(0, count, width, SIDE);
        let across = if count < 2 { width } else { across };
        let close = across < APART;
        let mut graph = Self {
            width,
            room: (if close { 2.0 * across } else { across } - 4.0).min(150.0),
            ..Self::default()
        };
        for (column, (field, values)) in columns.into_iter().enumerate() {
            let rows = values.len();
            for (row, (name, places)) in values.into_iter().enumerate() {
                for at in &places {
                    passed[*at].push(graph.nodes.len());
                }
                graph.nodes.push(Node {
                    name,
                    field,
                    x: spread(column, count, width, SIDE),
                    y: spread(row, rows, size.height, END),
                    above: close && column % 2 == 1,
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

    const WIDE: Size = Size {
        width: 760.0,
        height: 640.0,
    };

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
        let graph = Graph::new(&events, WIDE);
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
        let graph = Graph::new(&events, WIDE);
        assert_eq!(graph.nodes.len(), MAX_ROWS);
        let places: usize = graph.nodes.iter().map(|node| node.events.len()).sum();
        assert_eq!(places, 40);
        assert!(Graph::new(&[], WIDE).nodes.is_empty());
    }

    #[test]
    fn a_small_place_folds_more_and_keeps_neighbouring_names_apart() {
        let events: Vec<_> = (0..6)
            .map(|i| {
                event(&format!(
                    r#"{{"run":"r","host":"h","src_ip":"10.0.0.{i}","dst_ip":"10.0.1.1"}}"#
                ))
            })
            .collect();
        let small = Size {
            width: 340.0,
            height: 300.0,
        };
        let graph = Graph::new(&events, small);
        let mut rows: BTreeMap<usize, Vec<&Node>> = BTreeMap::new();
        for node in &graph.nodes {
            rows.entry(node.field).or_default().push(node);
        }
        assert_eq!(rows.values().map(Vec::len).max(), Some(3));
        let sides: Vec<_> = rows.values().map(|column| column[0].above).collect();
        assert_eq!(sides, [false, true, false, true]);
        for node in &graph.nodes {
            assert!((SIDE..=graph.width - SIDE).contains(&node.x));
            assert!((END..=small.height - END).contains(&node.y));
        }
        assert!(Graph::new(&events, WIDE)
            .nodes
            .iter()
            .all(|node| !node.above));
    }
}
