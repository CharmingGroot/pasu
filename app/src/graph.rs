//! Who acted on what in the events of a finding, as a graph. No DOM.

use std::collections::BTreeMap;

use crate::api::Event;
use crate::map::Size;
use crate::names::SUBJECTS;
use crate::text::width;

/// What a node takes with the two lines under it, in pixels.
const ROW: f64 = 84.0;
/// Columns closer than this have their names in turn below and above.
const APART: f64 = 105.0;
/// Columns are not closer than this.
const NARROW: f64 = 56.0;
/// From the sides to the first and the last node: half a name, and two lines.
const SIDE: f64 = 50.0;
const END: f64 = 62.0;

/// Half of an icon, and the two lines of a name: from its top to its bottom,
/// seen from the middle of the node.
const ICON: f64 = 22.0;
const BELOW: (f64, f64) = (28.0, 61.0);
const ABOVE: (f64, f64) = (-58.0, -26.0);
/// The second line says what the name is, and is not wider than this.
const FIELD: f64 = 52.0;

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
    /// From one column to the next.
    across: f64,
}

impl Node {
    /// Half of the width of its name, and the top and the bottom.
    fn text(&self, room: f64) -> (f64, f64, f64) {
        let (top, bottom) = if self.above { ABOVE } else { BELOW };
        let half = width(&self.name).min(room).max(FIELD) / 2.0;
        (half, self.y + top, self.y + bottom)
    }

    fn name_over_name(&self, other: &Self, room: f64) -> bool {
        let (one, two) = (self.text(room), other.text(room));
        (self.x - other.x).abs() < one.0 + two.0 && one.1 < two.2 && two.1 < one.2
    }

    fn name_over_icon(&self, other: &Self, room: f64) -> bool {
        let (half, top, bottom) = self.text(room);
        (self.x - other.x).abs() < half + ICON && top < other.y + ICON && other.y - ICON < bottom
    }
}

impl Graph {
    /// The size is that of its place, so text keeps its size in a small one.
    /// Where names would be over each other, a column has fewer nodes.
    pub fn new(events: &[Event], size: Size) -> Self {
        let most = (((size.height - 2.0 * END) / ROW) as usize + 1).clamp(2, MAX_ROWS);
        let mut most = [most; SUBJECTS.len()];
        loop {
            let mut graph = Self::of(events, size, &most);
            let Some(pair) = graph.place_names() else {
                return graph;
            };
            let rows = |field: usize| graph.nodes.iter().filter(|one| one.field == field).count();
            let [one, other] = pair;
            let long = if rows(other) > rows(one) { other } else { one };
            if rows(long) <= 2 {
                // Names in their own column are clear of the others.
                graph.room = graph.room.min(graph.across - ICON);
                return graph;
            }
            most[long] = rows(long) - 1;
        }
    }

    /// Puts each name on the side where it is clear of what is there. Gives two
    /// fields whose names are over each other when neither side is.
    fn place_names(&mut self) -> Option<[usize; 2]> {
        for at in 0..self.nodes.len() {
            let first = self.nodes[at].above;
            let hit = |above: bool| {
                let node = Node {
                    above,
                    ..self.nodes[at].clone()
                };
                let mut others = self.nodes.iter().enumerate().filter(|(i, _)| *i != at);
                // Those behind it have no place for their name yet.
                let hits = |(i, other): (usize, &Node)| {
                    node.name_over_icon(other, self.room)
                        || i < at
                            && (other.name_over_icon(&node, self.room)
                                || node.name_over_name(other, self.room))
                };
                others.find(|one| hits(*one)).map(|(_, other)| other.field)
            };
            let Some(other) = hit(first) else {
                continue;
            };
            if hit(!first).is_some() {
                return Some([self.nodes[at].field, other]);
            }
            self.nodes[at].above = !first;
        }
        None
    }

    fn of(events: &[Event], size: Size, most: &[usize]) -> Self {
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
            if values.len() > most[field] {
                let rest = values.split_off(most[field] - 1);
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
            across,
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

    #[test]
    fn no_name_is_over_another_or_over_an_icon() {
        // Columns of different lengths, with long names.
        let events: Vec<_> = (0..9)
            .map(|i| {
                event(&format!(
                    r#"{{"host":"build-machine-0{}","user":"deploy-{}","src_ip":"203.0.113.{}","dst_ip":"198.51.100.{}"}}"#,
                    i % 2, i % 3, 100 + i, 140 + i % 4
                ))
            })
            .collect();
        for width in (300..1000).step_by(20) {
            for height in (260..700).step_by(20) {
                let size = Size {
                    width: f64::from(width),
                    height: f64::from(height),
                };
                let graph = Graph::new(&events, size);
                let room = graph.room;
                for (at, one) in graph.nodes.iter().enumerate() {
                    for other in graph.nodes.iter().skip(at + 1) {
                        let over = one.name_over_name(other, room)
                            || one.name_over_icon(other, room)
                            || other.name_over_icon(one, room);
                        assert!(!over, "{size:?}: {} and {}", one.name, other.name);
                    }
                }
                let events: usize = graph.nodes.iter().map(|node| node.events.len()).sum();
                assert_eq!(events, 36);
            }
        }
    }
}
