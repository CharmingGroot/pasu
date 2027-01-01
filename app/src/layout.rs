//! Where everything is drawn. No DOM, so it can be tested without a browser.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write;

use crate::data::Model;
use crate::motion::{mix, Ribbon};
use crate::names;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub enum Key {
    Connector(usize),
    Kind(usize),
    /// Events that no classification rule applied to.
    Unclassified,
    Rule(usize),
    /// The rows of one list that do not fit: a connector group, kinds or rules.
    Rest(usize),
    /// Incidents in a state, in the order of `names::STATES`.
    State(usize),
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Region {
    Connectors,
    Kinds,
    Rules,
    Incidents,
}

impl Region {
    pub fn name(self) -> &'static str {
        match self {
            Self::Connectors => "커넥터",
            Self::Kinds => "이벤트",
            Self::Rules => "상관분석",
            Self::Incidents => "인시던트",
        }
    }
}

pub const REST_KINDS: usize = 3;
pub const REST_RULES: usize = 4;

#[derive(Clone, PartialEq, Debug)]
pub struct Row {
    pub key: Key,
    pub name: String,
    pub count: u64,
    pub y: f64,
    pub h: f64,
    /// Paths. Folded rows have dots.
    pub icons: Vec<&'static str>,
    pub group: usize,
    pub silent: bool,
    /// Steps of playbooks wait for it.
    pub held: bool,
    /// It got something since the last answer.
    pub grew: bool,
}

#[derive(Clone, PartialEq, Debug)]
pub struct Band {
    pub key: (Key, Key),
    pub shape: Ribbon,
    pub group: usize,
    pub grew: bool,
    pub count: u64,
}

#[derive(Clone, PartialEq, Default)]
pub struct Layout {
    pub rows: BTreeMap<Key, Row>,
    pub left: Vec<Key>,
    pub kinds: Vec<Key>,
    pub rules: Vec<Key>,
    pub heads: Vec<(usize, f64, u64)>,
    pub bands: BTreeMap<(Key, Key), Band>,
    pub height: f64,
    /// Rows a list can still move, by list.
    pub hidden: [usize; 5],
    slots: BTreeMap<Key, Key>,
    /// Kinds and the rules that read them.
    pub links: BTreeSet<(Key, Key)>,
    /// How many incidents of each state a rule is a part of.
    pub outs: BTreeMap<(Key, usize), u64>,
}

#[derive(Clone, Copy, PartialEq)]
pub struct Frame {
    pub width: f64,
    pub height: f64,
    /// First row shown, by list.
    pub first: [usize; 5],
}

pub const TOP: f64 = 50.0;
const HEAD: f64 = 26.0;
const TIGHT: f64 = 25.0;

impl Layout {
    pub fn new(model: &Model, frame: Frame) -> Self {
        let groups: Vec<Vec<usize>> = (0..3)
            .map(|g| {
                (0..model.connectors.len())
                    .filter(|i| model.connectors[*i].group == g)
                    .collect()
            })
            .collect();
        let height = frame.height;
        let room = height - TOP - 24.0;
        let mut out = Self {
            height,
            ..Self::default()
        };

        let mut sums = vec![0; model.connectors.len()];
        let mut kinds = vec![0; model.kinds.len()];
        let mut unclassified = 0;
        for flow in &model.flows {
            sums[flow.from] += flow.count;
            match flow.to {
                Some(kind) => kinds[kind] += flow.count,
                None => unclassified += flow.count,
            }
        }

        // Connectors, one list for each group.
        let slots = ((room - 3.0 * HEAD) / TIGHT) as usize;
        let caps = share(&groups.iter().map(Vec::len).collect::<Vec<_>>(), slots);
        let drawn: usize = groups
            .iter()
            .zip(&caps)
            .map(|(g, cap)| g.len().min(*cap))
            .sum();
        let step = ((room - 3.0 * HEAD) / drawn.max(1) as f64).min(58.0);
        let mut y = TOP;
        for (g, members) in groups.iter().enumerate() {
            out.heads
                .push((g, y + 13.0, members.iter().map(|i| sums[*i]).sum()));
            y += HEAD;
            for (key, ids) in out.fold(members, caps[g], g, frame.first[g], Key::Connector) {
                let one = &model.connectors[ids[0]];
                out.push(Row {
                    key,
                    name: name(&one.name, &ids),
                    count: ids.iter().map(|i| sums[*i]).sum(),
                    y: y + step / 2.0,
                    h: step,
                    icons: if ids.len() > 1 {
                        vec![names::DOTS]
                    } else {
                        vec![one.icon]
                    },
                    group: g,
                    silent: ids.len() == 1 && one.silent,
                    held: ids.len() == 1 && one.held,
                    grew: false,
                });
                out.left.push(key);
                y += step;
            }
        }

        let all: Vec<_> = (0..model.kinds.len()).collect();
        let cap = (room / TIGHT) as usize - 1;
        let shown = out.fold(&all, cap, REST_KINDS, frame.first[REST_KINDS], Key::Kind);
        let step = (room / (shown.len() + 1) as f64).min(58.0);
        for (i, (key, ids)) in shown.into_iter().enumerate() {
            let one = &model.kinds[ids[0]];
            out.push(Row {
                key,
                name: name(&one.name, &ids),
                count: ids.iter().map(|i| kinds[*i]).sum(),
                y: TOP + step * (i as f64 + 0.5),
                h: step,
                icons: if ids.len() > 1 {
                    vec![names::DOTS]
                } else {
                    vec![one.icon]
                },
                group: 3,
                silent: false,
                held: false,
                grew: false,
            });
            out.kinds.push(key);
        }
        out.push(Row {
            key: Key::Unclassified,
            name: names::UNCLASSIFIED.to_owned(),
            count: unclassified,
            y: TOP + step * (out.kinds.len() as f64 + 0.5),
            h: step,
            icons: vec![names::DOTS],
            group: 3,
            silent: false,
            held: false,
            grew: false,
        });
        out.kinds.push(Key::Unclassified);

        let all: Vec<_> = (0..model.rules.len()).collect();
        let shown = out.fold(
            &all,
            (room / 30.0) as usize,
            REST_RULES,
            frame.first[REST_RULES],
            Key::Rule,
        );
        let step = (room / shown.len().max(1) as f64).min(94.0);
        for (i, (key, ids)) in shown.into_iter().enumerate() {
            let one = &model.rules[ids[0]];
            out.push(Row {
                key,
                name: name(&one.name, &ids),
                count: ids.iter().map(|i| model.rules[*i].findings).sum(),
                y: TOP + step * (i as f64 + 0.5),
                h: step,
                icons: if ids.len() > 1 {
                    vec![names::DOTS]
                } else {
                    one.icons.clone()
                },
                group: 3,
                silent: false,
                held: false,
                grew: ids.iter().any(|i| model.rules[*i].grew),
            });
            out.rules.push(key);
            for kind in ids.iter().flat_map(|i| &model.rules[*i].kinds) {
                let kind = out.slot(Key::Kind(*kind));
                out.links.insert((kind, key));
            }
            for (state, _) in names::STATES.iter().enumerate() {
                let count = ids.iter().map(|i| model.rules[*i].incidents[state]).sum();
                if count > 0 {
                    out.outs.insert((key, state), count);
                }
            }
        }
        out.ribbons(model);
        out
    }

    /// The row that stands for `key`: itself, or the one it was folded into.
    pub fn slot(&self, key: Key) -> Key {
        self.slots.get(&key).copied().unwrap_or(key)
    }

    /// Everything a row is connected to, itself included.
    pub fn related(&self, key: Key) -> BTreeSet<Key> {
        let mut out = BTreeSet::from([key]);
        let into = |out: &mut BTreeSet<Key>, kind: Key| {
            out.extend(
                self.bands
                    .keys()
                    .filter(|(_, to)| *to == kind)
                    .map(|(from, _)| *from),
            );
        };
        let onward = |out: &mut BTreeSet<Key>, kind: Key| {
            out.extend(
                self.links
                    .iter()
                    .filter(|(from, _)| *from == kind)
                    .map(|(_, to)| *to),
            );
        };
        let before = |out: &mut BTreeSet<Key>, rule: Key| {
            for (kind, _) in self.links.iter().filter(|(_, to)| *to == rule) {
                out.insert(*kind);
                into(out, *kind);
            }
        };
        if let Key::State(state) = key {
            for (rule, _) in self.outs.keys().filter(|(_, to)| *to == state) {
                out.insert(*rule);
                before(&mut out, *rule);
            }
            return out;
        }
        if self.rules.contains(&key) {
            before(&mut out, key);
        } else if self.kinds.contains(&key) {
            into(&mut out, key);
            onward(&mut out, key);
        } else {
            for (_, kind) in self.bands.keys().filter(|(from, _)| *from == key) {
                out.insert(*kind);
                onward(&mut out, *kind);
            }
        }
        let states = self.outs.keys().filter(|(rule, _)| out.contains(rule));
        let states: Vec<_> = states.map(|(_, state)| Key::State(*state)).collect();
        out.extend(states);
        out
    }

    /// The upper and the lower end of the lines that leave a connector.
    pub fn outlet(&self, connector: Key) -> Option<(f64, f64)> {
        let bands = self.bands.iter().filter(|(key, _)| key.0 == connector);
        bands
            .map(|(_, band)| {
                let half = band.shape.wide.0.max(1.2) / 2.0;
                (band.shape.y.0 - half, band.shape.y.0 + half)
            })
            .reduce(|a, b| (a.0.min(b.0), a.1.max(b.1)))
    }

    fn push(&mut self, row: Row) {
        self.rows.insert(row.key, row);
    }

    fn fold(
        &mut self,
        members: &[usize],
        cap: usize,
        list: usize,
        first: usize,
        key: fn(usize) -> Key,
    ) -> Vec<(Key, Vec<usize>)> {
        if members.len() <= cap {
            return members.iter().map(|i| (key(*i), vec![*i])).collect();
        }
        let cap = cap.max(2) - 1;
        self.hidden[list] = members.len() - cap;
        let first = first.min(self.hidden[list]);
        let mut rows: Vec<_> = members[first..first + cap]
            .iter()
            .map(|i| (key(*i), vec![*i]))
            .collect();
        let rest: Vec<_> = members[..first]
            .iter()
            .chain(&members[first + cap..])
            .copied()
            .collect();
        for i in &rest {
            self.slots.insert(key(*i), Key::Rest(list));
        }
        rows.push((Key::Rest(list), rest));
        rows
    }

    /// Lines without a place from left to right: the columns can move.
    fn ribbons(&mut self, model: &Model) {
        let mut sums: BTreeMap<(Key, Key), (u64, bool)> = BTreeMap::new();
        for flow in &model.flows {
            let from = self.slot(Key::Connector(flow.from));
            let to = flow
                .to
                .map_or(Key::Unclassified, |kind| self.slot(Key::Kind(kind)));
            let sum = sums.entry((from, to)).or_default();
            sum.0 += flow.count;
            sum.1 |= flow.grew;
        }
        let y = |rows: &BTreeMap<Key, Row>, key: Key| rows[&key].y;
        let mut bands: Vec<_> = sums.into_iter().collect();
        bands.sort_by(|a, b| {
            let at = |(from, to): (Key, Key)| (y(&self.rows, from), y(&self.rows, to));
            at(a.0).partial_cmp(&at(b.0)).unwrap()
        });
        let total = |end: fn(&(Key, Key)) -> Key| {
            let mut out: BTreeMap<Key, f64> = BTreeMap::new();
            for (key, (count, _)) in &bands {
                *out.entry(end(key)).or_default() += (*count as f64).sqrt();
            }
            out
        };
        let (left, right) = (total(|k| k.0), total(|k| k.1));
        let scale = left
            .iter()
            .map(|(key, sum)| self.rows[key].h * 0.86 / sum)
            .fold(0.4, f64::min);
        let narrow =
            |key: &Key| (26.0_f64.min(self.rows[key].h * 0.72) / (right[key] * scale)).min(1.0);

        let mut outgoing: BTreeMap<Key, f64> = left
            .iter()
            .map(|(key, sum)| (*key, self.rows[key].y - sum * scale / 2.0))
            .collect();
        let mut incoming: BTreeMap<Key, f64> = right
            .iter()
            .map(|(key, sum)| (*key, self.rows[key].y - sum * scale * narrow(key) / 2.0))
            .collect();
        let mut got = Vec::new();
        for (key, (count, grew)) in bands {
            let a = (count as f64).sqrt() * scale;
            let b = a * narrow(&key.1);
            let (top, end) = (
                outgoing.get_mut(&key.0).unwrap(),
                incoming.get_mut(&key.1).unwrap(),
            );
            let (y0, y1) = (*top, *end);
            *top += a;
            *end += b;
            let shape = Ribbon {
                x: (0.0, 0.0),
                y: (y0 + a / 2.0, y1 + b / 2.0),
                wide: (a, b),
            };
            // Events without a kind arrive too, but nothing is made of them.
            if grew && key.1 != Key::Unclassified {
                got.push(key.1);
            }
            self.bands.insert(
                key,
                Band {
                    key,
                    shape,
                    group: self.rows[&key.0].group,
                    grew,
                    count,
                },
            );
        }
        for key in got {
            self.rows.get_mut(&key).unwrap().grew = true;
        }
    }
}

/// Where the columns begin and end, from left to right. Outside of the width,
/// a column is not visible.
#[derive(Clone, Copy, PartialEq, Debug)]
pub struct Columns {
    pub connectors: f64,
    pub ribbon: f64,
    pub kinds: f64,
    pub kinds_end: f64,
    pub rules: f64,
    pub incidents: f64,
}

impl Columns {
    pub fn mix(self, to: Self, k: f64) -> Self {
        Self {
            connectors: mix(self.connectors, to.connectors, k),
            ribbon: mix(self.ribbon, to.ribbon, k),
            kinds: mix(self.kinds, to.kinds, k),
            kinds_end: mix(self.kinds_end, to.kinds_end, k),
            rules: mix(self.rules, to.rules, k),
            incidents: mix(self.incidents, to.incidents, k),
        }
    }
}

/// Between the rows of the rules and the incidents.
pub const RULE_GAP: f64 = 18.0;

/// The columns when `open` has the most room. The order stays, so that the
/// lines between them stay lines.
pub fn columns(width: f64, open: Option<Region>) -> Columns {
    const EDGE: f64 = 26.0;
    let gap = (width * 0.035).max(36.0);
    let ribbon = (width * 0.155).max(212.0);
    match open {
        // The open one takes the whole width, the others are beside the picture.
        Some(Region::Connectors) => Columns {
            connectors: EDGE,
            ribbon: width - EDGE,
            kinds: width + gap,
            kinds_end: width * 1.2,
            rules: width * 1.3,
            incidents: width * 1.6,
        },
        Some(Region::Kinds) => Columns {
            connectors: EDGE - width * 0.5,
            ribbon: ribbon - width * 0.5,
            kinds: EDGE,
            kinds_end: width - EDGE,
            rules: width + gap,
            incidents: width * 1.4,
        },
        Some(Region::Rules) => Columns {
            connectors: EDGE - width * 0.7,
            ribbon: ribbon - width * 0.7,
            kinds: -width * 0.3,
            kinds_end: -gap,
            rules: EDGE,
            incidents: width + RULE_GAP - EDGE,
        },
        // The lists of kinds and rules need their names more than a narrow
        // window needs gaps.
        Some(Region::Incidents) | None => {
            let kinds = width * 0.325;
            let kinds_end = (width * 0.475).max(kinds + 180.0);
            Columns {
                connectors: EDGE,
                ribbon,
                kinds,
                kinds_end,
                rules: kinds_end + gap,
                incidents: (width * 0.78).max((width - 190.0).min(kinds_end + 330.0)),
            }
        }
    }
}

/// Bars on a line at `base`, as one shape.
pub fn bars(values: &[i64], (left, width): (f64, f64), base: f64, height: f64) -> String {
    let most = values.iter().copied().max().unwrap_or(0).max(1) as f64;
    let step = width / values.len().max(1) as f64;
    let wide = if step > 3.0 { step - 1.0 } else { step };
    let mut out = format!("M{left:.1} {base:.1}h{width:.1}v.6h-{width:.1}Z");
    for (at, value) in values.iter().enumerate().filter(|(_, value)| **value > 0) {
        let tall = (*value as f64 / most * height).max(1.5);
        let x = left + step * at as f64;
        let _ = write!(out, "M{x:.1} {base:.1}v-{tall:.1}h{wide:.1}v{tall:.1}Z");
    }
    out
}

/// Shares `slots` between lists. A list keeps two rows: one and the rest.
fn share(sizes: &[usize], slots: usize) -> Vec<usize> {
    let mut caps: Vec<_> = sizes.iter().map(|n| (*n).min(2)).collect();
    while caps.iter().sum::<usize>() < slots {
        let Some(i) = (0..sizes.len())
            .filter(|i| caps[*i] < sizes[*i])
            .max_by(|a, b| {
                let need = |i: usize| sizes[i] as f64 / caps[i] as f64;
                need(*a).total_cmp(&need(*b))
            })
        else {
            break;
        };
        caps[i] += 1;
    }
    caps
}

fn name(one: &str, ids: &[usize]) -> String {
    if ids.len() > 1 {
        format!("다른 {}개 보기", ids.len())
    } else {
        one.to_owned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::data::tests::model;

    const FRAME: Frame = Frame {
        width: 1376.0,
        height: 620.0,
        first: [0; 5],
    };

    fn total(layout: &Layout) -> u64 {
        layout.bands.values().map(|band| band.count).sum()
    }

    #[test]
    fn folding_loses_no_event_and_no_row_overlaps() {
        for many in [false, true] {
            for step in 0..60 {
                let model = model(many, step as u64);
                let frame = Frame {
                    first: [step; 5],
                    ..FRAME
                };
                let layout = Layout::new(&model, frame);
                assert_eq!(
                    total(&layout),
                    model.flows.iter().map(|f| f.count).sum::<u64>()
                );
                for keys in [&layout.left, &layout.kinds, &layout.rules] {
                    for pair in keys.windows(2) {
                        let (a, b) = (&layout.rows[&pair[0]], &layout.rows[&pair[1]]);
                        assert!(b.y - a.y >= 24.0, "{} and {}", a.name, b.name);
                    }
                    let last = &layout.rows[keys.last().unwrap()];
                    assert!(last.y + last.h / 2.0 <= FRAME.height);
                }
            }
        }
    }

    #[test]
    fn only_a_list_that_does_not_fit_is_folded() {
        assert_eq!(Layout::new(&model(false, 0), FRAME).hidden, [0; 5]);
        assert!(
            Layout::new(&model(true, 0), FRAME)
                .hidden
                .iter()
                .sum::<usize>()
                > 0
        );
    }

    #[test]
    fn a_rule_is_related_to_the_connectors_of_its_kinds() {
        let layout = Layout::new(&model(false, 0), FRAME);
        let related = layout.related(Key::Rule(0));
        assert!(related.contains(&Key::Kind(1)) && related.contains(&Key::Kind(2)));
        assert!(related.iter().any(|key| matches!(key, Key::Connector(_))));
        assert!(!related.contains(&Key::Rule(1)));
        // Rule 0 has only a resolved incident, rule 1 only waiting ones.
        assert!(related.contains(&Key::State(2)) && !related.contains(&Key::State(0)));
        let waiting = layout.related(Key::State(0));
        assert!(waiting.contains(&Key::Rule(1)) && !waiting.contains(&Key::Rule(0)));
    }

    #[test]
    fn bars_share_the_width_and_the_largest_is_the_highest() {
        assert_eq!(
            bars(&[0, 2, 1], (10.0, 30.0), 20.0, 16.0),
            "M10.0 20.0h30.0v.6h-30.0ZM20.0 20.0v-16.0h9.0v16.0ZM30.0 20.0v-8.0h9.0v8.0Z"
        );
    }

    #[test]
    fn columns_stay_in_order_while_a_region_opens() {
        let regions = [Region::Connectors, Region::Kinds, Region::Rules];
        for width in [900.0, 1376.0, 2500.0] {
            for open in regions {
                for step in 0..=10 {
                    let k = f64::from(step) / 10.0;
                    let c = columns(width, None).mix(columns(width, Some(open)), k);
                    let order = [
                        c.connectors,
                        c.ribbon,
                        c.kinds,
                        c.kinds_end,
                        c.rules,
                        c.incidents,
                    ];
                    assert!(order.is_sorted(), "{open:?} {width} {k}: {order:?}");
                }
            }
        }
    }
}
