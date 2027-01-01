//! What moves on the main screen, and when. No DOM, as in `layout`.
//!
//! Nothing moves unless the server sent something new. All of it ends well
//! before the next answer.

use crate::layout::Layout;

/// Milliseconds. Light goes from the left to the right: along the lines of new
/// events, over their kinds, along the lines to the rules that found something,
/// over those, and to the state of the incident. Each part starts when the
/// light of the one before arrives.
pub const COUNT: f64 = 600.0;
const BAND: f64 = 950.0;
/// The connectors do not start at the same time.
const APART: f64 = 240.0;
const ROW: f64 = 480.0;
const ROW_AT: f64 = BAND * 0.75;
const LINK: f64 = 520.0;
const LINK_AT: f64 = 1300.0;
const SWEEP: f64 = 560.0;
const SWEEP_AT: f64 = LINK_AT + LINK * 0.75;
const RUN: f64 = 560.0;
const RUN_AT: f64 = SWEEP_AT + SWEEP * 0.75;
const RING: f64 = 760.0;
/// The numbers count when most of the events are there.
const COUNT_AT: f64 = 900.0;
/// The columns move to the region that opens.
pub const SPREAD: f64 = 480.0;
/// When a result reaches the incidents.
pub const RISEN: f64 = RUN_AT + RUN * 0.75;
const END: f64 = RISEN + RING;

/// Slow at both ends.
pub fn ease(k: f64) -> f64 {
    let k = k.clamp(0.0, 1.0);
    if k < 0.5 {
        4.0 * k * k * k
    } else {
        1.0 - (2.0 - 2.0 * k).powi(3) / 2.0
    }
}

/// Where light is that passes from one place to another: its faint end and its
/// front. It is outside of both at the start and at the end.
pub fn light(from: f64, to: f64, k: f64) -> (f64, f64) {
    let way = to - from;
    let (tail, front) = (way * 0.55, way * 0.12);
    // Almost even, and softer at the ends.
    let k = (k + k * k * (3.0 - 2.0 * k)) / 2.0;
    let head = mix(from - front, to + tail, k);
    (head - tail, head + front)
}

pub fn mix(from: f64, to: f64, k: f64) -> f64 {
    from + (to - from) * k
}

/// A count on its way to another one.
pub fn count(from: u64, to: u64, k: f64) -> u64 {
    mix(from as f64, to as f64, k).round() as u64
}

/// A line from left to right that starts and ends level. Its width can change.
#[derive(Clone, Copy, PartialEq, Debug)]
pub struct Ribbon {
    pub x: (f64, f64),
    /// The middle of the line.
    pub y: (f64, f64),
    pub wide: (f64, f64),
}

impl Ribbon {
    /// The whole line, as the outline of an area.
    pub fn path(&self) -> String {
        let ((x0, x1), mid) = (self.x, (self.x.0 + self.x.1) / 2.0);
        let (a, b) = (self.wide.0.max(1.2), self.wide.1.max(1.2));
        let (y0, y1) = (self.y.0 - self.wide.0 / 2.0, self.y.1 - self.wide.1 / 2.0);
        let (y2, y3) = (y1 + b, y0 + a);
        format!(
            "M{x0:.1} {y0:.1}C{mid:.1} {y0:.1} {mid:.1} {y1:.1} {x1:.1} {y1:.1}V{y2:.1}C{mid:.1} {y2:.1} {mid:.1} {y3:.1} {x0:.1} {y3:.1}Z"
        )
    }

    /// Its middle, as a line to draw along.
    pub fn line(&self) -> String {
        let ((x0, x1), (y0, y1)) = (self.x, self.y);
        let mid = (x0 + x1) / 2.0;
        format!("M{x0:.1} {y0:.1}C{mid:.1} {y0:.1} {mid:.1} {y1:.1} {x1:.1} {y1:.1}")
    }

    /// The same line between other columns.
    pub fn between(self, x: (f64, f64)) -> Self {
        Self { x, ..self }
    }

    pub fn mix(&self, to: &Self, k: f64) -> Self {
        let pair = |a: (f64, f64), b: (f64, f64)| (mix(a.0, b.0, k), mix(a.1, b.1, k));
        Self {
            x: pair(self.x, to.x),
            y: pair(self.y, to.y),
            wide: pair(self.wide, to.wide),
        }
    }
}

/// How far a change of the screen is.
#[derive(Clone, Copy, PartialEq, Debug)]
pub struct Moment {
    /// Milliseconds since the change. `None`: everything is at rest.
    pub at: Option<f64>,
    /// New events arrived. Otherwise only the numbers differ, for instance
    /// because the period is another one.
    pub arrived: bool,
}

impl Moment {
    pub const REST: Self = Self {
        at: None,
        arrived: false,
    };

    pub fn new(at: f64, arrived: bool) -> Self {
        let end = if arrived { END } else { COUNT };
        Self {
            at: (at < end).then_some(at),
            arrived,
        }
    }

    /// The part of a step that is done, from 0 to 1, or `None` outside of it.
    fn step(self, from: f64, length: f64) -> Option<f64> {
        let k = (self.at? - from) / length;
        (self.arrived && (0.0..1.0).contains(&k)).then_some(k)
    }

    /// Light along the lines of a connector. `order` is from 0 to 1.
    pub fn band(self, order: f64) -> Option<f64> {
        self.step(order * APART, BAND)
    }

    /// Light over a kind, after the first line that reaches it.
    pub fn row(self, order: f64) -> Option<f64> {
        self.step(order * APART + ROW_AT, ROW)
    }

    /// Light along the lines from kinds to rules.
    pub fn link(self) -> Option<f64> {
        self.step(LINK_AT, LINK)
    }

    /// Light over a rule.
    pub fn sweep(self) -> Option<f64> {
        self.step(SWEEP_AT, SWEEP)
    }

    /// Light from a rule to a state of the incidents.
    pub fn run(self) -> Option<f64> {
        self.step(RUN_AT, RUN)
    }

    /// A ring around the state that a result reached.
    pub fn ring(self) -> Option<f64> {
        self.step(RISEN, RING).map(|k| 1.0 - (1.0 - k).powi(2))
    }

    pub fn risen(self) -> bool {
        !self.arrived || self.at.is_none_or(|at| at >= RISEN)
    }

    /// How far rows and numbers are on their way from the old to the new ones.
    pub fn counted(self) -> f64 {
        let from = if self.arrived { COUNT_AT } else { 0.0 };
        self.at.map_or(1.0, |at| ease((at - from) / COUNT))
    }
}

impl Layout {
    /// A layout between two. What is only in one of them does not move.
    pub fn mix(from: &Self, to: &Self, k: f64) -> Self {
        let mut out = to.clone();
        if k >= 1.0 {
            return out;
        }
        for (key, row) in &mut out.rows {
            if let Some(old) = from.rows.get(key) {
                row.y = mix(old.y, row.y, k);
                row.h = mix(old.h, row.h, k);
                row.count = count(old.count, row.count, k);
            } else if let Some(rest) = from.rows.get(&from.slot(*key)) {
                // It comes out of the row that it was folded into.
                row.y = mix(rest.y, row.y, k);
                row.shown = k;
            }
        }
        for head in &mut out.heads {
            if let Some(old) = from.heads.iter().find(|old| old.0 == head.0) {
                head.1 = mix(old.1, head.1, k);
                head.2 = count(old.2, head.2, k);
            }
        }
        for (key, band) in &mut out.bands {
            if let Some(old) = from.bands.get(key) {
                band.shape = old.shape.mix(&band.shape, k);
            }
        }
        out
    }

    /// This layout while one of its regions opens, which `whole` has open. The
    /// lines stay as they are: an open region is alone.
    pub fn unfold(&self, whole: &Self, k: f64) -> Self {
        let mut out = Self::mix(self, whole, k);
        out.height = mix(self.height, whole.height, k);
        out.bands.clone_from(&self.bands);
        out.links.clone_from(&self.links);
        // Lines also end at the rows for the rest, which no list has now.
        for (key, row) in &self.rows {
            out.rows.entry(*key).or_insert_with(|| row.clone());
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::data::tests::model;
    use crate::layout::{Frame, Key, Region};

    const FRAME: Frame = Frame {
        width: 1376.0,
        height: 620.0,
    };

    #[test]
    fn a_layout_starts_as_the_old_one_and_ends_as_the_new_one() {
        let (old, new) = (
            Layout::new(&model(false, 0), FRAME, None),
            Layout::new(&model(false, 900), FRAME, None),
        );
        assert!(Layout::mix(&old, &new, 1.0) == new);
        let start = Layout::mix(&old, &new, 0.0);
        let half = Layout::mix(&old, &new, 0.5);
        for (key, row) in &new.rows {
            let before = &old.rows[key];
            assert_eq!(
                (start.rows[key].y, start.rows[key].count),
                (before.y, before.count)
            );
            let between = before.count.min(row.count)..=before.count.max(row.count);
            assert!(between.contains(&half.rows[key].count));
        }
        for (key, band) in &start.bands {
            assert_eq!(band.shape, old.bands[key].shape);
        }
    }

    #[test]
    fn what_was_not_there_before_does_not_move() {
        let new = Layout::new(&model(true, 0), FRAME, None);
        let start = Layout::mix(&Layout::new(&model(false, 0), FRAME, None), &new, 0.0);
        let key = Key::Rest(0);
        assert_eq!(start.rows[&key].y, new.rows[&key].y);
        assert_eq!(start.rows.len(), new.rows.len());
    }

    #[test]
    fn folded_rows_come_out_of_the_row_for_the_rest() {
        let model = model(true, 0);
        let folded = Layout::new(&model, FRAME, None);
        let whole = Layout::whole(&model, FRAME, Region::Connectors);
        let key = Key::Connector(0);
        assert_eq!(folded.slot(key), Key::Rest(0));
        let start = folded.unfold(&whole, 0.01);
        assert!((start.rows[&key].y - folded.rows[&Key::Rest(0)].y).abs() < 10.0);
        assert_eq!(start.rows[&key].shown, 0.01);
        assert!(start.height > folded.height && start.height < whole.height);
        let end = folded.unfold(&whole, 1.0);
        assert!(end.left == whole.left && end.height == whole.height);
        assert!(whole.rows.iter().all(|(key, row)| end.rows[key] == *row));
        assert_eq!(end.links, folded.links);
    }

    #[test]
    fn light_starts_and_ends_outside() {
        // Also from the right to the left, or from below.
        for (from, to) in [(10.0, 110.0), (300.0, 100.0)] {
            assert_eq!(light(from, to, 0.0).1, from);
            assert!((light(from, to, 1.0).0 - to).abs() < 1e-9);
        }
    }

    #[test]
    fn steps_follow_each_other_and_end_before_the_next_answer() {
        const { assert!(END < 5000.0) };
        let at = |at| Moment::new(at, true);
        assert!(at(0.0).band(0.0).is_some() && at(0.0).band(1.0).is_none());
        assert!(at(0.0).counted() == 0.0);
        // A part starts before the light of the one before is gone.
        assert!(at(ROW_AT).band(0.0).is_some() && at(ROW_AT).row(0.0) == Some(0.0));
        assert!(at(LINK_AT).row(1.0).is_some() && at(LINK_AT).link() == Some(0.0));
        assert!(at(SWEEP_AT).link().is_some() && at(SWEEP_AT).sweep() == Some(0.0));
        assert!(at(RUN_AT).sweep().is_some() && at(RUN_AT).run() == Some(0.0));
        assert!(at(RISEN).run().is_some() && at(RISEN).ring() == Some(0.0));
        assert!(!at(RISEN - 1.0).risen() && at(RISEN).risen());
        assert_eq!(at(END).at, None);
        assert_eq!(at(END).counted(), 1.0);
        // Another period: the numbers move at once and nothing travels.
        let other = Moment::new(COUNT / 2.0, false);
        assert_eq!(other.counted(), 0.5);
        assert!(other.band(0.0).is_none() && other.risen());
        assert!(Moment::new(COUNT - 1.0, false).ring().is_none());
    }
}
