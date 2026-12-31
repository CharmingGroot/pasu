//! What moves on the main screen, and when. No DOM, as in `layout`.
//!
//! Nothing moves unless the server sent something new. All of it ends well
//! before the next answer.

use std::fmt::Write;

use crate::layout::Layout;

/// Milliseconds. New events go along the lines, then the numbers count up and
/// lines reach the rules, then light crosses the rules that found something and
/// goes along the edge of the incidents.
pub const TRAVEL: f64 = 1100.0;
pub const COUNT: f64 = 600.0;
pub const LINK: f64 = 450.0;
pub const SWEEP: f64 = 380.0;
pub const RUN: f64 = 380.0;
pub const RING: f64 = 620.0;
/// How long light takes to go out.
const OUT: f64 = 300.0;
pub const FLASH: f64 = 1100.0;
/// The columns move to the region that opens.
pub const SPREAD: f64 = 480.0;
/// When a result reaches the incidents.
pub const RISEN: f64 = TRAVEL + LINK + SWEEP + RUN;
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

    fn at(&self, k: f64) -> (f64, f64, f64) {
        let bend = k * k * (3.0 - 2.0 * k);
        let along = 1.5 * k * (1.0 - k) + k * k * k;
        (
            mix(self.x.0, self.x.1, along),
            mix(self.y.0, self.y.1, bend),
            mix(self.wide.0, self.wide.1, bend),
        )
    }

    /// The area between two places on the line, at least `least` wide.
    pub fn piece(&self, from: f64, to: f64, least: f64) -> String {
        const STEPS: usize = 8;
        let (from, to) = (from.clamp(0.0, 1.0), to.clamp(0.0, 1.0));
        if from >= to {
            return String::new();
        }
        let points: Vec<_> = (0..=STEPS)
            .map(|step| self.at(mix(from, to, step as f64 / STEPS as f64)))
            .collect();
        let mut out = String::new();
        let upper = points
            .iter()
            .map(|(x, y, wide)| (x, y - wide.max(least) / 2.0));
        let lower = points
            .iter()
            .rev()
            .map(|(x, y, wide)| (x, y + wide.max(least) / 2.0));
        for (x, y) in upper.chain(lower) {
            let sign = if out.is_empty() { 'M' } else { 'L' };
            let _ = write!(out, "{sign}{x:.1} {y:.1}");
        }
        out.push('Z');
        out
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

    pub fn travel(self) -> Option<f64> {
        self.step(0.0, TRAVEL)
    }

    pub fn flash(self) -> Option<f64> {
        self.step(TRAVEL, FLASH)
    }

    /// Lines from kinds to rules: how much is drawn, and how visible it is.
    pub fn link(self) -> Option<(f64, f64)> {
        let k = self.step(TRAVEL, LINK * 2.0)?;
        Some((ease(k * 2.0), ((1.0 - k) * 3.0).min(1.0)))
    }

    /// Light over a rule: from where to where, as parts of its width. Its end
    /// follows when it has reached the incidents.
    pub fn sweep(self) -> Option<(f64, f64)> {
        let from = TRAVEL + LINK;
        self.step(from, SWEEP + OUT)?;
        let at = self.at? - from;
        Some((ease((at - SWEEP) / OUT), ease(at / SWEEP)))
    }

    /// Light on the edge of the incidents: how far it is, and how visible.
    pub fn run(self) -> Option<(f64, f64)> {
        let from = TRAVEL + LINK + SWEEP;
        self.step(from, RUN + OUT)?;
        let at = self.at? - from;
        let visible = (at / 100.0).min(1.0 - (at - RUN) / OUT).clamp(0.0, 1.0);
        Some((ease(at / RUN), visible))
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
        let from = if self.arrived { TRAVEL } else { 0.0 };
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
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::data::tests::model;
    use crate::layout::{Frame, Key};

    const FRAME: Frame = Frame {
        width: 1376.0,
        height: 620.0,
        first: [0; 5],
    };

    #[test]
    fn a_layout_starts_as_the_old_one_and_ends_as_the_new_one() {
        let (old, new) = (
            Layout::new(&model(false, 0), FRAME),
            Layout::new(&model(false, 900), FRAME),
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
        let new = Layout::new(&model(true, 0), FRAME);
        let start = Layout::mix(&Layout::new(&model(false, 0), FRAME), &new, 0.0);
        let key = Key::Rest(0);
        assert_eq!(start.rows[&key].y, new.rows[&key].y);
        assert_eq!(start.rows.len(), new.rows.len());
    }

    #[test]
    fn a_piece_stays_on_its_line() {
        let line = Ribbon {
            x: (10.0, 110.0),
            y: (50.0, 250.0),
            wide: (8.0, 2.0),
        };
        assert_eq!(line.at(0.0), (10.0, 50.0, 8.0));
        assert_eq!(line.at(1.0), (110.0, 250.0, 2.0));
        assert_eq!(line.at(0.5).1, 150.0);
        assert!(line.piece(-0.3, 0.0, 1.0).is_empty());
        assert!(line.piece(0.9, 1.4, 1.0).contains("L110.0 249.0"));
    }

    #[test]
    fn steps_follow_each_other_and_end_before_the_next_answer() {
        const { assert!(END < 5000.0) };
        let at = |at| Moment::new(at, true);
        assert!(at(0.0).travel().is_some() && at(0.0).counted() == 0.0);
        assert!(at(TRAVEL).travel().is_none() && at(TRAVEL).link().is_some());
        assert!(!at(RISEN - 1.0).risen() && at(RISEN).risen());
        // Light crosses the rule, goes along the edge and ends in a ring.
        let crossed = TRAVEL + LINK + SWEEP;
        assert_eq!(at(TRAVEL + LINK).sweep(), Some((0.0, 0.0)));
        assert_eq!(at(crossed).sweep(), Some((0.0, 1.0)));
        assert!(at(crossed - 1.0).run().is_none());
        assert_eq!(at(RISEN).run(), Some((1.0, 1.0)));
        assert!(at(RISEN - 1.0).ring().is_none() && at(RISEN).ring() == Some(0.0));
        assert_eq!(at(END).at, None);
        assert_eq!(at(END).counted(), 1.0);
        // Another period: the numbers move at once and nothing travels.
        let other = Moment::new(COUNT / 2.0, false);
        assert_eq!(other.counted(), 0.5);
        assert!(other.travel().is_none() && other.risen());
        assert!(Moment::new(COUNT - 1.0, false).ring().is_none());
    }
}
