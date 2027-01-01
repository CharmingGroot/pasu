//! Rows that come while others are read, events that repeat, and the rows that
//! stay when there is no room for all.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};
use std::ops::Range;

/// More that wait than this are not kept: the newest page is enough then.
const KEPT: usize = 500;

/// As many of `ids` as there is room for, those with the most weight. Of the
/// same weight, the first ones.
pub fn most<I: Copy + Ord, W: Ord>(ids: &[I], room: usize, weight: impl Fn(I) -> W) -> BTreeSet<I> {
    let mut ids = ids.to_vec();
    ids.sort_by_key(|id| Reverse(weight(*id)));
    ids.truncate(room);
    ids.into_iter().collect()
}

/// Rows by number, the newest last. Those that come while a person reads wait
/// until they are asked for, so that nothing moves.
pub struct Rows<T> {
    pub shown: BTreeMap<i64, T>,
    /// Whether the server has older ones.
    pub more: bool,
    waiting: BTreeMap<i64, T>,
    /// How many came, with those that are not kept.
    came: usize,
    /// Some between two answers were never seen.
    missed: bool,
    /// Those that wait do not join the ones that are shown.
    apart: bool,
}

impl<T> Default for Rows<T> {
    fn default() -> Self {
        Self {
            shown: BTreeMap::new(),
            more: false,
            waiting: BTreeMap::new(),
            came: 0,
            missed: false,
            apart: false,
        }
    }
}

impl<T> Rows<T> {
    /// How many wait, and whether there are more than that.
    pub fn waiting(&self) -> Option<(usize, bool)> {
        (self.came > 0).then_some((self.came, self.missed))
    }

    /// Takes the newest page. `full` says that the server can have more.
    pub fn take(&mut self, page: Vec<(i64, T)>, full: bool, reading: bool) {
        if !reading || self.shown.is_empty() {
            self.join();
        }
        let newest = self.waiting.keys().chain(self.shown.keys()).max().copied();
        let joins = page
            .last()
            .is_none_or(|(last, _)| newest.is_some_and(|newest| newest >= *last));
        if !reading || self.shown.is_empty() {
            if !joins {
                self.shown.clear();
            }
            if self.shown.is_empty() {
                self.more = full;
            }
            self.shown.extend(page);
            return;
        }
        if !joins {
            self.waiting.clear();
            self.missed = true;
            self.apart = true;
        }
        let new = page
            .into_iter()
            .filter(|(number, _)| newest.is_none_or(|newest| *number > newest));
        let before = self.waiting.len();
        self.waiting.extend(new);
        self.came += self.waiting.len() - before;
        while self.waiting.len() > KEPT {
            self.waiting.pop_first();
            self.apart = true;
        }
    }

    /// Shows those that wait.
    pub fn join(&mut self) {
        if self.apart {
            self.shown.clear();
            self.more = true;
        }
        self.shown.append(&mut self.waiting);
        self.came = 0;
        self.missed = false;
        self.apart = false;
    }

    /// Takes the page before the oldest row.
    pub fn older(&mut self, page: Vec<(i64, T)>, full: bool) {
        self.more = full;
        self.shown.extend(page);
    }

    pub fn clear(&mut self) {
        *self = Self::default();
    }
}

/// Places of neighbors that are the same.
pub fn runs<T: PartialEq>(all: &[T]) -> Vec<Range<usize>> {
    let mut at = 0;
    all.chunk_by(PartialEq::eq)
        .map(|same| {
            let from = at;
            at += same.len();
            from..at
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn page(from: i64, to: i64) -> Vec<(i64, ())> {
        (from..=to).rev().map(|number| (number, ())).collect()
    }

    fn shown(rows: &Rows<()>) -> (i64, i64) {
        let (first, last) = (rows.shown.keys().next(), rows.shown.keys().next_back());
        (*first.unwrap(), *last.unwrap())
    }

    #[test]
    fn what_comes_while_a_person_reads_waits() {
        let mut rows = Rows::default();
        rows.take(page(1, 10), true, true);
        assert_eq!((shown(&rows), rows.waiting()), ((1, 10), None), "the first");
        rows.take(page(6, 15), true, true);
        rows.take(page(8, 17), true, true);
        rows.take(page(8, 17), true, true);
        assert_eq!((shown(&rows), rows.waiting()), ((1, 10), Some((7, false))));
        rows.older(page(-9, 0), false);
        assert_eq!(rows.waiting(), Some((7, false)));
        rows.join();
        assert_eq!((shown(&rows), rows.waiting()), ((-9, 17), None));
        assert!(!rows.more);
    }

    #[test]
    fn nothing_waits_when_nobody_reads() {
        let mut rows = Rows::default();
        rows.take(page(1, 10), true, false);
        rows.take(page(6, 15), true, true);
        rows.take(page(9, 18), true, false);
        assert_eq!((shown(&rows), rows.waiting()), ((1, 18), None));
        rows.take(page(31, 40), true, false);
        assert_eq!((shown(&rows), rows.more), ((31, 40), true), "a gap");
    }

    #[test]
    fn rows_with_a_gap_between_them_are_never_shown_together() {
        let mut rows = Rows::default();
        rows.take(page(1, 10), false, true);
        rows.take(page(31, 40), true, true);
        assert_eq!((shown(&rows), rows.waiting()), ((1, 10), Some((10, true))));
        rows.take(page(36, 45), true, true);
        assert_eq!(rows.waiting(), Some((15, true)));
        rows.join();
        assert_eq!((shown(&rows), rows.more), ((31, 45), true));
    }

    #[test]
    fn only_the_newest_are_kept_and_all_are_counted() {
        let mut rows = Rows::default();
        rows.take(page(1, 10), false, true);
        for last in 2..=80 {
            rows.take(page(last * 10 - 19, last * 10), true, true);
        }
        assert_eq!(rows.waiting(), Some((790, false)));
        rows.join();
        assert_eq!((shown(&rows), rows.more), ((301, 800), true));
    }

    #[test]
    fn neighbors_that_are_the_same_are_one_run() {
        assert_eq!(runs(&["a", "a", "b", "a"]), [0..2, 2..3, 3..4]);
        assert!(runs::<i32>(&[]).is_empty());
    }
}
