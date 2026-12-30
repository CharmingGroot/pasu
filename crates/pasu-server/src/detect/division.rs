//! Which matches of an evaluation continue earlier ones.

use std::collections::{BTreeMap, HashMap};

use super::{Evaluation, Match};

/// The matches of an evaluation, compared with the previous ones.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Division {
    /// Each item is one new result. It has several matches if they have events
    /// in common.
    pub new: Vec<Vec<Match>>,
    pub continued: Vec<Continued>,
}

/// A match that is one result with a previous one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Continued {
    pub current: Match,
    /// The index of the previous match that it continues. If there are several,
    /// the earliest one by time and id.
    pub previous: usize,
    /// The indices of the other previous matches of the same result, sorted.
    /// Not empty if a match connects results that were separate before.
    pub merged: Vec<usize>,
}

/// Divides the matches of `evaluation` into new results and continued ones.
///
/// Matches are one result if [`same_result`](super::same_result) holds for
/// them, directly or over other matches of `previous` and `evaluation`. The
/// division is therefore the same as if the matches had arrived one by one:
///
/// - One match that overlaps two previous ones continues the earlier one and
///   lists the other one in [`Continued::merged`].
/// - Two matches that overlap one previous match both continue it. Neither is new.
/// - Two new matches with a common event are one new result.
///
/// Previous matches without a current one are not listed. Their events can have
/// left the window, which does not end the result.
///
/// The events of a previous match should be all events that were ever part of
/// the result. With only those of the last evaluation, a result can appear to
/// be new after a late event.
#[must_use]
pub fn divide(previous: &[Match], evaluation: &Evaluation) -> Division {
    let all: Vec<&Match> = previous.iter().chain(&evaluation.matches).collect();
    let mut groups = Groups((0..all.len()).collect());
    let mut first: HashMap<(&str, &str), usize> = HashMap::new();
    for (index, one) in all.iter().enumerate() {
        for event in &one.events {
            let known = *first.entry((&one.rule, event)).or_insert(index);
            groups.join(known, index);
        }
    }

    let mut known: HashMap<usize, Vec<usize>> = HashMap::new();
    for index in 0..previous.len() {
        known.entry(groups.root(index)).or_default().push(index);
    }
    for indices in known.values_mut() {
        let earliest = indices
            .iter()
            .enumerate()
            .min_by_key(|(_, &index)| (previous[index].at, &previous[index].id))
            .map_or(0, |(place, _)| place);
        indices[..=earliest].rotate_right(1);
    }

    let mut division = Division::default();
    let mut new: BTreeMap<usize, Vec<Match>> = BTreeMap::new();
    for (index, current) in (previous.len()..).zip(&evaluation.matches) {
        let root = groups.root(index);
        match known.get(&root).and_then(|indices| indices.split_first()) {
            Some((&previous, merged)) => division.continued.push(Continued {
                current: current.clone(),
                previous,
                merged: merged.to_vec(),
            }),
            None => new.entry(root).or_default().push(current.clone()),
        }
    }
    division.new = new.into_values().collect();
    division
}

/// The index of another member for each match, or its own index for the root.
struct Groups(Vec<usize>);

impl Groups {
    fn root(&mut self, mut index: usize) -> usize {
        while self.0[index] != index {
            self.0[index] = self.0[self.0[index]];
            index = self.0[index];
        }
        index
    }

    /// The root is the lowest index of a group.
    fn join(&mut self, one: usize, other: usize) {
        let (one, other) = (self.root(one), self.root(other));
        self.0[one.max(other)] = one.min(other);
    }
}
