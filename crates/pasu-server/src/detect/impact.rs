//! What fails with an asset, over the links that a source states.

use chainette::{LinkEnd, Topology};
use serde_json::json;

use crate::log;

const USES: &str = "uses";

/// The assets that need `failed`, directly or over others. Each link is an
/// asset and one that it uses.
#[must_use]
pub fn affected(links: impl Iterator<Item = (i64, i64)>, failed: i64) -> Vec<i64> {
    // A topology has neither a link to itself nor a kind without a link.
    let mut links = links.filter(|(from, to)| from != to).peekable();
    if links.peek().is_none() {
        return Vec::new();
    }
    let topology = links
        .fold(Topology::builder(), |topology, (from, to)| {
            topology.link(from.to_string(), USES, to.to_string())
        })
        .dependent(USES, LinkEnd::From)
        .build();
    let topology = match topology {
        Ok(topology) => topology,
        Err(errors) => {
            log::error("no impact", json!({"error": errors.to_string()}));
            return Vec::new();
        }
    };
    let impact = topology.impact_of(&failed.to_string()).unwrap_or_default();
    let names = impact.dependent().iter();
    let mut found: Vec<i64> = names.filter_map(|name| name.parse().ok()).collect();
    found.sort_unstable();
    found
}

#[cfg(test)]
mod tests {
    use super::affected;

    #[test]
    fn a_failure_goes_from_what_is_used_to_what_uses_it() {
        let links = [(2, 1), (3, 2), (1, 4), (5, 4), (3, 1), (4, 4)];
        assert_eq!(affected(links.into_iter(), 1), [2, 3]);
        assert_eq!(affected(links.into_iter(), 4), [1, 2, 3, 5]);
        assert_eq!(affected(links.into_iter(), 9), [0; 0]);
        assert_eq!(affected(std::iter::empty(), 1), [0; 0]);
    }
}
