//! What fails with an asset, over the links that a source states.

use chainette::{LinkEnd, Topology};
use serde_json::json;

use crate::log;

const USES: &str = "uses";

/// Which assets need which.
pub struct Uses(Option<Topology>);

impl Uses {
    /// Each link is an asset and one that it uses.
    #[must_use]
    pub fn new(links: impl Iterator<Item = (i64, i64)>) -> Self {
        // A topology has neither a link to itself nor a kind without a link.
        let mut links = links.filter(|(from, to)| from != to).peekable();
        if links.peek().is_none() {
            return Self(None);
        }
        let topology = links
            .fold(Topology::builder(), |topology, (from, to)| {
                topology.link(from.to_string(), USES, to.to_string())
            })
            .dependent(USES, LinkEnd::From)
            .build();
        if let Err(errors) = &topology {
            log::error("no impact", json!({"error": errors.to_string()}));
        }
        Self(topology.ok())
    }

    /// The assets that need `failed`, directly or over others.
    #[must_use]
    pub fn affected(&self, failed: i64) -> Vec<i64> {
        let impact = self
            .0
            .as_ref()
            .map(|all| all.impact_of(&failed.to_string()));
        let impact = impact.flatten().unwrap_or_default();
        let names = impact.dependent().iter();
        let mut found: Vec<i64> = names.filter_map(|name| name.parse().ok()).collect();
        found.sort_unstable();
        found
    }
}

#[cfg(test)]
mod tests {
    use super::Uses;

    #[test]
    fn a_failure_goes_from_what_is_used_to_what_uses_it() {
        let uses = Uses::new([(2, 1), (3, 2), (1, 4), (5, 4), (3, 1), (4, 4)].into_iter());
        assert_eq!(uses.affected(1), [2, 3]);
        assert_eq!(uses.affected(4), [1, 2, 3, 5]);
        assert_eq!(uses.affected(9), [0; 0]);
        assert_eq!(Uses::new(std::iter::empty()).affected(1), [0; 0]);
    }

    #[test]
    #[ignore = "prints times"]
    fn many_links() {
        for count in [1000, 5000, 10_000] {
            // Three links each, and everything needs the first ones.
            let links = (1..count).flat_map(|one| [1, 2, 3].map(|part| (one, one * part / 4)));
            let start = std::time::Instant::now();
            let uses = Uses::new(links);
            let built = start.elapsed();
            let most: usize = (0..50).map(|one| uses.affected(one).len()).sum();
            println!(
                "{count}: built in {built:?}, {most} in {:?}",
                start.elapsed()
            );
        }
    }
}
