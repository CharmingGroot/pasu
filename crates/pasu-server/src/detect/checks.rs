//! Checks of the assets, see `checks.yaml`.

use chainette::{Correlator, Event, RuleSet, Timestamp, Topology};

const RULES: &str = include_str!("checks.yaml");

/// Something about an asset, at the time of the check. The last field is the
/// source or the name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fact<'a> {
    /// The source should know the asset.
    Expected(i64, &'a str),
    /// The source describes the asset.
    Listed(i64, &'a str),
    /// A source calls the asset so.
    Named(i64, &'a str),
}

/// What was found, with the places of the facts that it rests on.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Oddity {
    Missing(usize),
    NamesDiffer(Vec<usize>),
    SameName(Vec<usize>),
}

pub fn check(facts: &[Fact<'_>]) -> Result<Vec<Oddity>, String> {
    let rules = RuleSet::from_yaml(RULES).map_err(|error| error.to_string())?;
    let correlator =
        Correlator::new(rules, Topology::default()).map_err(|error| error.to_string())?;
    let events = facts.iter().enumerate().map(|(place, fact)| {
        let (kind, asset, name, text) = match fact {
            Fact::Expected(asset, source) => ("asset_expected", asset, "source", source),
            Fact::Listed(asset, source) => ("asset_listed", asset, "source", source),
            Fact::Named(asset, name) => ("asset_name", asset, "name", name),
        };
        let at = Timestamp::from_millis(0);
        Event::new(place.to_string(), kind, asset.to_string(), at).with_value(name, *text)
    });
    // Later than all events, so that what is missing is decided.
    let report = correlator
        .run(events.collect::<Vec<_>>(), Timestamp::from_millis(1))
        .map_err(|error| error.to_string())?;
    if let Some(skipped) = report.skipped().first() {
        return Err(skipped.to_string());
    }
    let found = report.created().iter().filter_map(|found| {
        let ids = found.events().values().flatten();
        let mut places: Vec<usize> = ids.filter_map(|id| id.parse().ok()).collect();
        places.sort_unstable();
        match found.event().kind() {
            "missing" => places.first().map(|place| Oddity::Missing(*place)),
            "names_differ" => Some(Oddity::NamesDiffer(places)),
            "same_name" => Some(Oddity::SameName(places)),
            _ => None,
        }
    });
    Ok(found.collect())
}

#[cfg(test)]
mod tests {
    use super::{check, Fact, Oddity};

    #[test]
    fn the_rules_find_what_they_are_for() {
        let facts = [
            Fact::Expected(1, "list"),
            Fact::Listed(1, "list"),
            Fact::Named(1, "a"),
            Fact::Named(1, "b"),
            Fact::Expected(2, "list"),
            Fact::Listed(2, "other"),
            Fact::Named(2, "a"),
            Fact::Named(3, "c"),
            Fact::Named(3, "c"),
        ];
        let mut found = check(&facts).unwrap();
        found.sort_by_key(|one| format!("{one:?}"));
        let expected = [
            Oddity::Missing(4),
            Oddity::NamesDiffer(vec![2, 3]),
            Oddity::SameName(vec![2, 6]),
        ];
        assert_eq!(found, expected);
        assert_eq!(check(&[]), Ok(Vec::new()));
    }

    #[test]
    #[ignore = "prints times"]
    fn many_assets() {
        for count in [1000, 5000, 10_000] {
            let names: Vec<_> = (0..count).map(|one| format!("host:h{one}")).collect();
            let mut facts = Vec::new();
            for (asset, name) in (0..count).zip(&names) {
                for source in ["one", "two"] {
                    facts.push(Fact::Expected(asset, source));
                    if asset % 10 > 0 {
                        facts.push(Fact::Listed(asset, source));
                    }
                    facts.push(Fact::Named(asset, name));
                }
            }
            let start = std::time::Instant::now();
            let found = check(&facts).map(|found| found.len());
            println!("{count}: {found:?} in {:?}", start.elapsed());
        }
    }
}
