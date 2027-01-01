//! Where each asset is on the screen. No DOM.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use crate::api::{Asset, Link};
use crate::text::{middle, width};

/// The room of an asset with its icon and its name.
const TALL: f64 = 60.0;
const WIDEST: f64 = 120.0;
/// The room of an asset that is only a dot, at most.
const DOT: f64 = 16.0;
/// How much of the room of a team its dots can take.
const DOTS_SHARE: f64 = 0.6;
/// The name of a team, above its assets.
const TITLE: f64 = 34.0;
const MARGIN: f64 = 14.0;
/// The middle of an icon is above the middle of the icon with its name.
const LIFT: f64 = 10.0;
const RADIUS: f64 = 17.0;
/// More assets than this that no source knows are one pile.
const PILE_FROM: usize = 6;
/// The number of the pile. No asset has it.
pub const PILE: i64 = 0;
/// The pile takes as much room as this many assets.
const PILE_ROOM: f64 = 3.0;

#[derive(Clone, Copy, PartialEq, Debug)]
pub struct Size {
    pub width: f64,
    pub height: f64,
}

/// Where the name of an asset is.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Side {
    Below,
    Left,
    Right,
}

#[derive(Clone, Copy, PartialEq, Debug)]
pub struct Spot {
    pub x: f64,
    pub y: f64,
    /// With an icon and a name, or only a dot.
    pub big: bool,
    /// In the pile, which is shown instead.
    pub piled: bool,
    pub radius: f64,
    /// How wide its name can be before it is over another.
    pub room: f64,
    pub side: Side,
}

#[derive(Clone, PartialEq, Debug)]
pub struct Title {
    pub text: String,
    pub count: usize,
    pub x: f64,
    pub y: f64,
}

/// A group of which a column shows only a part.
#[derive(Clone, PartialEq, Debug)]
pub struct Cut {
    pub x: f64,
    pub y: f64,
    /// How many are not shown.
    pub count: usize,
    pub title: String,
    /// All assets of the group.
    pub of: Vec<i64>,
}

#[derive(Clone, Default, PartialEq, Debug)]
pub struct Map {
    pub spots: HashMap<i64, Spot>,
    pub titles: Vec<Title>,
    pub cut: Vec<Cut>,
}

/// What the places depend on. When nothing of it changes, nothing moves.
#[derive(Clone, PartialEq, Debug)]
pub struct Item {
    pub number: i64,
    team: String,
    /// The width of its name.
    wide: f64,
    /// Whether a person should look at it, and how many links it has.
    weight: (bool, usize),
}

pub fn items(assets: &[Asset], links: &[Link]) -> Vec<Item> {
    let mut degree: HashMap<i64, usize> = HashMap::new();
    for number in links.iter().flat_map(|link| [link.from, link.to]) {
        *degree.entry(number).or_default() += 1;
    }
    let item = |one: &Asset| Item {
        number: one.number,
        team: one.team.clone().unwrap_or_default(),
        wide: width(one.called()),
        weight: (
            !one.doubts.is_empty() || one.severity.is_some(),
            degree.get(&one.number).copied().unwrap_or(0),
        ),
    };
    assets.iter().map(item).collect()
}

/// The assets that are shown as one pile: many that only events know, next to
/// others that a source knows.
pub fn piled(assets: &[Asset]) -> HashSet<i64> {
    let unlisted = assets.iter().filter(|one| one.sources.is_empty());
    let pile: HashSet<i64> = unlisted.map(|one| one.number).collect();
    if pile.len() > PILE_FROM && pile.len() < assets.len() {
        pile
    } else {
        HashSet::new()
    }
}

/// The links between what is shown: those of the assets in the pile are its own.
pub fn folded(links: &[Link], piled: &HashSet<i64>) -> Vec<Link> {
    let end = |number: i64| {
        if piled.contains(&number) {
            PILE
        } else {
            number
        }
    };
    let mut seen = HashSet::new();
    let links = links.iter().map(|link| Link {
        from: end(link.from),
        to: end(link.to),
        observed: link.observed,
    });
    links
        .filter(|link| link.from != link.to)
        .filter(|link| seen.insert((link.from, link.to, link.observed)))
        .collect()
}

/// The name of an asset as it is shown under it.
pub fn label(name: &str) -> String {
    middle(name, WIDEST - 8.0)
}

#[derive(Clone, Copy, Debug, PartialEq)]
struct Area {
    x: f64,
    y: f64,
    width: f64,
    height: f64,
}

/// All assets, each team in a part of the picture of its own, and the pile.
pub fn all(items: &[Item], piled: &HashSet<i64>, size: Size) -> Map {
    let mut teams: BTreeMap<&str, Vec<&Item>> = BTreeMap::new();
    for one in items.iter().filter(|one| !piled.contains(&one.number)) {
        teams.entry(&one.team).or_default().push(one);
    }
    // Not by what is big: a team keeps its place when an asset gets attention.
    let mut teams: Vec<_> = teams.into_iter().collect();
    teams.sort_by_key(|(name, of)| (name.is_empty(), std::cmp::Reverse(of.len())));
    let weight = |count: f64| count.sqrt().max(1.0) * 4.0 + count;
    let mut weights: Vec<f64> = teams
        .iter()
        .map(|(_, of)| weight(of.len() as f64))
        .collect();
    if !piled.is_empty() {
        weights.push(weight(PILE_ROOM));
    }
    let whole = Area {
        x: 0.0,
        y: 0.0,
        width: size.width,
        height: size.height,
    };
    let mut map = Map::default();
    let areas = split(&weights, whole);
    for ((name, of), area) in teams.iter().zip(&areas) {
        let inner = Area {
            x: area.x + MARGIN,
            y: area.y + TITLE,
            width: (area.width - 2.0 * MARGIN).max(1.0),
            height: (area.height - TITLE - MARGIN / 2.0).max(1.0),
        };
        place(of, inner, &mut map.spots);
        map.titles.push(Title {
            text: (*name).to_owned(),
            count: of.len(),
            x: area.x + MARGIN + 6.0,
            y: area.y + 23.0,
        });
    }
    if let Some(area) = areas.last().filter(|_| !piled.is_empty()) {
        let spot = Spot {
            x: area.x + area.width / 2.0,
            y: area.y + (area.height + TITLE) / 2.0 - LIFT,
            big: true,
            piled: false,
            radius: RADIUS * 1.5,
            room: area.width,
            side: Side::Below,
        };
        map.spots.insert(PILE, spot);
        let piled = piled.iter().map(|one| {
            (
                *one,
                Spot {
                    piled: true,
                    ..spot
                },
            )
        });
        map.spots.extend(piled);
        // It can be longer than its area is wide.
        let text = "이벤트에만 나온 장비";
        let room = size.width - MARGIN - width(text);
        map.titles.push(Title {
            text: text.to_owned(),
            count: 0,
            x: (area.x + MARGIN + 6.0).min(room),
            y: area.y + 23.0,
        });
    }
    map
}

/// Parts of an area by weight, none much longer than wide.
fn split(weights: &[f64], whole: Area) -> Vec<Area> {
    let mut parts = Vec::with_capacity(weights.len());
    let mut rest = whole;
    let mut left: f64 = weights.iter().sum();
    let mut from = 0;
    while from < weights.len() {
        let across = rest.width >= rest.height;
        let (long, short) = match across {
            true => (rest.width, rest.height),
            false => (rest.height, rest.width),
        };
        // A row of parts along the short side. It grows while its parts get
        // more square.
        let worst = |to: usize| {
            let sum: f64 = weights[from..to].iter().sum();
            let deep = long * sum / left;
            let ratio = |weight: &f64| {
                let along = short * weight / sum;
                (along / deep).max(deep / along)
            };
            weights[from..to].iter().map(ratio).fold(0.0, f64::max)
        };
        let mut to = from + 1;
        while to < weights.len() && worst(to + 1) <= worst(to) {
            to += 1;
        }
        let sum: f64 = weights[from..to].iter().sum();
        let deep = long * sum / left;
        let mut at = 0.0;
        for weight in &weights[from..to] {
            let along = short * weight / sum;
            parts.push(match across {
                true => Area {
                    x: rest.x,
                    y: rest.y + at,
                    width: deep,
                    height: along,
                },
                false => Area {
                    x: rest.x + at,
                    y: rest.y,
                    width: along,
                    height: deep,
                },
            });
            at += along;
        }
        match across {
            true => (rest.x, rest.width) = (rest.x + deep, rest.width - deep),
            false => (rest.y, rest.height) = (rest.y + deep, rest.height - deep),
        }
        left -= sum;
        from = to;
    }
    parts
}

/// Puts the assets of a team into its area. Those that a person should look at
/// and those with many links have a name, as many as there is room for. The
/// others are dots below them.
fn place(of: &[&Item], area: Area, spots: &mut HashMap<i64, Spot>) {
    let mut of = of.to_vec();
    of.sort_by_key(|one| (std::cmp::Reverse(one.weight), one.number));
    let widest = of.iter().map(|one| one.wide + 14.0).fold(60.0, f64::max);
    let widest = widest.min(WIDEST);
    let across = ((area.width / widest) as usize).max(1);
    let dot = (area.width * area.height * DOTS_SHARE / of.len() as f64)
        .sqrt()
        .min(DOT);
    let dots_across = ((area.width / dot) as usize).max(1);
    let below = |rows: usize| {
        let dots = of.len().saturating_sub(rows * across);
        dots.div_ceil(dots_across) as f64 * dot
    };
    let most = (area.height / TALL) as usize;
    let fits = |rows: &usize| *rows as f64 * TALL + below(*rows) <= area.height;
    let rows = (0..=most).rev().find(fits).unwrap_or(0);
    let low = below(rows);
    let named = of.len().min(rows * across);
    let (named, dots) = of.split_at(named);

    let height = area.height - low;
    // As many in a row as makes the gaps alike in both directions.
    let even = (named.len() as f64 * area.width * TALL / (height.max(TALL) * widest)).sqrt();
    let least = named.len().div_ceil(rows.max(1)).max(1);
    let across = (even.round() as usize).clamp(least, across.max(least));
    let rows = named.len().div_ceil(across).max(1);
    let (step_x, step_y) = (area.width / across as f64, height / rows as f64);
    for (at, one) in named.iter().enumerate() {
        let row = at / across;
        let in_row = across.min(named.len() - row * across);
        let left = area.x + (area.width - step_x * in_row as f64) / 2.0;
        // Out of line, so that a link does not run through the others.
        let odd = |step: f64, room: f64| {
            let free = ((step - room) / 2.0).clamp(0.0, 14.0);
            free * if at % 2 == 0 { -1.0 } else { 1.0 }
        };
        let spot = Spot {
            x: left + step_x * ((at % across) as f64 + 0.5),
            y: area.y + step_y * (row as f64 + 0.5) + odd(step_y, TALL) - LIFT,
            big: true,
            piled: false,
            radius: RADIUS,
            room: step_x,
            side: Side::Below,
        };
        spots.insert(one.number, spot);
    }
    let from = if named.is_empty() {
        area.y
    } else {
        area.y + height
    };
    for (at, one) in dots.iter().enumerate() {
        let spot = Spot {
            x: area.x + dot * ((at % dots_across) as f64 + 0.5),
            y: from + dot * ((at / dots_across) as f64 + 0.5),
            big: false,
            piled: false,
            radius: (dot * 0.3).min(4.5),
            room: dot,
            side: Side::Below,
        };
        spots.insert(one.number, spot);
    }
}

/// The assets around the chosen one.
#[derive(Clone, Default, PartialEq, Debug)]
pub struct Around {
    /// Those that fail with it over others, and directly.
    pub further: Vec<i64>,
    pub direct: Vec<i64>,
    /// Those that were only seen to reach it.
    pub came: Vec<i64>,
    pub uses: Vec<i64>,
    /// Those that it was only seen to reach.
    pub reached: Vec<i64>,
}

impl Around {
    pub fn new(chosen: i64, affected: &[i64], links: &[Link]) -> Self {
        let mut around = Self::default();
        for link in links {
            let (list, other) = match (link.from == chosen, link.to == chosen, link.observed) {
                (true, false, false) => (&mut around.uses, link.to),
                (true, false, true) => (&mut around.reached, link.to),
                (false, true, false) => (&mut around.direct, link.from),
                (false, true, true) => (&mut around.came, link.from),
                _ => continue,
            };
            list.push(other);
        }
        let affected: BTreeSet<i64> = affected.iter().copied().collect();
        around.further = affected.iter().copied().collect();
        around.further.retain(|one| !around.direct.contains(one));
        // An asset has one place. What fails with the chosen one comes first.
        let Self {
            further,
            direct,
            came,
            uses,
            reached,
        } = &mut around;
        uses.retain(|one| !direct.contains(one) && !further.contains(one));
        came.retain(|one| !direct.contains(one) && !further.contains(one) && !uses.contains(one));
        reached.retain(|one| {
            let mut others = direct.iter().chain(&*further).chain(&*uses).chain(&*came);
            !others.any(|other| other == one)
        });
        around
    }
}

/// A title, and the assets below it.
type Group<'a> = (&'a str, &'a Vec<i64>);

const ROW: f64 = 38.0;
const ROW_MOST: f64 = 64.0;

/// The chosen asset with what needs it on its left and what it needs on its
/// right, as the links go.
pub fn around(chosen: i64, around: &Around, size: Size) -> Map {
    let mut map = Map::default();
    let left = !around.direct.is_empty() || !around.came.is_empty();
    let right = !around.uses.is_empty() || !around.reached.is_empty();
    // The shares of the width: further, direct, chosen, uses.
    let [further, direct, middle, uses] = match (around.further.is_empty(), left, right) {
        (false, ..) => [0.18, 0.42, 0.64, 0.82],
        (_, true, true) => [0.0, 0.27, 0.52, 0.75],
        (_, true, false) => [0.0, 0.38, 0.66, 0.0],
        (_, false, true) => [0.0, 0.0, 0.34, 0.62],
        _ => [0.0, 0.0, 0.5, 0.0],
    }
    .map(|share| share * size.width);
    let columns: [(f64, Side, &[Group]); 3] = [
        (
            further,
            Side::Left,
            &[("이어서 영향받는 자산", &around.further)],
        ),
        (
            direct,
            Side::Left,
            &[
                ("직접 영향받는 자산", &around.direct),
                ("접속한 자산", &around.came),
            ],
        ),
        (
            uses,
            Side::Right,
            &[
                ("사용하는 자산", &around.uses),
                ("접속한 대상", &around.reached),
            ],
        ),
    ];
    for (x, side, groups) in columns {
        column(&mut map, x, side, groups, size.height);
    }
    let spot = Spot {
        x: middle,
        y: size.height / 2.0,
        big: true,
        piled: false,
        radius: RADIUS * 1.4,
        room: WIDEST,
        side: Side::Below,
    };
    map.spots.insert(chosen, spot);
    map
}

fn column(map: &mut Map, x: f64, side: Side, groups: &[Group], height: f64) {
    let groups: Vec<_> = groups.iter().filter(|(_, of)| !of.is_empty()).collect();
    let total: usize = groups.iter().map(|(_, of)| of.len()).sum();
    if total == 0 {
        return;
    }
    let titles = groups.len() as f64 * (TITLE + 8.0);
    let room = height - titles - MARGIN;
    let fits = ((room / ROW) as usize).max(groups.len() * 2);
    // Rows of each group. One that is cut has a row for how many are left, which
    // are at least two: the row could have one itself.
    let shown: Vec<usize> = groups
        .iter()
        .map(|(_, of)| match (fits * of.len() / total).max(1) {
            shown if total <= fits || shown + 1 >= of.len() => of.len(),
            shown => shown,
        })
        .collect();
    let rows: usize = groups
        .iter()
        .zip(&shown)
        .map(|((_, of), shown)| shown + usize::from(*shown < of.len()))
        .sum();
    let step = (room / rows as f64).clamp(ROW * 0.7, ROW_MOST);
    let mut y = (height - titles - step * rows as f64) / 2.0;
    for ((text, of), shown) in groups.into_iter().zip(shown) {
        map.titles.push(Title {
            text: (*text).to_owned(),
            count: of.len(),
            x,
            y: y + 22.0,
        });
        y += TITLE;
        for number in of.iter().take(shown) {
            let spot = Spot {
                x,
                y: y + step / 2.0,
                big: true,
                piled: false,
                radius: RADIUS * 0.8,
                room: WIDEST,
                side,
            };
            map.spots.insert(*number, spot);
            y += step;
        }
        if shown < of.len() {
            map.cut.push(Cut {
                x,
                y: y + step / 2.0 + 4.0,
                count: of.len() - shown,
                title: (*text).to_owned(),
                of: (*of).clone(),
            });
            y += step;
        }
        y += 8.0;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SIZE: Size = Size {
        width: 1100.0,
        height: 460.0,
    };

    fn asset(number: i64, team: &str, doubt: bool) -> Asset {
        let team = if team.is_empty() {
            "null".into()
        } else {
            format!("\"{team}\"")
        };
        let doubts = if doubt { "[\"names_differ\"]" } else { "[]" };
        serde_json::from_str(&format!(
            r#"{{"number":{number},"kind":"host","name":"server-{number:04}","team":{team},"sources":[],
            "doubts":{doubts},"seen_at":0,"incidents":[],"severity":null}}"#
        ))
        .unwrap()
    }

    fn link(from: i64, to: i64, observed: bool) -> Link {
        Link { from, to, observed }
    }

    /// Whether two assets with names are over each other.
    fn crowded(map: &Map) -> usize {
        let named: Vec<_> = map.spots.values().filter(|spot| spot.big).collect();
        let over = |a: &Spot, b: &Spot| (a.x - b.x).abs() < 101.0 && (a.y - b.y).abs() < TALL - 1.0;
        let pairs = named.iter().enumerate();
        pairs
            .map(|(at, a)| named[at + 1..].iter().filter(|b| over(a, b)).count())
            .sum()
    }

    #[test]
    fn few_assets_all_have_a_name_and_do_not_overlap() {
        let teams = ["a", "b", "c", "d", ""];
        let assets: Vec<_> = (0..30)
            .map(|at| asset(at, teams[at as usize % 5], false))
            .collect();
        let links: Vec<_> = (5..30).map(|at| link(at, at % 5, false)).collect();
        let items = items(&assets, &links);
        let map = all(&items, &HashSet::new(), SIZE);
        assert!(map.spots.values().all(|spot| spot.big));
        assert_eq!(map.spots.len(), 30);
        assert_eq!(map.titles.len(), 5);
        assert_eq!(crowded(&map), 0);
        for spot in map.spots.values() {
            assert!((0.0..SIZE.width).contains(&spot.x) && (0.0..SIZE.height).contains(&spot.y));
        }
    }

    #[test]
    fn among_many_those_to_look_at_and_the_most_used_have_a_name() {
        let assets: Vec<_> = (0..2000)
            .map(|at| asset(at, ["a", "b", ""][at as usize % 3], at == 1234))
            .collect();
        let links: Vec<_> = (1..2000).map(|at| link(at, 7, false)).collect();
        let items = items(&assets, &links);
        let map = all(&items, &HashSet::new(), SIZE);
        let big = |number: i64| map.spots[&number].big;
        assert!(big(1234) && big(7) && !big(1999));
        assert!(map.spots.values().filter(|one| one.big).count() < 40);
        assert_eq!(map.spots.len(), 2000);
        assert_eq!(crowded(&map), 0);
        for spot in map.spots.values() {
            assert!((0.0..SIZE.width).contains(&spot.x) && (0.0..SIZE.height).contains(&spot.y));
        }
    }

    #[test]
    fn many_that_only_events_know_are_one_pile() {
        let listed = |number, team| Asset {
            sources: vec!["list".to_owned()],
            ..asset(number, team, false)
        };
        let mut assets: Vec<_> = (1..=30).map(|at| listed(at, "a")).collect();
        assets.extend((31..=36).map(|at| asset(at, "", true)));
        assert!(piled(&assets).is_empty());
        assets.extend((37..=150).map(|at| asset(at, "", true)));
        let pile = piled(&assets);
        assert_eq!(pile.len(), 120);
        // Without a source there is nothing that they are missing from.
        assert!(piled(&assets[30..]).is_empty());

        let links = [
            link(1, 40, true),
            link(1, 41, true),
            link(40, 41, true),
            link(2, 1, false),
        ];
        let links = folded(&links, &pile);
        assert_eq!(links, [link(1, PILE, true), link(2, 1, false)]);

        let map = all(&items(&assets, &links), &pile, SIZE);
        assert_eq!(map.titles.len(), 2);
        assert_eq!(map.spots.len(), 151);
        assert!(map.spots.values().all(|spot| spot.big));
        // It does not take the room of the others.
        assert!(map.spots[&PILE].x > SIZE.width * 0.6);
        // From there each goes to its place when it is opened.
        let (one, whole) = (map.spots[&40], map.spots[&PILE]);
        assert!(one.piled && !whole.piled && (one.x, one.y) == (whole.x, whole.y));
    }

    #[test]
    fn teams_share_the_whole_picture() {
        let whole = Area {
            x: 0.0,
            y: 0.0,
            width: 900.0,
            height: 400.0,
        };
        let parts = split(&[9.0, 5.0, 4.0, 2.0, 1.0, 1.0], whole);
        let sum: f64 = parts.iter().map(|one| one.width * one.height).sum();
        assert!((sum - 360_000.0).abs() < 1.0);
        for one in &parts {
            assert!(
                one.width / one.height < 5.0 && one.height / one.width < 5.0,
                "{one:?}"
            );
        }
    }

    #[test]
    fn each_asset_around_the_chosen_one_has_one_place() {
        let links = [
            link(2, 1, false),
            link(3, 2, false),
            link(1, 4, false),
            link(5, 1, true),
            link(1, 6, true),
            // Uses each other.
            link(1, 2, false),
        ];
        let found = Around::new(1, &[2, 3], &links);
        assert_eq!(found.further, [3]);
        assert_eq!(found.direct, [2]);
        assert_eq!(found.uses, [4]);
        assert_eq!(
            (found.came.clone(), found.reached.clone()),
            (vec![5], vec![6])
        );
        let map = around(1, &found, SIZE);
        assert_eq!(map.spots.len(), 6);
        assert!(map.spots[&3].x < map.spots[&2].x && map.spots[&2].x < map.spots[&1].x);
        assert!(map.spots[&1].x < map.spots[&4].x);
    }

    #[test]
    fn a_long_column_says_how_many_are_left() {
        let direct: Vec<i64> = (2..100).collect();
        let found = Around {
            direct,
            came: vec![200],
            ..Around::default()
        };
        let map = around(1, &found, SIZE);
        let left: usize = map.cut.iter().map(|one| one.count).sum();
        assert_eq!(map.spots.len() - 1 + left, 99);
        assert_eq!(map.cut.len(), 1);
        assert_eq!((map.cut[0].of.len(), map.cut[0].count > 1), (98, true));
        for spot in map.spots.values() {
            assert!((0.0..SIZE.height).contains(&spot.y), "{spot:?}");
        }
    }
}
