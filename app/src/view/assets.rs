//! All assets as one picture, and one of them with what it needs and what
//! needs it.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use leptos::ev;
use leptos::prelude::*;

use super::events::Severity;
use super::parts::{Icon, Live};
use super::search::{Choice, Field, Nothing, Search, Sign};
use super::{incidents, OpenGroup, Shared};
use crate::api::{
    self, Asset, AssetKind, AssetRecord, AssetStory, Doubt, Group, Inventory, Link, Period,
    Resource, State, Watched,
};
use crate::groups::{self, Entry};
use crate::map::{self, Around, Map, Side, Size, PILE};
use crate::names::{self, KINDS};
use crate::text::{left, middle, number, time, width};

const UNLISTED: &str = "이벤트에만 나온 장비";
/// Rows that a list on the left has at first, and that one more press adds.
const STEP: usize = 50;
/// Rows of a list at the bottom.
const FEW: usize = 5;
/// With no more neighbors than this, all of them show their name.
const NAMED: usize = 14;
/// Incidents of the open asset that are shown there.
const NEWEST: usize = 3;
/// The widest name next to an asset.
const LONG: f64 = 150.0;
const CLOSEST: f64 = 10.0;

/// What is pointed out among all assets.
#[derive(Clone, PartialEq, Eq, Debug)]
enum Only {
    Doubt(Doubt),
    Source(String),
    Kind(AssetKind),
    Incidents,
    /// Only events know it.
    Unlisted,
}

impl Only {
    fn has(&self, asset: &Asset) -> bool {
        match self {
            Self::Doubt(doubt) => asset.doubts.contains(doubt),
            Self::Source(source) => asset.sources.contains(source),
            Self::Kind(kind) => asset.kind == *kind,
            Self::Incidents => !asset.incidents.is_empty(),
            Self::Unlisted => asset.sources.is_empty(),
        }
    }
}

/// How close the picture is, and where it was moved to.
#[derive(Clone, Copy, PartialEq)]
struct Zoom {
    scale: f64,
    x: f64,
    y: f64,
}

const WHOLE: Zoom = Zoom {
    scale: 1.0,
    x: 0.0,
    y: 0.0,
};

#[derive(Clone, Copy)]
struct Screen {
    all: RwSignal<Inventory>,
    /// The assets by number, with the open one.
    known: Memo<HashMap<i64, Asset>>,
    story: RwSignal<Option<AssetStory>>,
    only: RwSignal<Option<Only>>,
    /// What is searched for, by number. `None` without a search.
    found: Memo<Option<HashMap<i64, Asset>>>,
    /// The assets that are one pile among all.
    piled: Memo<HashSet<i64>>,
    /// The asset under the pointer.
    over: RwSignal<Option<i64>>,
    /// Shows what would fail with the open asset.
    failed: RwSignal<bool>,
    /// A group around the open asset that has no room in the picture: its name
    /// and its assets.
    group: RwSignal<Option<(String, Vec<i64>)>>,
}

impl Screen {
    fn asset(self, number: i64) -> Option<Asset> {
        self.known.with(|known| known.get(&number).cloned())
    }

    /// Whether the asset is in the pile of those that only events know.
    fn in_pile(self, asset: &Asset) -> bool {
        self.piled.with(|piled| piled.contains(&asset.number))
    }

    /// Whether the asset is in what was searched for and chosen.
    fn wanted(self, asset: &Asset) -> bool {
        let chosen = |only: &Only| {
            only.has(asset) && !(matches!(only, Only::Doubt(_)) && self.in_pile(asset))
        };
        self.only.with(|only| only.as_ref().is_none_or(chosen))
            && self.found.with(|found| {
                let found = found.as_ref();
                found.is_none_or(|found| found.contains_key(&asset.number))
            })
    }

    /// What is pointed at among all assets. The pile stays so when it is pressed.
    fn pointed(self) -> Option<i64> {
        let pressed = || self.only.with(|only| *only == Some(Only::Unlisted));
        match self.over.get() {
            Some(one) if self.piled.with(|piled| piled.contains(&one)) => Some(PILE),
            None if pressed() && self.piled.with(|piled| !piled.is_empty()) => Some(PILE),
            over => over,
        }
    }

    fn press(self, only: Only) {
        self.only
            .update(|now| *now = (now.as_ref() != Some(&only)).then_some(only));
    }

    fn pressed(self, only: &Only) -> String {
        self.only.with(|now| now.as_ref() == Some(only)).to_string()
    }
}

fn doubt(shared: Shared, doubt: &Doubt) -> String {
    match doubt {
        Doubt::Missing(source) => format!("{}에 없음", shared.connector(source).0),
        Doubt::NamesDiffer => "이름이 다름".to_owned(),
        Doubt::SameName => "이름이 같음".to_owned(),
    }
}

fn doubt_id(doubt: &Doubt) -> String {
    match doubt {
        Doubt::Missing(source) => format!("missing:{source}"),
        Doubt::NamesDiffer => "names_differ".to_owned(),
        Doubt::SameName => "same_name".to_owned(),
    }
}

/// The worst first, then what a person should look at.
fn worst(asset: &Asset) -> (std::cmp::Reverse<usize>, bool, String) {
    let level = asset
        .severity
        .as_deref()
        .map(|id| names::severity(id).1 + 1);
    (
        std::cmp::Reverse(level.unwrap_or(0)),
        asset.doubts.is_empty(),
        asset.name.clone(),
    )
}

#[component]
pub fn Assets() -> impl IntoView {
    let shared = expect_context::<Shared>();
    let all = RwSignal::new(Inventory::default());
    let story = RwSignal::new(None::<AssetStory>);
    let answered = RwSignal::new(false);
    let sought = shared.in_assets;
    // Those that have the words.
    let named = RwSignal::new(None::<Vec<Asset>>);
    let found = Memo::new(move |_| {
        if !sought.any() {
            return None;
        }
        let mut found = named
            .get()
            .unwrap_or_else(|| all.with(|all| all.assets.clone()));
        found.retain(|one| {
            let doubts: Vec<_> = one.doubts.iter().map(doubt_id).collect();
            sought.has("team", [one.team.as_deref().unwrap_or("")].into_iter())
                && sought.has("doubt", doubts.iter().map(String::as_str))
                && sought.has("severity", one.severity.as_deref().into_iter())
        });
        Some(found.into_iter().map(|one| (one.number, one)).collect())
    });
    let screen = Screen {
        all,
        known: Memo::new(move |_| {
            let mut known: HashMap<i64, Asset> = all.with(|all| {
                let pairs = all.assets.iter().map(|one| (one.number, one.clone()));
                pairs.collect()
            });
            // The list has only those that matter most.
            story.with(|story| {
                if let Some(one) = story.as_ref().map(|story| &story.asset) {
                    known.entry(one.number).or_insert_with(|| one.clone());
                }
            });
            known
        }),
        story,
        only: RwSignal::new(None),
        found,
        piled: Memo::new(move |_| all.with(|all| map::piled(&all.assets))),
        over: RwSignal::new(None),
        failed: RwSignal::new(false),
        group: RwSignal::new(None),
    };
    api::poll(
        || Some(Resource::Assets { q: None }),
        move |now: Inventory| {
            answered.set(true);
            if all.with_untracked(|before| *before != now) {
                all.set(now);
            }
        },
    );
    api::poll(
        move || {
            Some(Resource::Assets {
                q: Some(sought.words()?),
            })
        },
        move |now: Inventory| named.set(Some(now.assets)),
    );
    api::poll(
        move || {
            Some(Resource::Asset {
                number: shared.asset.get()?,
            })
        },
        move |now: AssetStory| story.set(Some(now)),
    );
    Effect::new(move |_| {
        if sought.words().is_none() {
            named.set(None);
        }
    });
    Effect::new(move |_| {
        let open = shared.asset.get();
        screen.failed.set(false);
        screen.group.set(None);
        screen.over.set(None);
        if story.with_untracked(|story| story.as_ref().map(|one| one.asset.number)) != open {
            story.set(None);
        }
    });
    let escaped = window_event_listener(ev::keydown, move |event| {
        // This runs before the filter closes itself.
        if event.key() != "Escape" || shared.filtering.get_untracked() {
            return;
        }
        if screen.failed.get_untracked() {
            screen.failed.set(false);
        } else if screen.group.with_untracked(Option::is_some) {
            screen.group.set(None);
        } else if shared.asset.get_untracked().is_some() {
            shared.asset.set(None);
        } else {
            screen.only.set(None);
        }
    });
    on_cleanup(move || escaped.remove());
    let open = Memo::new(move |_| shared.asset.get().and_then(|number| screen.asset(number)));
    let fields = Memo::new(move |_| {
        let (teams, doubts) = all.with(|all| {
            let teams = all.assets.iter().map(|one| one.team.clone());
            let doubts = all.assets.iter().flat_map(|one| one.doubts.clone());
            (
                teams.collect::<BTreeSet<_>>(),
                doubts.collect::<BTreeSet<_>>(),
            )
        });
        let plain = |id: String, name: String| Choice {
            id,
            name,
            sign: Sign::None,
        };
        let team = |team: Option<String>| match team {
            Some(team) => plain(team.clone(), team),
            None => plain(String::new(), "담당 없음".to_owned()),
        };
        vec![
            Field {
                id: "team",
                name: "담당",
                choices: teams.into_iter().map(team).collect(),
            },
            Field {
                id: "doubt",
                name: "점검 결과",
                choices: doubts
                    .iter()
                    .map(|one| plain(doubt_id(one), doubt(shared, one)))
                    .collect(),
            },
            Field::severity("인시던트 심각도"),
        ]
    });
    let empty = move || answered.get() && all.with(|all| all.assets.is_empty());
    view! {
        <main class="page" id="assets">
            <header>
                {move || match open.get() {
                    None => view! { <h1>"자산"</h1> }.into_any(),
                    Some(one) => view! {
                        <button class="bk" aria-label="전체로" on:click=move |_| shared.asset.set(None)><Icon path=names::BACK/></button>
                        <Icon path=names::kind(one.kind).1/>
                        <h1>{one.name.clone()}</h1>
                        {one.team.clone().map(|team| view! { <span class="u">{team}</span> })}
                    }.into_any(),
                }}
                <Search sought fields/><Live/>
            </header>
            <aside><Listed screen/></aside>
            <section>
                {move || match shared.asset.get() {
                    None => view! { <Checks screen/> }.into_any(),
                    Some(_) => view! { <Failure screen/> }.into_any(),
                }}
                <div class="map">
                    <Picture screen/>
                    <Show when=empty><p class="no">"자산 없음"</p></Show>
                </div>
                {move || match shared.asset.get() {
                    None => view! { <Overall screen/> }.into_any(),
                    Some(_) => view! { <One screen/> }.into_any(),
                }}
            </section>
        </main>
    }
}

/// One asset in the list on the left.
#[component]
fn Row(
    asset: Asset,
    screen: Screen,
    /// Whether the list says why its assets are in it.
    plain: bool,
) -> impl IntoView {
    let shared = expect_context::<Shared>();
    let at = asset.number;
    let name = asset.called().to_owned();
    let look = asset.doubts.first().map(|one| doubt(shared, one));
    let note = (!plain).then(|| look.or(asset.team).unwrap_or_default());
    let level = asset.severity.as_deref().map(|id| names::severity(id).1);
    view! {
        <button class="fa as" aria-pressed=move || (shared.asset.get() == Some(at)).to_string()
            on:mouseenter=move |_| screen.over.set(Some(at))
            on:mouseleave=move |_| screen.over.set(None)
            on:click=move |_| shared.asset.update(|open| *open = (*open != Some(at)).then_some(at))>
            <Icon path=names::kind(asset.kind).1/>
            <span>{name}{note.map(|note| view! { <small>{note}</small> })}</span>
            {level.map(|level| view! { <span class=format!("sv v{level}")><i></i></span> })}
        </button>
    }
}

/// Assets, the worst first.
#[component]
fn Rows(
    #[prop(into)] assets: Signal<Vec<Asset>>,
    screen: Screen,
    #[prop(optional)] plain: bool,
) -> impl IntoView {
    let limit = RwSignal::new(STEP);
    move || {
        let mut assets = assets.get();
        assets.sort_by_cached_key(worst);
        let more = assets.len() > limit.get();
        assets.truncate(limit.get());
        let rows = assets.into_iter();
        view! {
            {rows.map(|asset| view! { <Row asset screen plain/> }).collect_view()}
            {more.then(|| view! { <button class="b more" on:click=move |_| limit.update(|limit| *limit += STEP)>"더 보기"</button> })}
        }
    }
}

#[component]
fn Listed(screen: Screen) -> impl IntoView {
    let shared = expect_context::<Shared>();
    let all = move |wanted: &dyn Fn(&Asset) -> bool| {
        let assets = |all: &Inventory| {
            all.assets
                .iter()
                .filter(|one| wanted(one))
                .cloned()
                .collect()
        };
        screen.all.with(assets)
    };
    let look = Memo::new(move |_| -> Vec<Asset> {
        all(&|one| !one.doubts.is_empty() && !screen.in_pile(one))
    });
    let unlisted = Memo::new(move |_| -> Vec<Asset> { all(&|one| screen.in_pile(one)) });
    // A name that shows its assets when it is pressed.
    let group = move |only: Only,
                      name: &'static str,
                      icon: &'static str,
                      assets: Memo<Vec<Asset>>| {
        let (pressed, press, open) = (only.clone(), only.clone(), only.clone());
        let plain = only == Only::Unlisted;
        let open = Memo::new(move |_| screen.only.with(|only| only.as_ref() == Some(&open)));
        view! {
            <button class="fa" aria-expanded=move || screen.pressed(&only)
                aria-pressed=move || (shared.asset.get().is_none() && screen.pressed(&pressed) == "true").to_string()
                on:click=move |_| { screen.press(press.clone()); shared.asset.set(None); }>
                <Icon path=icon/><span>{name}</span><small>{move || number(assets.with(Vec::len) as i64)}</small>
            </button>
            {move || open.get().then(|| view! { <div class="in"><Rows assets screen plain/></div> })}
        }
    };
    let kind = move |(kind, name, icon): (AssetKind, &'static str, &'static str)| {
        let assets = Memo::new(move |_| -> Vec<Asset> { all(&|one| one.kind == kind) });
        group(Only::Kind(kind), name, icon, assets)
    };
    let found = Memo::new(move |_| -> Vec<Asset> {
        let found = screen.found.get().unwrap_or_default();
        found.into_values().collect()
    });
    let searched = Memo::new(move |_| screen.found.with(Option::is_some));
    let grouped = Memo::new(move |_| screen.group.with(Option::is_some));
    let members = Memo::new(move |_| -> Vec<Asset> {
        let numbers = screen.group.get().unwrap_or_default().1;
        numbers
            .into_iter()
            .filter_map(|one| screen.asset(one))
            .collect()
    });
    view! {
        {move || if grouped.get() {
            view! {
                <h3>{move || screen.group.with(|group| group.as_ref().map(|one| one.0.clone()))}
                    <small>{move || number(members.with(Vec::len) as i64)}</small>
                    <button class="to" on:click=move |_| screen.group.set(None)>"닫기"</button></h3>
                <Rows assets=members screen/>
            }.into_any()
        } else if searched.get() {
            view! {
                <h3>"검색 결과 "{move || number(found.with(Vec::len) as i64)}</h3>
                <Show when=move || found.with(Vec::is_empty)>
                    <Nothing narrowed=Signal::stored(true) clear=move || shared.in_assets.clear()/>
                </Show>
                <Rows assets=found screen/>
            }.into_any()
        } else {
            view! {
                <Show when=move || look.with(|look| !look.is_empty())>
                    <h3>"확인이 필요한 자산 "{move || number(look.with(Vec::len) as i64)}</h3>
                    <Rows assets=look screen/>
                </Show>
                <h3>"종류"</h3>
                {KINDS.into_iter().map(kind).collect_view()}
                <Show when=move || unlisted.with(|unlisted| !unlisted.is_empty())>
                    {group(Only::Unlisted, UNLISTED, names::LIST, unlisted)}
                </Show>
            }.into_any()
        }}
    }
}

/// What was found when the sources were compared. Each points out its assets.
#[component]
fn Checks(screen: Screen) -> impl IntoView {
    let shared = expect_context::<Shared>();
    let checks = Memo::new(move |_| {
        screen.all.with(|all| {
            let mut counts: BTreeMap<Doubt, usize> = BTreeMap::new();
            // Of those in the pile, each source would say that it has none.
            let (pile, others): (Vec<_>, Vec<_>) =
                all.assets.iter().partition(|one| screen.in_pile(one));
            for one in others.iter().flat_map(|asset| &asset.doubts) {
                *counts.entry(one.clone()).or_default() += 1;
            }
            let incidents = all.assets.iter().filter(|one| !one.incidents.is_empty());
            let mut checks: Vec<_> = counts
                .into_iter()
                .map(|(doubt, count)| (Only::Doubt(doubt), count))
                .collect();
            checks.push((Only::Unlisted, pile.len()));
            checks.push((Only::Incidents, incidents.count()));
            checks.retain(|(_, count)| *count > 0);
            checks
        })
    });
    let one = move |(only, count): (Only, usize)| {
        let name = match &only {
            Only::Doubt(one) => doubt(shared, one),
            Only::Unlisted => UNLISTED.to_owned(),
            _ => "인시던트가 있는 자산".to_owned(),
        };
        let press = only.clone();
        view! {
            <button aria-pressed=move || screen.pressed(&only)
                on:click=move |_| screen.press(press.clone())><b>{number(count as i64)}</b><span>{name}</span></button>
        }
    };
    view! {
        <div class="ck">
            <button aria-pressed=move || screen.only.with(Option::is_none).to_string()
                on:click=move |_| screen.only.set(None)>
                <b>{move || number(screen.all.with(|all| all.total) as i64)}</b>"전체"
            </button>
            {move || checks.get().into_iter().map(one).collect_view()}
            {move || screen.all.with(|all| all.incomplete.is_some()).then(|| view! { <span class="bad">"점검하지 못함"</span> })}
        </div>
    }
}

/// Supposes that the open asset fails.
#[component]
fn Failure(screen: Screen) -> impl IntoView {
    let around = Memo::new(move |_| around(screen));
    let hit = move || around.with(|one| (one.direct.len(), one.further.len()));
    view! {
        <div class="ck">
            {move || match hit() {
                (0, 0) => view! { <span class="u">"영향받는 자산 없음"</span> }.into_any(),
                (direct, further) => view! {
                    <button class="b" aria-pressed=move || screen.failed.get().to_string()
                        on:click=move |_| screen.failed.update(|on| *on = !*on)>"멈췄다고 가정하기"</button>
                    <Show when=move || screen.failed.get()>
                        <span class="hit"><b>{direct + further}</b>"직접 "{direct}", 이어서 "{further}</span>
                    </Show>
                }.into_any(),
            }}
        </div>
    }
}

fn around(screen: Screen) -> Around {
    screen.story.with(|story| {
        story.as_ref().map_or(Around::default(), |story| {
            screen
                .all
                .with(|all| Around::new(story.asset.number, &story.affected, &all.links))
        })
    })
}

/// The lines between assets. The ends stay outside of the assets.
fn line(from: (f64, f64, f64), to: (f64, f64, f64), across: bool) -> String {
    let (x, y) = (to.0 - from.0, to.1 - from.1);
    let long = x.hypot(y);
    if long < from.2 + to.2 + 6.0 {
        return String::new();
    }
    if across {
        let (a, b) = (from.0 + from.2 + 3.0, to.0 - to.2 - 5.0);
        let mid = f64::midpoint(a, b);
        return format!(
            "M{a:.1} {:.1}C{mid:.1} {:.1} {mid:.1} {:.1} {b:.1} {:.1}",
            from.1, from.1, to.1, to.1
        );
    }
    let bend = (long * 0.1).min(26.0) / long;
    let mid = (
        f64::midpoint(from.0, to.0) - y * bend,
        f64::midpoint(from.1, to.1) + x * bend,
    );
    let (a, b) = ((from.2 + 3.0) / long, (to.2 + 5.0) / long);
    format!(
        "M{:.1} {:.1}Q{:.1} {:.1} {:.1} {:.1}",
        from.0 + x * a,
        from.1 + y * a,
        mid.0,
        mid.1,
        to.0 - x * b,
        to.1 - y * b
    )
}

#[component]
fn Picture(screen: Screen) -> impl IntoView {
    let shared = expect_context::<Shared>();
    let node = NodeRef::<leptos::svg::Svg>::new();
    let size = RwSignal::new(None::<Size>);
    let measure = move || {
        if let Some(node) = node.try_get_untracked().flatten() {
            let area = node.get_bounding_client_rect();
            let new = Size {
                width: area.width().max(300.0),
                height: area.height().max(160.0),
            };
            if size.get_untracked() != Some(new) {
                size.set(Some(new));
            }
        }
    };
    let resized = window_event_listener(ev::resize, move |_| measure());
    on_cleanup(move || resized.remove());
    Effect::new(move |_| {
        node.track();
        request_animation_frame(measure);
    });

    let items = Memo::new(move |_| screen.all.with(|all| map::items(&all.assets, &all.links)));
    let whole = Memo::new(move |_| {
        let size = size.get()?;
        Some(items.with(|items| screen.piled.with(|piled| map::all(items, piled, size))))
    });
    let near = Memo::new(move |_| around(screen));
    // Until the answer comes, the picture stays as it is.
    let one = Memo::new(move |_| {
        let number = shared.asset.get()?;
        let known = screen
            .story
            .with(|story| story.as_ref().map(|one| one.asset.number));
        let size = size.get().filter(|_| known == Some(number))?;
        Some((number, near.with(|near| map::around(number, near, size))))
    });
    let zoom = RwSignal::new(WHOLE);
    // The assets go to their new places, but follow the wheel at once.
    let go = RwSignal::new(false);
    let first = StoredValue::new(true);
    Effect::new(move |_| {
        one.track();
        if whole.with(Option::is_some) {
            go.set(!first.get_value());
            first.set_value(false);
        }
    });
    let place = Memo::new(move |_| {
        let mut places: HashMap<i64, map::Spot> = whole
            .with(|whole| whole.as_ref().map(|whole| whole.spots.clone()))
            .unwrap_or_default();
        if let Some((_, one)) = one.get() {
            places.extend(one.spots);
            return places;
        }
        let (Zoom { scale, x, y }, Some(size)) = (zoom.get(), size.get()) else {
            return places;
        };
        let middle = (size.width / 2.0, size.height / 2.0);
        for spot in places.values_mut() {
            spot.x = (spot.x - middle.0) * scale + middle.0 + x;
            spot.y = (spot.y - middle.1) * scale + middle.1 + y;
            spot.room *= scale;
            if !spot.big {
                spot.radius = (spot.radius * scale).min(7.0);
            }
        }
        places
    });
    let links = Memo::new(move |_| screen.all.with(|all| all.links.clone()));
    let folded = Memo::new(move |_| {
        links.with(|links| screen.piled.with(|piled| map::folded(links, piled)))
    });
    // The asset under the pointer and those it is linked to.
    let beside = Memo::new(move |_| {
        let over = screen.pointed().filter(|_| one.with(Option::is_none))?;
        let mut beside = HashSet::from([over]);
        folded.with(|links| {
            for link in links {
                if link.from == over {
                    beside.insert(link.to);
                } else if link.to == over {
                    beside.insert(link.from);
                }
            }
        });
        Some(beside)
    });
    let ends = move |link: &Link, across: bool| {
        place.with(|places| {
            let (from, to) = (places.get(&link.from)?, places.get(&link.to)?);
            let end = |spot: &map::Spot| (spot.x, spot.y, spot.radius);
            // A name on the left is before the end of the line.
            let mut to = *to;
            if across && to.side == Side::Left {
                let name = screen
                    .known
                    .with(|known| Some(width(known.get(&link.to)?.called())));
                to.radius += name.unwrap_or(0.0).min(LONG) + 14.0;
            }
            Some(line(end(from), end(&to), across))
        })
    };
    // Lines that are drawn when one asset is open.
    let lines = Memo::new(move |_| {
        let Some((chosen, map)) = one.get() else {
            return Vec::new();
        };
        let near = near.get();
        let shown = |link: &Link| {
            let (from, to) = (link.from, link.to);
            let known = map.spots.contains_key(&from) && map.spots.contains_key(&to);
            let further = near.further.contains(&from) && near.direct.contains(&to);
            // A line goes from the left to the right.
            let forth = |a: i64, b: i64| map.spots[&a].x < map.spots[&b].x;
            known && (from == chosen || to == chosen || further) && forth(from, to)
        };
        links.with(|links| links.iter().filter(|link| shown(link)).copied().collect())
    });
    let base = move |observed: bool| {
        let mut path = String::new();
        let mut add = |link: &Link| path.extend(ends(link, one.with(Option::is_some)));
        if one.with(Option::is_some) {
            lines.with(|links| {
                links
                    .iter()
                    .filter(|l| l.observed == observed)
                    .for_each(&mut add)
            });
        } else if !observed {
            // The other lines are drawn for the asset under the pointer.
            place.with(|places| {
                let named = |number: i64| places.get(&number).is_some_and(|spot| spot.big);
                folded.with(|links| {
                    let drawn = |link: &&Link| !link.observed && named(link.from) && named(link.to);
                    links.iter().filter(drawn).for_each(&mut add);
                });
            });
        }
        path
    };
    let faint = move || {
        one.with(Option::is_none)
            && (beside.with(Option::is_some)
                || screen.only.with(Option::is_some)
                || screen.found.with(Option::is_some))
    };
    let lit = move || {
        let over = screen.pointed();
        let of = |link: &&Link| Some(link.from) == over || Some(link.to) == over;
        let lit: Vec<Link> = match one.with(Option::is_some) {
            false if over.is_some() => {
                folded.with(|links| links.iter().filter(of).copied().collect())
            }
            true if screen.failed.get() => lines.with(|links| {
                let chosen = shared.asset.get();
                let fails = |link: &&Link| !link.observed && Some(link.from) != chosen;
                links.iter().filter(fails).copied().collect()
            }),
            _ => Vec::new(),
        };
        let failed = screen.failed.get();
        lit.into_iter()
            .map(|link| {
                let further = failed && Some(link.to) != shared.asset.get();
                view! {
                    <path class="ed lit" class:bad=failed class:late=further class:seen=link.observed
                        marker-end=if failed { "url(#failed)" } else { "url(#to)" }
                        d=move || ends(&link, failed).unwrap_or_default()/>
                }
            })
            .collect_view()
    };
    let titles = move || {
        let (titles, cut) = match one.get() {
            Some((_, map)) => (map.titles, map.cut),
            None => {
                let mut titles = whole
                    .with(|whole| whole.as_ref().map(|map: &Map| map.titles.clone()))
                    .unwrap_or_default();
                if let (Zoom { scale, x, y }, Some(size)) = (zoom.get(), size.get()) {
                    let middle = (size.width / 2.0, size.height / 2.0);
                    for one in &mut titles {
                        one.x = (one.x - middle.0) * scale + middle.0 + x;
                        one.y = (one.y - middle.1) * scale + middle.1 + y;
                    }
                }
                (titles, Vec::new())
            }
        };
        let centered = one.with(Option::is_some);
        let titles = titles.into_iter().map(|title| {
            let name = match title.text.is_empty() {
                true => "담당 없음".to_owned(),
                false => title.text,
            };
            view! {
                <text class="tm" class:mid=centered x=title.x y=title.y>{name}{(title.count > 0).then(|| view! { <tspan dx="7">{number(title.count as i64)}</tspan> })}</text>
            }
        });
        let cut = cut.into_iter().map(|cut| {
            let name = format!("그 외 {}개", number(cut.count as i64));
            let half = width(&name) / 2.0 + 12.0;
            let own = (cut.title, cut.of);
            let group = own.clone();
            let open = Memo::new(move |_| screen.group.with(|now| now.as_ref() == Some(&group)));
            view! {
                <g class="cut" class:on=open role="button" tabindex="0" aria-pressed=move || open.get().to_string()
                    transform=format!("translate({:.1} {:.1})", cut.x, cut.y)
                    on:click=move |_| screen.group.update(|now| *now = (now.as_ref() != Some(&own)).then(|| own.clone()))>
                    <rect x=-half y="-17" width=half * 2.0 height="25" rx="7"/>
                    <text>{name}</text>
                </g>
            }
        });
        view! { {titles.collect_view()}{cut.collect_view()} }
    };
    let numbers = Memo::new(move |_| {
        let mut numbers: Vec<_> = place.with(|places| places.keys().copied().collect());
        numbers.retain(|number| *number != PILE);
        numbers.sort_unstable();
        numbers
    });
    let wheel = move |event: web_sys::WheelEvent| {
        let Some(area) = size.get_untracked() else {
            return;
        };
        if one.with_untracked(Option::is_some) {
            return;
        }
        event.prevent_default();
        go.set(false);
        let Some(node) = node.get_untracked() else {
            return;
        };
        let rect = node.get_bounding_client_rect();
        let x = f64::from(event.client_x()) - rect.left() - area.width / 2.0;
        let y = f64::from(event.client_y()) - rect.top() - area.height / 2.0;
        zoom.update(|zoom| {
            let scale = (zoom.scale * (-event.delta_y() * 0.0022).exp()).clamp(1.0, CLOSEST);
            let by = scale / zoom.scale;
            // What is under the pointer stays there, and no edge comes inside.
            let keep = |at: f64, now: f64, long: f64| {
                let most = long / 2.0 * (scale - 1.0);
                (at - (at - now) * by).clamp(-most, most)
            };
            *zoom = Zoom {
                scale,
                x: keep(x, zoom.x, area.width),
                y: keep(y, zoom.y, area.height),
            };
        });
    };
    let fresh = move || {
        // New lines appear when the assets have arrived.
        whole.track();
        one.track();
        view! {
            <g class="fresh">
                <path class="ed" class:faint=faint d=move || base(false)/>
                <path class="ed seen" class:faint=faint d=move || base(true)/>
            </g>
        }
    };
    view! {
        <svg node_ref=node class:go=go role="group" aria-label="자산 연결" on:wheel=wheel
            on:mouseleave=move |_| screen.over.set(None)>
            <defs>
                <marker id="to" viewBox="0 0 8 8" refX="7" refY="4" markerWidth="8" markerHeight="8" orient="auto" markerUnits="userSpaceOnUse"><path d="M0 0 8 4 0 8z"/></marker>
                <marker id="failed" viewBox="0 0 8 8" refX="7" refY="4" markerWidth="8" markerHeight="8" orient="auto" markerUnits="userSpaceOnUse"><path d="M0 0 8 4 0 8z"/></marker>
            </defs>
            {fresh}
            <g>{lit}</g>
            <g class="tms" class:faint=faint>{titles}</g>
            <For each=move || numbers.get() key=|number| *number let:number>
                <Node number screen place one=Signal::derive(move || one.with(|one| one.as_ref().map(|one| one.0)))
                    inside=Signal::derive(move || one.with(|one| one.as_ref().map(|(_, map)| map.spots.contains_key(&number)))
                        .unwrap_or_else(|| !screen.piled.with(|piled| piled.contains(&number))))
                    near beside/>
            </For>
            <Pile screen place beside away=Signal::derive(move || one.with(Option::is_some))/>
        </svg>
        <p class="lg"><i></i><span>"사용"</span><i></i><span>"접속 기록"</span></p>
        <Show when=move || one.with(Option::is_none) && zoom.get() != WHOLE>
            <button class="fold" aria-label="전체 맞추기" on:click=move |_| { go.set(true); zoom.set(WHOLE); }>
                <Icon path=names::NARROW/>
            </button>
        </Show>
    }
}

/// The assets that only events know, as one.
#[component]
fn Pile(
    screen: Screen,
    place: Memo<HashMap<i64, map::Spot>>,
    beside: Memo<Option<HashSet<i64>>>,
    /// Whether one asset is open.
    away: Signal<bool>,
) -> impl IntoView {
    let spot = Memo::new(move |_| place.with(|places| places.get(&PILE).copied()));
    let any = Memo::new(move |_| spot.with(Option::is_some));
    let radius = move || spot.get().map_or(0.0, |spot| spot.radius);
    let level = Memo::new(move |_| {
        screen.all.with(|all| {
            screen.piled.with(|piled| {
                let piled = all.assets.iter().filter(|one| piled.contains(&one.number));
                let levels = piled.filter_map(|one| one.severity.as_deref());
                levels.map(|id| names::severity(id).1).max()
            })
        })
    });
    let wanted = move || {
        screen.all.with(|all| {
            screen.piled.with(|piled| {
                let mut piled = all.assets.iter().filter(|one| piled.contains(&one.number));
                piled.any(|one| screen.wanted(one))
            })
        })
    };
    let off = move || {
        !away.get()
            && match beside.with(|beside| beside.as_ref().map(|beside| beside.contains(&PILE))) {
                Some(beside) => !beside,
                None => !wanted(),
            }
    };
    view! {
        <Show when=move || any.get()>
            <g class="as look missing" role="button" tabindex="-1" aria-label=UNLISTED
                class:off=off class:none=away class:on=move || screen.pressed(&Only::Unlisted) == "true"
                style:transform=move || spot.get().map(|spot| format!("translate({:.1}px,{:.1}px)", spot.x, spot.y))
                on:mouseenter=move |_| screen.over.set(Some(PILE))
                on:mouseleave=move |_| screen.over.set(None)
                on:click=move |_| screen.press(Only::Unlisted)>
                <circle class="hit" r=move || radius() + 6.0/>
                <circle class="o" r=radius/>
                <text class="sum" y="6">{move || number(screen.piled.with(HashSet::len) as i64)}</text>
                {move || level.get().map(|level| view! {
                    <circle class=format!("lv{level} lev") r="4.5" cx=move || radius() * 0.74 cy=move || radius() * -0.74/>
                })}
            </g>
        </Show>
    }
}

#[component]
fn Node(
    number: i64,
    screen: Screen,
    place: Memo<HashMap<i64, map::Spot>>,
    /// The asset that is open.
    one: Signal<Option<i64>>,
    /// Whether this one is shown with it.
    inside: Signal<bool>,
    near: Memo<Around>,
    beside: Memo<Option<HashSet<i64>>>,
) -> impl IntoView {
    let shared = expect_context::<Shared>();
    let spot = Memo::new(move |_| place.with(|places| places.get(&number).copied()));
    let at = move || spot.get().map_or((0.0, 0.0), |spot| (spot.x, spot.y));
    let radius = move || spot.get().map_or(0.0, |spot| spot.radius);
    let big = Memo::new(move |_| spot.get().is_some_and(|spot| spot.big));
    let side = Memo::new(move |_| spot.get().map_or(Side::Below, |spot| spot.side));
    let asset = Memo::new(move |_| screen.asset(number));
    let level = Memo::new(move |_| {
        asset.with(|asset| {
            let severity = asset.as_ref()?.severity.as_deref()?;
            Some(names::severity(severity).1)
        })
    });
    let missing = move || {
        asset.with(|asset| {
            let mut doubts = asset.iter().flat_map(|one| &one.doubts);
            doubts.any(|doubt| matches!(doubt, Doubt::Missing(_)))
        })
    };
    let look = move || asset.with(|asset| asset.as_ref().is_some_and(|one| !one.doubts.is_empty()));
    let off = move || {
        if one.get().is_some() {
            return false;
        }
        match beside.with(|beside| beside.as_ref().map(|beside| beside.contains(&number))) {
            Some(beside) => !beside,
            None => !asset.with(|asset| asset.as_ref().is_some_and(|asset| screen.wanted(asset))),
        }
    };
    let named = Memo::new(move |_| {
        big.get()
            || spot.with(|spot| {
                let name = |spot: &map::Spot| {
                    asset.with(|one| Some(width(one.as_ref()?.called()) < spot.room))
                };
                spot.as_ref().and_then(name).unwrap_or(false)
            })
            || screen.over.get() == Some(number)
            || beside.with(|beside| {
                let few = |beside: &&HashSet<i64>| beside.len() <= NAMED;
                beside
                    .as_ref()
                    .filter(few)
                    .is_some_and(|beside| beside.contains(&number))
            })
    });
    let direct = move || near.with(|near| near.direct.contains(&number));
    let fails = move || {
        screen.failed.get()
            && (one.get() == Some(number)
                || near
                    .with(|near| near.direct.contains(&number) || near.further.contains(&number)))
    };
    let name = Memo::new(move |_| {
        asset.with(|asset| {
            asset
                .as_ref()
                .map(|one| one.called().to_owned())
                .unwrap_or_default()
        })
    });
    let text = move || {
        named.get().then(|| {
            let away = move || radius() + 9.0;
            view! {
                <text class="t" class:start=move || side.get() == Side::Left class:end=move || side.get() == Side::Right
                    x=move || match side.get() { Side::Below => 0.0, Side::Left => -away(), Side::Right => away() }
                    y=move || if side.get() == Side::Below { radius() + 17.0 } else { 5.0 }>
                    {move || if side.get() == Side::Below { map::label(&name.get()) } else { middle(&name.get(), LONG) }}
                </text>
            }
        })
    };
    view! {
        <g class="as" role="button" tabindex="-1" aria-label=name
            class:off=off class:none=move || !inside.get() class:on=move || one.get() == Some(number)
            class:look=look class:missing=missing class:fails=fails class:late=move || fails() && !direct()
            style:transform=move || { let (x, y) = at(); format!("translate({x:.1}px,{y:.1}px)") }
            on:mouseenter=move |_| screen.over.set(Some(number))
            on:mouseleave=move |_| screen.over.set(None)
            on:click=move |_| shared.asset.update(|open| *open = (*open != Some(number)).then_some(number))>
            <circle class="hit" r=move || radius() + 6.0/>
            <circle class="o" class:dot=move || !big.get() r=radius/>
            <Show when=move || big.get()>
                <path class="st" transform=move || { let k = radius() / 21.0; format!("scale({k:.2}) translate(-12 -12)") }
                    d=move || asset.with(|asset| asset.as_ref().map(|one| names::kind(one.kind).1))/>
            </Show>
            {move || level.get().filter(|_| big.get()).map(|level| view! {
                <circle class=format!("lv{level} lev") r="4.5" cx=move || radius() * 0.74 cy=move || radius() * -0.74/>
            })}
            {text}
        </g>
    }
}

/// A bar for how much something is of the most.
#[component]
fn Bar(part: f64) -> impl IntoView {
    view! { <i class="ba"><i style:width=format!("{:.1}%", (part * 100.0).clamp(2.0, 100.0))></i></i> }
}

/// The sources, and the assets that matter most.
#[component]
fn Overall(screen: Screen) -> impl IntoView {
    let shared = expect_context::<Shared>();
    let sources = Memo::new(move |_| screen.all.with(|all| (all.total, all.sources.clone())));
    let assets = Memo::new(move |_| screen.all.with(|all| all.assets.clone()));
    let source = move |total: usize, one: api::AssetSource| {
        let (name, icon) = shared.connector(&one.connector);
        let only = Only::Source(one.connector);
        let press = only.clone();
        view! {
            <button aria-pressed=move || screen.pressed(&only) on:click=move |_| screen.press(press.clone())>
                <Icon path=icon/><span>{name}</span>
                {one.silent.then(|| view! { <em class="bad" title="수신 끊김"><Icon path=names::OFFLINE/></em> })}
                <Bar part=one.assets as f64 / total.max(1) as f64/><b>{number(one.assets as i64)}</b>
            </button>
        }
    };
    let row = move |asset: &Asset, rest: AnyView| {
        let at = asset.number;
        view! {
            <button on:mouseenter=move |_| screen.over.set(Some(at)) on:mouseleave=move |_| screen.over.set(None)
                on:click=move |_| shared.asset.set(Some(at))>
                <Icon path=names::kind(asset.kind).1/><span>{asset.called().to_owned()}</span>{rest}
            </button>
        }
    };
    let used = move || {
        let mut most = assets.get();
        most.retain(|one| one.affected.is_some_and(|count| count > 0));
        most.sort_by_key(|one| (std::cmp::Reverse(one.affected), one.number));
        most.truncate(FEW);
        let top = most.first().and_then(|one| one.affected).unwrap_or(1) as f64;
        if most.is_empty() {
            return view! { <p class="no">"없음"</p> }.into_any();
        }
        let count = |one: &Asset| one.affected.unwrap_or(0);
        most.iter()
            .map(|one| {
                let count = count(one);
                row(
                    one,
                    view! { <Bar part=count as f64 / top/><b>{number(count as i64)}</b> }
                        .into_any(),
                )
            })
            .collect_view()
            .into_any()
    };
    let involved = move || {
        let mut most = assets.get();
        most.retain(|one| !one.incidents.is_empty());
        most.sort_by_cached_key(|one| {
            (
                worst(one).0,
                std::cmp::Reverse(one.incidents.len()),
                one.number,
            )
        });
        most.truncate(FEW);
        if most.is_empty() {
            return view! { <p class="no">"없음"</p> }.into_any();
        }
        most.iter()
            .map(|one| {
                let id = one.severity.clone().unwrap_or_default();
                row(
                    one,
                    view! { <Severity id/><b>{number(one.incidents.len() as i64)}</b> }.into_any(),
                )
            })
            .collect_view()
            .into_any()
    };
    view! {
        <footer>
            <div>
                <h3>"소스별 자산"</h3>
                <div class="rk">
                    {move || match sources.get() {
                        (_, sources) if sources.is_empty() => view! { <p class="no">"연결된 소스 없음"</p> }.into_any(),
                        (total, sources) => sources.into_iter().map(|one| source(total, one)).collect_view().into_any(),
                    }}
                </div>
            </div>
            <div><h3>"멈추면 영향이 큰 자산"</h3><div class="rk">{used}</div></div>
            <div><h3>"인시던트가 있는 자산"</h3><div class="rk">{involved}</div></div>
        </footer>
    }
}

/// What each source says of the open asset, the rules that wait with its
/// events, and its incidents.
#[component]
fn One(screen: Screen) -> impl IntoView {
    let shared = expect_context::<Shared>();
    let story = Memo::new(move |_| screen.story.get());
    let choice = move || {
        story.with_untracked(|one| {
            let asset = &one.as_ref()?.asset;
            Some(Choice {
                id: asset.number.to_string(),
                name: asset.called().to_owned(),
                sign: Sign::Icon(names::kind(asset.kind).1),
            })
        })
    };
    let events = move |kind: Option<String>| {
        if let Some(asset) = choice() {
            shared.show_events_of(asset, kind);
        }
    };
    // Its open incidents, as the incident menu has them.
    let groups = RwSignal::new(None::<Vec<Group>>);
    Effect::new(move |_| {
        shared.asset.track();
        groups.set(None);
    });
    api::poll(
        move || {
            Some(Resource::Groups {
                severity: None,
                kind: None,
                run: None,
                verdict: None,
                q: None,
                asset: Some(shared.asset.get()?.to_string()),
                period: Period::Hour,
                active: None,
            })
        },
        move |mut now: Vec<Group>| {
            now.retain(|one| one.state != State::Resolved);
            groups.set(Some(now));
        },
    );
    let count = Memo::new(move |_| {
        groups.with(|all| all.iter().flatten().map(|one| one.count).sum::<i64>())
    });
    let show = move |state: State, rule: Option<String>| {
        let group = rule.map(|rule| OpenGroup {
            state,
            rule,
            limit: incidents::STEP,
        });
        if let Some(asset) = choice() {
            shared.show_incidents_of(asset, state, group);
        }
    };
    // The state that the first ones are in.
    let first = move || {
        let waits =
            |all: &Option<Vec<Group>>| all.iter().flatten().any(|one| one.state == State::Waiting);
        if groups.with_untracked(waits) {
            State::Waiting
        } else {
            State::Running
        }
    };
    let own = Memo::new(move |_| {
        story.with(|one| {
            let records = one.iter().flat_map(|one| &one.records);
            let names = records.flat_map(|one| one.ips.iter().chain([&one.name]));
            names
                .map(|name| name.to_lowercase())
                .collect::<BTreeSet<_>>()
        })
    });
    let rule = move |one: Watched| {
        let kinds: Vec<_> = one.kinds.keys().cloned().collect();
        let only = (kinds.len() == 1).then(|| kinds[0].clone());
        let icons = one.kinds.into_iter().map(|(id, count)| {
            let (name, icon) = shared.kind(&id);
            view! { <em title=format!("{name} {}건", number(count))><Icon path=icon/></em> }
        });
        let rest = left(one.until - js_sys::Date::now() as i64);
        view! {
            <button class="wt" on:click=move |_| events(only.clone())>
                <div>{icons.collect_view()}</div><span>{shared.rule(&one.rule)}</span><time>{rest}</time>
            </button>
        }
    };
    let incident = move |entry: Entry| {
        let known = groups.with(|all| match &entry {
            Entry::Many(state, rule) => {
                let mut all = all.iter().flatten();
                all.find(|one| one.state == *state && one.rule == *rule)
                    .cloned()
            }
            Entry::One(_) => None,
        });
        let (state, rule, severity, last_at, targets, count) = match (&entry, known) {
            (Entry::One(one), _) => (
                one.state,
                one.rule().to_owned(),
                one.severity.clone(),
                one.last_at,
                one.targets.clone(),
                None,
            ),
            (_, Some(one)) => (
                one.state,
                one.rule.clone(),
                one.worst().unwrap_or_default().to_owned(),
                one.last_at,
                one.targets.clone(),
                Some(one.count),
            ),
            _ => return None,
        };
        let who = own.with(|own| groups::others(&targets, own));
        let name = shared.rule(&rule);
        let title = format!("{name} {who}");
        let press = move |_| match &entry {
            Entry::One(one) => shared.show_incident(one.number),
            Entry::Many(state, rule) => show(*state, Some(rule.clone())),
        };
        Some(view! {
            <button class="oi" title=title on:click=press>
                <span class="state"><i class=names::state(state).1></i></span>
                <span>{name}</span>{count.map(|count| view! { <b>{number(count)}</b> })}
                <Severity id=severity/>
                <small>{who}</small><time>{time(last_at)}</time>
            </button>
        })
    };
    let rows = move || {
        groups.with(|all| {
            let mut rows = groups::entries(all.as_deref()?);
            rows.truncate(NEWEST);
            Some(rows)
        })
    };
    view! {
        <footer>
            <div class="wide"><h3>"소스별 값"<button class="to" on:click=move |_| events(None)>"이벤트 보기"</button></h3>{move || story.get().map(|one| view! { <Values story=one/> })}</div>
            <div>
                <h3>"상관분석 중"</h3>
                <div class="rk">
                    {move || story.get().map(|one| match one.rules.is_empty() {
                        true => view! { <p class="no">"없음"</p> }.into_any(),
                        false => one.rules.into_iter().map(rule).collect_view().into_any(),
                    })}
                </div>
            </div>
            <div>
                <h3>"인시던트"<small>{move || (count.get() > 0).then(|| number(count.get()))}</small>
                    <Show when=move || { count.get() > 0 }><button class="to" on:click=move |_| show(first(), None)>"인시던트 보기"</button></Show></h3>
                <div class="rk">
                    {move || rows().map(|rows| match rows.is_empty() {
                        true => view! { <p class="no">"없음"</p> }.into_any(),
                        false => rows.into_iter().filter_map(incident).collect_view().into_any(),
                    })}
                </div>
            </div>
        </footer>
    }
}

/// A column for each source, a row for each value.
#[component]
fn Values(story: AssetStory) -> impl IntoView {
    let shared = expect_context::<Shared>();
    let differ = story.asset.doubts.contains(&Doubt::NamesDiffer);
    let records = story.records;
    let columns = format!("max-content repeat({}, minmax(0, 1fr))", records.len());
    let list = |values: &[String]| match values {
        [] => "-".to_owned(),
        values => values.join(", "),
    };
    let row = |name: &'static str, bad: bool, value: &dyn Fn(&AssetRecord) -> String| {
        // An event only has the name.
        let cells = records.iter().map(|one| {
            let text = value(one);
            view! { <span class:bad=bad && !one.connector.is_empty() title=text.clone()>{text.clone()}</span> }
        });
        view! { <span class="u">{name}</span>{cells.collect_view()} }
    };
    let heads = records.iter().map(|one| {
        let (name, icon) = match one.connector.is_empty() {
            true => ("이벤트".to_owned(), names::LIST),
            false => shared.connector(&one.connector),
        };
        view! { <b><Icon path=icon/>{name}</b> }
    });
    view! {
        <div class="vs" style:grid-template-columns=columns>
            <span></span>{heads.collect_view()}
            {row("이름", differ, &|one| one.name.clone())}
            {row("IP", false, &|one| list(&one.ips))}
            {row("MAC", false, &|one| list(&one.macs))}
            {row("담당", false, &|one| one.team.clone().unwrap_or_else(|| "-".to_owned()))}
            {row("마지막", false, &|one| time(one.last_at))}
        </div>
    }
}
