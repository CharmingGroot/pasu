//! The picture of the main screen: connectors, kinds, rules and incidents, and
//! the lines between the first three.

use std::collections::BTreeMap;

use leptos::prelude::*;

use super::moving::Spread;
use super::Shared;
use crate::layout::{
    bars, Columns, Frame, Key, Layout, Region, Row, REST_KINDS, REST_RULES, RULE_GAP, TOP,
};
use crate::motion::{light, mix, Moment, Ribbon};
use crate::names;
use crate::text::{middle, number, short, time, width as wide_of};

const MAX_ICONS: usize = 3;
/// The size of the mark of a state.
const MARK: f64 = 6.5;
/// Those that open within the picture.
const REGIONS: [Region; 3] = [Region::Connectors, Region::Kinds, Region::Rules];

#[derive(Clone, Copy)]
pub struct Act {
    pub hover: RwSignal<Option<Key>>,
    pub open: RwSignal<Option<Key>>,
    pub wide: RwSignal<Option<Region>>,
    pub frame: RwSignal<Frame>,
    pub layout: Memo<Layout>,
    pub outs: Memo<Outs>,
    pub moment: RwSignal<Moment>,
    pub spread: Spread,
}

type Outs = BTreeMap<(Key, usize), u64>;

fn part_of(outs: &Outs, rule: Key, state: usize) -> u64 {
    outs.get(&(rule, state)).copied().unwrap_or(0)
}

/// The incidents of the rules by state. A new one counts when its light has
/// reached the incidents.
pub fn outs(layout: Memo<Layout>, moment: RwSignal<Moment>) -> Memo<Outs> {
    let outs = Memo::new(move |before: Option<&Outs>| match before {
        Some(before) if !moment.get().risen() => before.clone(),
        _ => layout.with(|layout| layout.outs.clone()),
    });
    // A memo that nobody reads would not know the numbers before a change.
    Effect::new(move |_| outs.track());
    outs
}

/// The height of a state of the incidents.
fn ends(frame: Frame, state: usize) -> f64 {
    100.0 + state as f64 * ((frame.height - 160.0) / 2.0).min(150.0)
}

/// From where to where the lines from connectors to kinds go.
fn ribbon(cols: Columns) -> (f64, f64) {
    (cols.ribbon, cols.kinds - 6.0)
}

fn link(layout: &Layout, cols: Columns, kind: Key, rule: Key) -> Option<Ribbon> {
    Some(Ribbon {
        x: (cols.kinds_end - 2.0, cols.rules - 12.0),
        y: (layout.rows.get(&kind)?.y, layout.rows.get(&rule)?.y),
        wide: (1.4, 1.4),
    })
}

#[component]
pub fn Flows(act: Act) -> impl IntoView {
    let shared = expect_context::<Shared>();
    let Act {
        hover,
        frame,
        layout,
        moment,
        spread,
        ..
    } = act;
    let related = Memo::new(move |_| {
        let key = act.looked()?;
        Some(layout.with(|layout| layout.related(layout.slot(key))))
    });
    let faded = move |keys: &[Key]| {
        related.with(|related| {
            related
                .as_ref()
                .is_some_and(|related| keys.iter().any(|key| !related.contains(key)))
        })
    };
    let lit = move |keys: &[Key]| related.with(Option::is_some) && !faded(keys);
    let cols = spread.columns;
    // An open region is alone. The others and the lines leave.
    let part = move |own: Option<Region>| {
        move || {
            let others = REGIONS.into_iter().filter(|one| Some(*one) != own);
            let open = others.map(|one| spread.of(one)).fold(0.0, f64::max);
            (1.0 - 1.5 * open).max(0.0)
        }
    };
    let away = move |own: Option<Region>| move || part(own)() == 0.0;
    let open = move || {
        REGIONS
            .map(|one| spread.of(one))
            .into_iter()
            .fold(0.0, f64::max)
    };
    let height = move || layout.with(|layout| layout.height);
    // A new result counts when it has reached the incidents.
    let counts = Memo::new(move |before: Option<&[i64; 3]>| match before {
        Some(before) if !moment.get().risen() => *before,
        _ => shared.overview.with(|overview| {
            overview.as_ref().map_or([0; 3], |overview| {
                let total = &overview.incidents;
                [total.waiting, total.running, total.resolved]
            })
        }),
    });
    let silent = move |at: usize| {
        shared
            .model
            .with(|m| m.connectors.get(at).is_some_and(|one| one.silent))
    };
    // How many of the incidents in a state come from the rule that is looked at.
    // One incident can come from several rules, so folded ones have no sum.
    let share = move |state: usize| {
        let key = act.looked()?;
        let rule = layout.with(|layout| layout.slot(key));
        matches!(rule, Key::Rule(_)).then(|| act.outs.with(|outs| part_of(outs, rule, state)))
    };
    view! {
        <div class="pic" class:open=move || { open() > 0.0 }>
        // The names stay when the rows of an open region go below them.
        <svg class="f top" viewBox=move || format!("0 0 {} {TOP}", frame.get().width) style:height=format!("{TOP}px")>
            <rect width="100%" height="100%" fill="var(--bg)" opacity=open/>
            <Title act region=Region::Connectors x=Signal::derive(move || cols.get().connectors) end=Signal::derive(move || cols.get().kinds - 14.0)/>
            <Title act region=Region::Kinds x=Signal::derive(move || cols.get().kinds) end=Signal::derive(move || cols.get().kinds_end)/>
            <Title act region=Region::Rules x=Signal::derive(move || cols.get().rules) end=Signal::derive(move || cols.get().incidents)/>
            <Title act region=Region::Incidents x=Signal::derive(move || cols.get().incidents + 24.0)
                end=Signal::derive(move || frame.get().width.max(cols.get().incidents + 150.0) - 8.0)/>
        </svg>
        <svg class="f" viewBox=move || format!("0 0 {} {}", frame.get().width, height()) style:height=move || format!("{}px", height())>
            <defs>
                <pattern id="hatch" width="6" height="6" patternUnits="userSpaceOnUse" patternTransform="rotate(45)">
                    <rect width="2" height="6" fill="var(--dim)"/>
                </pattern>
            </defs>
            <g opacity=part(None)>
            <rect x=move || cols.get().kinds - 14.0 width=move || cols.get().kinds_end - cols.get().kinds + 14.0 height="100%" fill="var(--rail)"/>
            <rect x=move || cols.get().incidents width="100%" height="100%" fill="var(--rail)"/>
            </g>
            <g opacity=part(None) class:gone=away(None)>
            <For each=move || layout.with(|layout| layout.bands.keys().copied().collect::<Vec<_>>()) key=|key| *key let:key>
                {
                    let band = Memo::new(move |_| layout.with(|layout| layout.bands.get(&key).cloned()));
                    let plain = key.1 == Key::Unclassified;
                    view! {
                        <path d=move || band.with(|band| band.as_ref().map(|band| band.shape.between(ribbon(cols.get())).path()))
                            fill=move || match key.0 {
                                Key::Connector(at) if silent(at) => "url(#hatch)".to_owned(),
                                _ => format!("var(--g{})", band.with(|band| band.as_ref().map_or(0, |band| band.group))),
                            }
                            fill-opacity=if plain { ".3" } else { ".85" }
                            class="band" class:fade=move || faded(&[key.0, key.1]) class:lit=move || lit(&[key.0, key.1])/>
                    }
                }
            </For>
            <For each=move || layout.with(|layout| layout.links.clone()) key=|key| *key let:key>
                {
                    let d = move || layout.with(|layout| link(layout, cols.get(), key.0, key.1).map(|line| line.line()));
                    view! {
                        <path class="wire" class:fade=move || faded(&[key.0, key.1]) d=d/>
                        <Show when=move || lit(&[key.0, key.1])><path class="link" pathLength="1" d=d/></Show>
                    }
                }
            </For>
            <Moves act/>
            <For each=move || layout.with(|layout| layout.left.clone()) key=|key| *key let:key>
                // Where the lines of a connector leave its row.
                <rect class="node" class:fade=move || faded(&[key]) width="5" x=move || cols.get().ribbon - 5.0
                    y=move || layout.with(|layout| layout.outlet(key).map(|ends| ends.0))
                    height=move || layout.with(|layout| layout.outlet(key).map(|ends| ends.1 - ends.0))
                    fill=move || match key {
                        Key::Connector(at) if silent(at) => "var(--dim)".to_owned(),
                        _ => format!("var(--g{})", layout.with(|layout| layout.rows.get(&key).map_or(0, |row| row.group))),
                    }/>
            </For>
            {names::STATES.into_iter().enumerate().map(|(at, (state, name, _))| view! {
                <g class="k" class:fade=move || faded(&[Key::State(at)]) role="button" tabindex="0" aria-label=name
                    transform=move || format!("translate({:.1} {:.1})", cols.get().incidents + 34.0, ends(frame.get(), at))
                    on:mouseenter=move |_| hover.set(Some(Key::State(at)))
                    on:mouseleave=move |_| hover.set(None)
                    on:keydown=move |event| if event.key() == "Enter" { shared.show_incidents(state) }
                    on:click=move |event| { event.stop_propagation(); shared.show_incidents(state) }>
                    <rect class="hit" x="-16" y="-38" width=move || (frame.get().width - cols.get().incidents - 36.0).clamp(0.0, 230.0) height="76" rx="8"/>
                    <circle r=MARK stroke-width="2" stroke=if at == 2 { "var(--ok)" } else { "var(--text)" }
                        fill=["var(--text)", "none", "var(--ok)"][at]/>
                    <text class="s" x="28" y="-14">{name}</text>
                    // A new element slides in.
                    {
                        let count = Memo::new(move |_| counts.get()[at]);
                        move || {
                            let total = number(count.get());
                            view! {
                                <text class="big" x="26" y="24">
                                    {move || match share(at) {
                                        Some(part) => view! {
                                            {number(part as i64)}<tspan class="of" dx="7">{format!("/ {total}")}</tspan>
                                        }.into_any(),
                                        None => total.clone().into_any(),
                                    }}
                                </text>
                            }
                        }
                    }
                </g>
            }).collect_view()}
            </g>
            <g opacity=part(Some(Region::Connectors)) class:gone=away(Some(Region::Connectors))>
            <For each=move || layout.with(|layout| layout.heads.clone()) key=|head| (head.0, head.1 as i64, head.2) let:head>
                <text class="g" x=move || cols.get().connectors y=head.1>{names::GROUPS[head.0]}</text>
                <text class="g" x=move || cols.get().ribbon - 14.0 y=head.1 text-anchor="end"
                    opacity=move || 1.0 - spread.of(Region::Connectors)>{number(head.2 as i64)}</text>
            </For>
            <For each=move || layout.with(|layout| layout.left.clone()) key=|key| *key let:key>
                <Item key act faded=Signal::derive(move || faded(&[key])) x=Signal::derive(move || cols.get().connectors)
                    width=Signal::derive(move || cols.get().ribbon - cols.get().connectors)/>
            </For>
            </g>
            <g opacity=part(Some(Region::Kinds)) class:gone=away(Some(Region::Kinds))>
            <For each=move || layout.with(|layout| layout.kinds.clone()) key=|key| *key let:key>
                <Item key act faded=Signal::derive(move || faded(&[key])) x=Signal::derive(move || cols.get().kinds)
                    width=Signal::derive(move || cols.get().kinds_end - cols.get().kinds)/>
            </For>
            </g>
            <g opacity=part(Some(Region::Rules)) class:gone=away(Some(Region::Rules))>
            <For each=move || layout.with(|layout| layout.rules.clone()) key=|key| *key let:key>
                <Item key act faded=Signal::derive(move || faded(&[key])) x=Signal::derive(move || cols.get().rules)
                    width=Signal::derive(move || cols.get().incidents - cols.get().rules - RULE_GAP)/>
            </For>
            </g>
        </svg>
        </div>
    }
}

/// Light that is somewhere on its way: `way` has its faint end and its front.
/// Other shapes are filled with it by its id.
#[component]
fn Light(
    id: String,
    #[prop(into)] way: Signal<Option<(f64, f64)>>,
    #[prop(default = "var(--text)")] color: &'static str,
    /// Up and down instead of across.
    #[prop(default = false)]
    upright: bool,
) -> impl IntoView {
    // Before its start and after its end it is where nothing is drawn.
    let end =
        move |of: fn((f64, f64)) -> f64| format!("{:.1}", of(way.get().unwrap_or((-9.0, -8.0))));
    let on = move |across: bool, of: fn((f64, f64)) -> f64| {
        move || {
            if across == upright {
                "0".to_owned()
            } else {
                end(of)
            }
        }
    };
    view! {
        <linearGradient id=id gradientUnits="userSpaceOnUse"
            x1=on(true, |way| way.0) x2=on(true, |way| way.1)
            y1=on(false, |way| way.0) y2=on(false, |way| way.1)>
            // Leptos puts an element without a value from Rust into a `<g>`,
            // where a gradient does not find it.
            {[("0", "0"), (".45", ".35"), (".8", "1"), ("1", "0")].map(|(offset, opacity)| view! {
                <stop offset=offset stop-color=color stop-opacity=opacity/>
            }).collect_view()}
        </linearGradient>
    }
}

/// A key as a part of an id. A parenthesis would end an `url()`.
fn id_of(key: Key) -> String {
    format!("{key:?}").replace(['(', ')'], "")
}

/// The connectors start one after another, but not from top to bottom.
fn order(layout: &Layout, connector: Key) -> f64 {
    let at = layout.left.iter().position(|key| *key == connector);
    (at.unwrap_or(0) * 5 % 7) as f64 / 6.0
}

/// What passes over the picture when something new arrived.
#[component]
fn Moves(act: Act) -> impl IntoView {
    let Act {
        layout,
        moment,
        frame,
        ..
    } = act;
    let cols = act.spread.columns;
    let arrived = Memo::new(move |_| moment.with(|moment| moment.arrived && moment.at.is_some()));
    // What got something. The keys stay while the rows move.
    let bands = Memo::new(move |_| {
        let grown = |layout: &Layout| {
            let grown = layout.bands.iter().filter(|(_, band)| band.grew);
            grown.map(|(key, _)| *key).collect::<Vec<_>>()
        };
        if arrived.get() {
            layout.with(grown)
        } else {
            Vec::new()
        }
    });
    let rows = move |of: fn(&Layout) -> &Vec<Key>| {
        Memo::new(move |_| {
            let grown = |layout: &Layout| {
                let grew = |key: &&Key| layout.rows.get(key).is_some_and(|row| row.grew);
                of(layout).iter().filter(grew).copied().collect::<Vec<_>>()
            };
            if arrived.get() {
                layout.with(grown)
            } else {
                Vec::new()
            }
        })
    };
    let kinds = rows(|layout| &layout.kinds);
    let rules = rows(|layout| &layout.rules);
    let links = Memo::new(move |_| {
        rules.with(|rules| {
            layout.with(|layout| {
                let links = layout.links.iter().filter(|link| rules.contains(&link.1));
                links.copied().collect::<Vec<_>>()
            })
        })
    });
    let sources = move || layout.with(|layout| layout.left.clone());
    let first = move |kind: Key| {
        bands.with(|bands| {
            let to = bands.iter().filter(|band| band.1 == kind);
            layout.with(|layout| to.map(|band| order(layout, band.0)).fold(1.0, f64::min))
        })
    };
    let area = move |key: Key, x: f64, end: f64| {
        layout.with(|layout| {
            let row = layout.rows.get(&key)?;
            let (y, height) = (row.y - row.h / 2.0 + 1.0, row.h - 2.0);
            Some(format!("M{x:.1} {y:.1}H{end:.1}v{height:.1}H{x:.1}Z"))
        })
    };
    // The states that got an incident from a rule: running when a playbook
    // starts by itself. A result can also join an incident that there was,
    // which is one of the open ones of the rule.
    let reached = Memo::new(move |before: Option<&BTreeMap<Key, Vec<usize>>>| {
        if moment.get().risen() {
            return before.cloned().unwrap_or_default();
        }
        let states = |rule: &Key| {
            let now = |state: usize| layout.with(|layout| part_of(&layout.outs, *rule, state));
            let old = |state: usize| act.outs.with(|outs| part_of(outs, *rule, state));
            let new: Vec<_> = [0, 1]
                .into_iter()
                .filter(|one| now(*one) > old(*one))
                .collect();
            if new.is_empty() {
                [0, 1].into_iter().filter(|one| now(*one) > 0).collect()
            } else {
                new
            }
        };
        rules.with(|rules| rules.iter().map(|rule| (*rule, states(rule))).collect())
    });
    Effect::new(move |_| reached.track());
    let runs = move || {
        reached.with(|reached| {
            let all = reached
                .iter()
                .flat_map(|(rule, states)| states.iter().map(|one| (*rule, *one)));
            all.collect::<Vec<_>>()
        })
    };
    // Along the edge of the incidents, and around the corner to the state.
    let edge = move |rule: Key, state: usize| {
        let from = layout.with(|layout| layout.rows.get(&rule).map(|row| row.y))?;
        let (x, to) = (cols.get().incidents + 1.5, ends(frame.get(), state));
        let bend = (to - from).clamp(-14.0, 14.0);
        let mark = x + 32.5 - MARK - 5.0;
        Some(format!(
            "M{x:.1} {from:.1}V{:.1}Q{x:.1} {to:.1} {:.1} {to:.1}H{mark:.1}",
            to - bend,
            x + bend.abs()
        ))
    };
    let along = move |rule: Key, state: usize| {
        let k = moment.get().run()?;
        let from = layout.with(|layout| layout.rows.get(&rule).map(|row| row.y))?;
        let to = ends(frame.get(), state);
        // A short way would be only the front.
        let least = if to < from { -60.0 } else { 60.0 };
        let to = if (to - from).abs() < 60.0 {
            from + least
        } else {
            to
        };
        Some(light(from, to, k))
    };
    let ring = move |state: usize| {
        let k = moment.get().ring()?;
        reached.with(|reached| {
            reached
                .values()
                .flatten()
                .any(|one| *one == state)
                .then_some(k)
        })
    };
    view! {
        <g class="moves" class:dim=move || act.looked().is_some()>
            <For each=sources key=|key| *key let:key>
                <Light id=format!("from-{}", id_of(key)) color="var(--glint)" way=Signal::derive(move || {
                    let k = moment.get().band(layout.with(|layout| order(layout, key)))?;
                    let (from, to) = ribbon(cols.get());
                    Some(light(from, to, k))
                })/>
            </For>
            <For each=move || bands.get() key=|key| *key let:key>
                <path fill=format!("url(#from-{})", id_of(key.0)) opacity=if key.1 == Key::Unclassified { ".3" } else { ".8" }
                    d=move || layout.with(|layout| layout.bands.get(&key).map(|band| band.shape.between(ribbon(cols.get())).path()))/>
            </For>
            <For each=move || kinds.get() key=|key| *key let:key>
                <Light id=format!("over-{}", id_of(key)) way=Signal::derive(move || {
                    let k = moment.get().row(first(key))?;
                    Some(light(cols.get().kinds - 10.0, cols.get().kinds_end, k))
                })/>
                <path fill=format!("url(#over-{})", id_of(key)) opacity=".14" d=move || area(key, cols.get().kinds - 10.0, cols.get().kinds_end - 4.0)/>
            </For>
            <Light id="links".to_owned() way=Signal::derive(move || {
                let k = moment.get().link()?;
                Some(light(cols.get().kinds_end, cols.get().rules, k))
            })/>
            <For each=move || links.get() key=|key| *key let:key>
                <path class="beam" stroke="url(#links)" d=move || layout.with(|layout| link(layout, cols.get(), key.0, key.1).map(|line| line.line()))/>
            </For>
            <Light id="found".to_owned() way=Signal::derive(move || {
                let k = moment.get().sweep()?;
                Some(light(cols.get().rules - 10.0, cols.get().incidents, k))
            })/>
            <For each=move || rules.get() key=|key| *key let:key>
                <path fill="url(#found)" opacity=".3" d=move || area(key, cols.get().rules - 10.0, cols.get().incidents)/>
            </For>
            <For each=runs key=|key| *key let:key>
                <Light id=format!("to-{}-{}", id_of(key.0), key.1) upright=true way=Signal::derive(move || along(key.0, key.1))/>
                <path class="beam on" stroke=format!("url(#to-{}-{})", id_of(key.0), key.1) d=move || edge(key.0, key.1)/>
            </For>
            {[0, 1].map(|state| view! {
                <Show when=move || ring(state).is_some()>
                    <circle fill="none" stroke="var(--text)" stroke-width="2" cx=move || cols.get().incidents + 34.0 cy=move || ends(frame.get(), state)
                        r=move || ring(state).map(|k| format!("{:.1}", mix(MARK, 26.0, k)))
                        opacity=move || ring(state).map(|k| format!("{:.2}", 0.9 * (1.0 - k)))/>
                </Show>
            }).collect_view()}
        </g>
    }
}

impl Act {
    /// The row under the pointer, or else the open one.
    fn looked(self) -> Option<Key> {
        self.hover.get().or(self.open.get())
    }

    fn row(self, key: Key) -> Memo<Option<Row>> {
        let layout = self.layout;
        Memo::new(move |_| layout.with(|layout| layout.rows.get(&key).cloned()))
    }

    /// The open row, or the one that it was folded into.
    fn is_open(self, key: Key) -> bool {
        let open = self.open.get();
        open.is_some_and(|open| self.layout.with(|layout| layout.slot(open)) == key)
    }

    /// Opens a row, or closes it when it is open. The row for the rest opens
    /// its region, which has them all.
    fn press(self, key: Key) {
        if let Key::Rest(_) = key {
            self.wide.set(Some(region_of(key)));
            return;
        }
        self.open
            .update(|open| *open = (*open != Some(key)).then_some(key));
    }
}

fn region_of(key: Key) -> Region {
    match key {
        Key::Kind(_) | Key::Unclassified | Key::Rest(REST_KINDS) => Region::Kinds,
        Key::Rule(_) | Key::Rest(REST_RULES) => Region::Rules,
        Key::Connector(_) | Key::Rest(_) => Region::Connectors,
        Key::State(_) => Region::Incidents,
    }
}

/// The name of a region, what its columns are when it is open, and the button
/// that opens and closes it.
#[component]
fn Title(act: Act, region: Region, x: Signal<f64>, end: Signal<f64>) -> impl IntoView {
    let Act { wide, .. } = act;
    let pressed = move || wide.get() == Some(region);
    let toggle = move || wide.update(|wide| *wide = (*wide != Some(region)).then_some(region));
    let left = move |own: bool| {
        let others = REGIONS.into_iter().filter(|one| !own || *one != region);
        (1.0 - 1.5 * others.map(|one| act.spread.of(one)).fold(0.0, f64::max)).max(0.0)
    };
    let cells = move || Cells::new(region, act.spread.columns.get());
    let label = move |name: &'static str, at: fn(&Cells) -> f64, anchor: &'static str| {
        view! { <text class="g" x=move || x.get() + at(&cells()) y="43" text-anchor=anchor>{name}</text> }
    };
    let labels = match region {
        Region::Connectors => view! {
            {label("추이", |one| one.bars.0, "start")}
            {label("이벤트", |one| one.count, "end")}
            {label("변환 실패", |one| one.third, "end")}
            {label("마지막 수신", |one| one.last, "end")}
        }
        .into_any(),
        Region::Kinds => view! {
            {label("추이", |one| one.bars.0, "start")}
            {label("이벤트", |one| one.count, "end")}
            {label("상관분석", |one| one.third, "start")}
        }
        .into_any(),
        Region::Rules => view! {
            {label("추이", |one| one.bars.0, "start")}
            {label("결과", |one| one.count, "end")}
            {label("상관분석 중", |one| one.last, "end")}
        }
        .into_any(),
        Region::Incidents => ().into_any(),
    };
    view! {
        // The heading of the page names an open region.
        <text class="h" x=x y="24" opacity=move || left(false)>{region.name()}</text>
        <g opacity=move || act.spread.of(region)>{labels}</g>
        <g class="k" class:gone=move || left(true) == 0.0 opacity=move || left(true) role="button" tabindex="0" aria-pressed=move || pressed().to_string()
            aria-label=format!("{} 넓게 보기", region.name())
            transform=move || format!("translate({:.1} 9)", end.get().min(act.frame.get().width - 8.0) - 32.0)
            on:keydown=move |event| if event.key() == "Enter" { toggle() }
            on:click=move |event| { event.stop_propagation(); toggle() }>
            <rect class="hit" x="-5" y="-5" width="28" height="28" rx="6"/>
            <path class="st" transform="scale(.75)" d=move || if pressed() { names::NARROW } else { names::WIDEN }/>
        </g>
    }
}

/// Where the parts of a row are when its region is open, from its left end.
struct Cells {
    /// Where the name has to end.
    name: f64,
    /// Left end and width.
    bars: (f64, f64),
    count: f64,
    third: f64,
    last: f64,
}

impl Cells {
    fn new(region: Region, cols: Columns) -> Self {
        let place = |width: f64, name: f64, bars: (f64, f64), count, third, last| Self {
            name: width * name,
            bars: (width * bars.0, width * bars.1),
            count: width * count,
            third: width * third,
            last,
        };
        match region {
            Region::Connectors => {
                let width = cols.ribbon - cols.connectors;
                place(width, 0.2, (0.22, 0.42), 0.74, 0.83, width - 10.0)
            }
            Region::Kinds => {
                let width = cols.kinds_end - cols.kinds;
                place(width, 0.2, (0.22, 0.42), 0.72, 0.75, width - 12.0)
            }
            Region::Rules | Region::Incidents => {
                let width = cols.incidents - cols.rules - RULE_GAP;
                place(width, 0.42, (0.44, 0.34), 0.86, 0.0, width - 10.0)
            }
        }
    }
}

/// What a row has only when its region is open.
#[derive(Clone, Default, PartialEq)]
struct More {
    bars: Vec<i64>,
    /// Below the name of a rule: its conditions.
    below: String,
    third: String,
    last: String,
}

#[component]
fn Item(
    key: Key,
    act: Act,
    faded: Signal<bool>,
    x: Signal<f64>,
    width: Signal<f64>,
) -> impl IntoView {
    let shared = expect_context::<Shared>();
    let row = act.row(key);
    let get = move |of: fn(&Row) -> f64| row.with(|row| row.as_ref().map_or(0.0, of));
    let one_line = move || get(|row| row.h) < 41.0;
    let region = region_of(key);
    let rule = region == Region::Rules;
    let wide = Memo::new(move |_| act.spread.of(region));
    let cells = move || Cells::new(region, act.spread.columns.get());
    let more = Memo::new(move |_| {
        shared
            .model
            .with(|model| match key {
                Key::Connector(at) => model.connectors.get(at).map(|one| More {
                    bars: one.bars.clone(),
                    third: number(one.quarantined),
                    last: one.last.map(time).unwrap_or_default(),
                    ..More::default()
                }),
                Key::Kind(at) => model.kinds.get(at).map(|one| {
                    let rules = model.rules.iter().filter(|rule| rule.kinds.contains(&at));
                    let rules: Vec<_> = rules.map(|rule| rule.name.as_str()).collect();
                    More {
                        bars: one.bars.clone(),
                        third: rules.join(", "),
                        ..More::default()
                    }
                }),
                Key::Rule(at) => model.rules.get(at).map(|one| More {
                    bars: one.bars.clone(),
                    below: one.conditions.join(" → "),
                    last: number(one.waiting),
                    ..More::default()
                }),
                Key::Unclassified => Some(More {
                    bars: model.unclassified.clone(),
                    ..More::default()
                }),
                _ => None,
            })
            .unwrap_or_default()
    });
    // All names of a list begin at the same place, after the most icons.
    let layout = act.layout;
    let text = Memo::new(move |_| {
        if !rule {
            return 28.0;
        }
        let most = layout.with(|layout| {
            let rows = layout.rules.iter().filter_map(|key| layout.rows.get(key));
            rows.map(|row| row.icons.len().min(MAX_ICONS)).max()
        });
        24.0 + most.unwrap_or(1) as f64 * 20.0
    });
    // A rule has room for its bars also when no region is open.
    let small = move || rule && width.get() >= 290.0 && get(|row| row.h) >= 30.0;
    let trouble = Memo::new(move |_| {
        row.with(|row| {
            let row = row.as_ref()?;
            let silent = row.silent.then_some((names::OFFLINE, "수신 끊김"));
            silent.or(row.held.then_some((names::STOPPED, "전송 대기")))
        })
    });
    // The number of a low row is beside its name.
    let counted = Memo::new(move |_| {
        row.with(|row| {
            row.as_ref()
                .map_or(0.0, |row| wide_of(&number(row.count as i64)))
        })
    });
    let room = move || {
        let beside = if one_line() {
            20.0 + counted.get().max(40.0)
        } else {
            12.0
        } + if small() { 66.0 } else { 0.0 }
            + if trouble.get().is_some() { 22.0 } else { 0.0 };
        let closed = width.get() - text.get() - beside;
        let open = cells().name - text.get();
        closed + (open - closed) * wide.get()
    };
    let icons = move || {
        row.with(|row| row.as_ref().map(|row| row.icons.clone()).unwrap_or_default())
            .into_iter()
            .take(MAX_ICONS)
            .enumerate()
            .map(|(at, icon)| {
                view! {
                    <g transform=format!("translate({} -9)", at * 20)>
                        {rule.then(|| view! { <circle class="ic" cx="9" cy="9" r="12.5"/> })}
                        <path class="st" transform=if rule { "translate(2 2) scale(.58)" } else { "scale(.75)" } d=icon/>
                    </g>
                }
            })
            .collect_view()
    };
    let count = move || row.with(|row| row.as_ref().map(|row| number(row.count as i64)));
    // While a state is looked at, a rule has the number of its incidents there.
    let below = move || match (act.looked(), key) {
        (Some(Key::State(state)), Key::Rule(_)) => Some(number(
            act.outs.with(|outs| part_of(outs, key, state)) as i64,
        )),
        (Some(Key::State(_)), Key::Rest(REST_RULES)) => None,
        _ => count(),
    };
    let closed = move || 1.0 - wide.get();
    view! {
        <g class="k" class:fade=faded class:on=move || act.is_open(key) opacity=move || get(|row| row.shown) tabindex="0" role="button"
            aria-pressed=move || act.is_open(key).to_string()
            aria-label=move || row.with(|row| row.as_ref().map(|row| format!("{} {}", row.name, number(row.count as i64))))
            transform=move || format!("translate({:.1} {:.1})", x.get(), get(|row| row.y))
            style:color=move || format!("var(--g{},var(--text))", row.with(|row| row.as_ref().map_or(3, |row| row.group)))
            on:mouseenter=move |_| act.hover.set(Some(key))
            on:mouseleave=move |_| act.hover.set(None)
            on:keydown=move |event| if event.key() == "Enter" { act.press(key) }
            on:click=move |event| { event.stop_propagation(); act.press(key) }>
            <rect class="hit" x="-10" rx="6" y=move || -get(|row| row.h) / 2.0 + 1.0 height=move || (get(|row| row.h) - 2.0).max(0.0)
                width=move || width.get() + if rule { 14.0 } else { 5.0 }/>
            <rect class="mk" x="-10" width="3.5" rx="1.75" y=move || -get(|row| row.h) / 2.0 + 3.0 height=move || (get(|row| row.h) - 6.0).max(0.0)/>
            {icons}
            <text class="t" x=text y=move || if one_line() { 5.0 } else if rule { -3.0 } else { -3.0 + 8.0 * wide.get() }>
                {move || row.with(|row| row.as_ref().map(|row| middle(&row.name, room())))}
            </text>
            <text class="s" opacity=closed text-anchor=move || if one_line() { "end" } else { "start" }
                x=move || if one_line() { width.get() - 12.0 - if small() { 66.0 } else { 0.0 } } else { text.get() }
                y=move || if one_line() { 5.0 } else { 15.0 }>{below}</text>
            <Show when=move || small() && wide.get() < 1.0 && more.with(|more| !more.bars.is_empty())>
                <path class="bar" opacity=closed d=move || more.with(|more| bars(&more.bars, (width.get() - 62.0, 62.0), 11.0, 22.0))/>
            </Show>
            <Show when=move || 0.0 < wide.get()>
                <g opacity=wide>
                    <path class="bar" class:own=region == Region::Connectors d=move || {
                        let tall = (get(|row| row.h) - 10.0).clamp(12.0, 48.0);
                        let place = cells().bars;
                        more.with(|more| if !more.bars.is_empty() { bars(&more.bars, place, tall / 2.0, tall) } else { String::new() })
                    }/>
                    {move || (rule && !one_line()).then(|| view! {
                        <text class="s" x=text y="15">{move || more.with(|more| short(&more.below, room()))}</text>
                    })}
                    <text class="t" x=move || cells().count y="5" text-anchor="end">{count}</text>
                    <text class="s" x=move || cells().third y="5" text-anchor=if region == Region::Connectors { "end" } else { "start" }>
                        {move || more.with(|more| short(&more.third, width.get() - cells().third))}
                    </text>
                    <text class="s" x=move || cells().last y="5" text-anchor="end">{move || more.with(|more| more.last.clone())}</text>
                </g>
            </Show>
            {move || trouble.get().map(|(icon, name)| view! {
                <g role="img" aria-label=name style:color="var(--bad)">
                    <path class="st" d=icon transform=move || {
                        let (x, y) = if one_line() { (width.get() - 34.0 - counted.get().max(32.0), -8.0) } else { (width.get() - 34.0, 2.0) };
                        let k = wide.get();
                        format!("translate({:.0} {:.0}) scale(.66)", x + (cells().name - 4.0 - x) * k, y + (-8.0 - y) * k)
                    }/>
                </g>
            })}
        </g>
    }
}
