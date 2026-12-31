//! The picture of the main screen: connectors, kinds, rules and incidents, and
//! the lines between them.

use leptos::prelude::*;

use super::moving::Spread;
use super::Shared;
use crate::layout::{
    bars, Columns, Frame, Key, Layout, Region, Row, REST_KINDS, REST_RULES, RULE_GAP,
};
use crate::motion::{ease, Moment, Ribbon};
use crate::names;
use crate::text::{self, number, short, time};

const MAX_ICONS: usize = 3;
const TAIL: usize = 7;
/// Those that open within the picture.
const REGIONS: [Region; 3] = [Region::Connectors, Region::Kinds, Region::Rules];

#[derive(Clone, Copy)]
pub struct Act {
    pub hover: RwSignal<Option<Key>>,
    pub open: RwSignal<Option<Key>>,
    pub wide: RwSignal<Option<Region>>,
    pub frame: RwSignal<Frame>,
    pub layout: Memo<Layout>,
    pub moment: RwSignal<Moment>,
    pub spread: Spread,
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
    let ends = move |at: usize| 100.0 + at as f64 * ((frame.get().height - 160.0) / 2.0).min(150.0);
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
    let out = move |rule: Key, state: usize| {
        layout
            .with(|layout| layout.rows.get(&rule).map(|row| row.y))
            .map(|y| {
                let end = cols.get().incidents + 24.0;
                let to = ends(state);
                format!(
                    "M{:.1} {y:.1}H{:.1}C{:.1} {y:.1} {:.1} {to:.1} {end:.1} {to:.1}",
                    end - 68.0,
                    end - 50.0,
                    end - 25.0,
                    end - 25.0
                )
            })
    };
    view! {
        <svg class="f" viewBox=move || format!("0 0 {} {}", frame.get().width, frame.get().height)>
            <defs>
                <pattern id="hatch" width="6" height="6" patternUnits="userSpaceOnUse" patternTransform="rotate(45)">
                    <rect width="2" height="6" fill="var(--dim)"/>
                </pattern>
            </defs>
            <g opacity=part(None)>
            <rect x=move || cols.get().kinds - 14.0 width=move || cols.get().kinds_end - cols.get().kinds + 14.0 height="100%" fill="var(--rail)"/>
            <rect x=move || cols.get().incidents width="100%" height="100%" fill="var(--rail)"/>
            </g>
            <Title act region=Region::Connectors x=Signal::derive(move || cols.get().connectors) end=Signal::derive(move || cols.get().kinds - 14.0)/>
            <Title act region=Region::Kinds x=Signal::derive(move || cols.get().kinds) end=Signal::derive(move || cols.get().kinds_end)/>
            <Title act region=Region::Rules x=Signal::derive(move || cols.get().rules) end=Signal::derive(move || cols.get().incidents)/>
            <Title act region=Region::Incidents x=Signal::derive(move || cols.get().incidents + 24.0)
                end=Signal::derive(move || frame.get().width.max(cols.get().incidents + 150.0) - 8.0)/>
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
            <For each=move || layout.with(|layout| layout.rules.clone()) key=|key| *key let:key>
                // The way of a next result, and of the incidents there are.
                <path class="out none" class:fade=move || faded(&[key]) d=move || out(key, 0)/>
                {(0..names::STATES.len()).map(|state| {
                    let count = Memo::new(move |_| layout.with(|layout| layout.outs.get(&(key, state)).copied().unwrap_or(0)));
                    view! {
                        <Show when=move || 0 < count.get()>
                            <path class="out" class:done=state == 2 d=move || out(key, state)
                                class:fade=move || faded(&[key, Key::State(state)]) class:lit=move || lit(&[key, Key::State(state)])
                                stroke-width=move || (0.8 + (count.get() as f64).sqrt() * 0.9).min(8.0)/>
                        </Show>
                    }
                }).collect_view()}
            </For>
            {names::STATES.into_iter().enumerate().map(|(at, (state, name, _))| view! {
                <g class="k" class:fade=move || faded(&[Key::State(at)]) role="button" tabindex="0" aria-label=name
                    transform=move || format!("translate({:.1} {:.1})", cols.get().incidents + 34.0, ends(at))
                    on:mouseenter=move |_| hover.set(Some(Key::State(at)))
                    on:mouseleave=move |_| hover.set(None)
                    on:keydown=move |event| if event.key() == "Enter" { shared.show_incidents(state) }
                    on:click=move |event| { event.stop_propagation(); shared.show_incidents(state) }>
                    <rect class="hit" x="-16" y="-38" width=move || (frame.get().width - cols.get().incidents - 36.0).clamp(0.0, 230.0) height="76" rx="8"/>
                    <circle r="6.5" stroke-width="2" stroke=if at == 2 { "var(--ok)" } else { "var(--text)" }
                        fill=["var(--text)", "none", "var(--ok)"][at]/>
                    <text class="s" x="28" y="-14">{name}</text>
                    // A new element slides in.
                    {
                        let count = Memo::new(move |_| counts.get()[at]);
                        move || view! { <text class="big" x="26" y="24">{number(count.get())}</text> }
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
    }
}

/// What passes over the lines when something new arrived.
#[component]
fn Moves(act: Act) -> impl IntoView {
    let Act { layout, moment, .. } = act;
    let cols = act.spread.columns;
    // Three pieces of different length make soft ends.
    let new = move |classified: bool, part: usize| {
        let k = moment.get().travel().map(ease)?;
        let (middle, half) = (k * 1.4 - 0.2, 0.06 * (part + 1) as f64);
        Some(layout.with(|layout| {
            let bands = layout
                .bands
                .iter()
                .filter(|(key, band)| band.grew && (key.1 != Key::Unclassified) == classified);
            bands
                .map(|(_, band)| {
                    let line = band.shape.between(ribbon(cols.get()));
                    line.piece(middle - half, middle + half, 1.6)
                })
                .collect::<String>()
        }))
    };
    // The rows that got something: kinds first, the rules when lines reach them.
    let flash = move || {
        let k = moment.get().flash()?;
        Some(layout.with(|layout| {
            let cols = cols.get();
            let kinds = layout.kinds.iter().filter_map(|key| layout.rows.get(key));
            kinds
                .filter(|row| row.grew)
                .map(|row| {
                    let (x, width) = (cols.kinds - 10.0, cols.kinds_end - cols.kinds + 6.0);
                    let (y, height) = (row.y - row.h / 2.0 + 1.0, row.h - 2.0);
                    format!("M{x:.1} {y:.1}h{width:.1}v{height:.1}h-{width:.1}Z")
                })
                .collect::<String>()
        }))
        .map(|path| (path, 0.07 * (1.0 - k)))
    };
    let found = move || {
        let (drawn, visible) = moment.get().link()?;
        Some(layout.with(|layout| {
            let links = layout.links.iter();
            links
                .filter(|(_, rule)| layout.rows.get(rule).is_some_and(|row| row.grew))
                .filter_map(|(kind, rule)| link(layout, cols.get(), *kind, *rule))
                .map(|line| line.piece(0.0, drawn, 0.0))
                .collect::<String>()
        }))
        .map(|path| (path, 0.7 * visible))
    };
    // A result leaves the rule with a short tail.
    let rising = move |part: usize| {
        let k = moment.get().rise()?;
        Some(layout.with(|layout| {
            let cols = cols.get();
            let end = cols.incidents + 24.0;
            let rows = layout.rules.iter().filter_map(|key| layout.rows.get(key));
            rows.filter(|row| row.grew)
                .map(|row| {
                    let icons = row.icons.len().min(MAX_ICONS) as f64 * 20.0;
                    let name = text::width(&row.name);
                    let from = (cols.rules + 24.0 + icons + name + 14.0).min(end - 68.0);
                    let level = Ribbon {
                        x: (from, end - 50.0),
                        y: (row.y, row.y),
                        wide: (3.4, 3.4),
                    };
                    let down = Ribbon {
                        x: (end - 50.0, end),
                        y: (row.y, 100.0),
                        ..level
                    };
                    let turn = (end - 50.0 - from) / (end - 50.0 - from + 90.0);
                    let at = |behind: usize| ease(k - 0.03 * behind as f64);
                    let (tail, head) = (at(part + 1), at(part));
                    level.piece(tail / turn, head / turn, 0.0)
                        + &down.piece(
                            (tail - turn) / (1.0 - turn),
                            (head - turn) / (1.0 - turn),
                            0.0,
                        )
                })
                .collect::<String>()
        }))
    };
    view! {
        <g class="moves" class:dim=move || act.looked().is_some()>
            {(0..3).map(|part| view! {
                <path d=move || new(false, part) fill="var(--text)" opacity=".05"/>
                <path d=move || new(true, part) fill="var(--text)" opacity=".22"/>
            }).collect_view()}
            <path d=move || flash().map(|one| one.0) opacity=move || flash().map(|one| format!("{:.3}", one.1)) fill="var(--text)"/>
            <path d=move || found().map(|one| one.0) opacity=move || found().map(|one| format!("{:.2}", one.1)) fill="var(--text)"/>
            {(0..TAIL).map(|part| view! {
                <path d=move || rising(part) fill="var(--text)" opacity=format!("{:.2}", 0.95 - part as f64 / TAIL as f64)/>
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

    /// Moves the list a row belongs to.
    fn turn(self, key: Key, group: usize, rows: isize) {
        let list = match key {
            Key::Kind(_) | Key::Unclassified => REST_KINDS,
            Key::Rule(_) => REST_RULES,
            Key::Rest(list) => list,
            Key::Connector(_) => group,
            Key::State(_) => return,
        };
        let hidden = self.layout.with_untracked(|layout| layout.hidden[list]);
        let first = self.frame.with_untracked(|frame| frame.first[list]);
        let next = first.saturating_add_signed(rows).min(hidden);
        if next != first {
            self.frame.update(|frame| frame.first[list] = next);
        }
    }

    /// Opens a row, or closes it when it is open.
    fn press(self, key: Key) {
        match key {
            Key::Rest(list) => {
                let end = self.layout.with_untracked(|layout| layout.hidden[list]);
                let first = self.frame.with_untracked(|frame| frame.first[list]);
                self.turn(key, 0, if first >= end { -(end as isize) } else { 5 });
            }
            _ => self
                .open
                .update(|open| *open = (*open != Some(key)).then_some(key)),
        }
    }
}

/// The name of a region, what its columns are when it is open, and the button
/// that opens and closes it.
#[component]
fn Title(act: Act, region: Region, x: Signal<f64>, end: Signal<f64>) -> impl IntoView {
    let Act { wide, open, .. } = act;
    let pressed = move || wide.get() == Some(region);
    let toggle = move || {
        // The drawer of a connector would cover what opens.
        if matches!(open.get_untracked(), Some(Key::Connector(_))) {
            open.set(None);
        }
        wide.update(|wide| *wide = (*wide != Some(region)).then_some(region));
    };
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
            {label("격리", |one| one.third, "end")}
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
    let region = match key {
        Key::Kind(_) | Key::Unclassified | Key::Rest(REST_KINDS) => Region::Kinds,
        Key::Rule(_) | Key::Rest(REST_RULES) => Region::Rules,
        _ => Region::Connectors,
    };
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
    let room = move || {
        let beside = if one_line() { 56.0 } else { 12.0 } + if small() { 66.0 } else { 0.0 };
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
    let closed = move || 1.0 - wide.get();
    view! {
        <g class="k" class:fade=faded class:on=move || act.open.get() == Some(key) tabindex="0" role="button"
            aria-pressed=move || (act.open.get() == Some(key)).to_string()
            aria-label=move || row.with(|row| row.as_ref().map(|row| format!("{} {}", row.name, number(row.count as i64))))
            transform=move || format!("translate({:.1} {:.1})", x.get(), get(|row| row.y))
            style:color=move || format!("var(--g{},var(--text))", row.with(|row| row.as_ref().map_or(3, |row| row.group)))
            on:mouseenter=move |_| act.hover.set(Some(key))
            on:mouseleave=move |_| act.hover.set(None)
            on:wheel=move |event| {
                let group = row.with_untracked(|row| row.as_ref().map_or(0, |row| row.group));
                act.turn(key, group, if event.delta_y() > 0.0 { 1 } else { -1 });
            }
            on:keydown=move |event| if event.key() == "Enter" { act.press(key) }
            on:click=move |event| { event.stop_propagation(); act.press(key) }>
            <rect class="hit" x="-10" rx="6" y=move || -get(|row| row.h) / 2.0 + 1.0 height=move || get(|row| row.h) - 2.0
                width=move || width.get() + if rule { 14.0 } else { 5.0 }/>
            <rect class="mk" x="-10" width="3.5" rx="1.75" y=move || -get(|row| row.h) / 2.0 + 3.0 height=move || get(|row| row.h) - 6.0/>
            {icons}
            <text class="t" x=text y=move || if one_line() { 5.0 } else if rule { -3.0 } else { -3.0 + 8.0 * wide.get() }>
                {move || row.with(|row| row.as_ref().map(|row| short(&row.name, room())))}
            </text>
            <text class="s" opacity=closed text-anchor=move || if one_line() { "end" } else { "start" }
                x=move || if one_line() { width.get() - 12.0 - if small() { 66.0 } else { 0.0 } } else { text.get() }
                y=move || if one_line() { 5.0 } else { 15.0 }>{count}</text>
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
            <Show when=move || row.with(|row| row.as_ref().is_some_and(|row| row.silent))>
                <g role="img" aria-label="수신 끊김" style:color="var(--s4)">
                    <path class="st" d=names::OFFLINE transform=move || {
                        let (x, y) = if one_line() { (width.get() - 66.0, -8.0) } else { (width.get() - 34.0, 2.0) };
                        let k = wide.get();
                        format!("translate({:.0} {:.0}) scale(.66)", x + (cells().name - 4.0 - x) * k, y + (-8.0 - y) * k)
                    }/>
                </g>
            </Show>
        </g>
    }
}
