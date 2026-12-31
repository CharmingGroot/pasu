//! The main screen: what arrives, what it is and what the rules make of it.

use leptos::ev;
use leptos::prelude::*;

use super::parts::{Bars, Icon, Live, Periods, Recent};
use super::wide::{Region, Wide};
use super::{Page, Shared};
use crate::api::{self, Finding, Overview, Resource};
use crate::data::{sum, Model};
use crate::layout::{columns, Frame, Key, Layout, Row, REST_KINDS, REST_RULES};
use crate::names;
use crate::text::{entity, number, short, time};

/// Heights of the parts above and below the lists, as in the styles.
const AROUND: f64 = 72.0 + 208.0;
const AROUND_LOW: f64 = 60.0 + 168.0;
const LOW: f64 = 760.0;
const MAX_ICONS: usize = 3;
const RAIL: f64 = 64.0;
const STATES: [&str; 3] = ["대기", "실행 중", "해결"];

#[derive(Clone, Copy)]
struct Act {
    hover: RwSignal<Option<Key>>,
    open: RwSignal<Option<Key>>,
    frame: RwSignal<Frame>,
    layout: Memo<Layout>,
}

#[component]
pub fn Status() -> impl IntoView {
    let shared = expect_context::<Shared>();
    let model = shared.model;
    let hover = RwSignal::new(None::<Key>);
    let open = RwSignal::new(None::<Key>);
    let wide = RwSignal::new(None::<Region>);
    let frame = RwSignal::new(Frame {
        width: 1376.0,
        height: 620.0,
        first: [0; 5],
    });
    let measure = move || {
        let size = |value: Result<wasm_bindgen::JsValue, _>| {
            value.ok().and_then(|value| value.as_f64()).unwrap_or(900.0)
        };
        let width = size(window().inner_width()) - RAIL;
        let height = size(window().inner_height());
        let height = height - if height <= LOW { AROUND_LOW } else { AROUND };
        frame.update(|frame| (frame.width, frame.height) = (width.max(900.0), height.max(320.0)));
    };
    measure();
    let resized = window_event_listener(ev::resize, move |_| measure());
    let escaped = window_event_listener(ev::keydown, move |event| {
        if event.key() == "Escape" {
            if open.get_untracked().is_some() {
                open.set(None);
            } else {
                wide.set(None);
            }
        }
    });
    on_cleanup(move || {
        resized.remove();
        escaped.remove();
    });

    let layout = Memo::new(move |_| model.with(|model| Layout::new(model, frame.get())));
    let act = Act {
        hover,
        open,
        frame,
        layout,
    };
    let drawer = Memo::new(move |_| match open.get() {
        Some(Key::Connector(at)) => {
            model.with(|model| model.connectors.get(at).map(|one| one.id.clone()))
        }
        _ => None,
    });
    view! {
        <main on:click=move |_| open.set(None)>
            <header>
                {move || match wide.get() {
                    None => view! { <h1>"현황"</h1> }.into_any(),
                    Some(region) => view! {
                        <button class="bk" aria-label="현황으로" on:click=move |_| wide.set(None)><Icon path=names::BACK/></button>
                        <h1>{region.name()}</h1>
                    }.into_any(),
                }}
                <Periods/>
                <Live/>
            </header>
            <div class="flow">
                {move || match wide.get() {
                    None => view! { <Flows act wide/> }.into_any(),
                    Some(region) => view! { <Wide region open/> }.into_any(),
                }}
            </div>
            <footer on:click=|event| event.stop_propagation()>
                {move || match open.get() {
                    Some(Key::Rule(at)) => model
                        .with_untracked(|model| model.rules.get(at).map(|rule| rule.id.clone()))
                        .map(|id| view! { <RuleDetail id open/> }.into_any()),
                    Some(Key::Kind(at)) => model
                        .with_untracked(|model| model.kinds.get(at).map(|kind| kind.id.clone()))
                        .map(|id| view! { <KindDetail id open/> }.into_any()),
                    Some(Key::Unclassified) => Some(view! { <KindDetail id=String::new() open/> }.into_any()),
                    _ => Some(view! { <Sums/> }.into_any()),
                }}
            </footer>
            {move || drawer.get().map(|id| view! { <ConnectorDetail id open/> })}
        </main>
    }
}

#[component]
fn Flows(act: Act, wide: RwSignal<Option<Region>>) -> impl IntoView {
    let shared = expect_context::<Shared>();
    let Act {
        hover,
        open,
        frame,
        layout,
    } = act;
    let related = Memo::new(move |_| {
        let key = hover.get().or(open.get())?;
        Some(layout.with(|layout| layout.related(layout.slot(key))))
    });
    let faded = move |keys: &[Key]| {
        related.with(|related| {
            related
                .as_ref()
                .is_some_and(|related| keys.iter().any(|key| !related.contains(key)))
        })
    };
    let cols = move || columns(frame.get().width);
    let ends = move |at: usize| 100.0 + at as f64 * ((frame.get().height - 160.0) / 2.0).min(150.0);
    // Until the server keeps incidents, every result waits.
    let waiting = move || {
        shared
            .model
            .with(|model| model.rules.iter().map(|rule| rule.findings).sum::<u64>() as i64)
    };
    let widen = move |region: Region, x: Signal<f64>| {
        view! {
            <g class="k" role="button" tabindex="0" aria-label=format!("{} 넓게 보기", region.name())
                transform=move || format!("translate({:.1} 9)", x.get())
                on:keydown=move |event| if event.key() == "Enter" { wide.set(Some(region)) }
                on:click=move |event| { event.stop_propagation(); open.set(None); wide.set(Some(region)) }>
                <rect class="hit" x="-5" y="-5" width="28" height="28" rx="6"/>
                <path class="st" transform="scale(.75)" d=names::WIDEN/>
            </g>
        }
    };
    let silent = move |at: usize| {
        shared
            .model
            .with(|m| m.connectors.get(at).is_some_and(|one| one.silent))
    };
    view! {
        <svg class="f" viewBox=move || format!("0 0 {} {}", frame.get().width, frame.get().height)>
            <defs>
                <pattern id="hatch" width="6" height="6" patternUnits="userSpaceOnUse" patternTransform="rotate(45)">
                    <rect width="2" height="6" fill="var(--dim)"/>
                </pattern>
            </defs>
            <rect x=move || cols().kinds - 14.0 width=move || cols().kinds_end - cols().kinds + 14.0 height="100%" fill="var(--rail)"/>
            <rect x=move || cols().incidents width="100%" height="100%" fill="var(--rail)"/>
            <Title x=Signal::derive(|| 26.0) name="커넥터"/>
            <Title x=Signal::derive(move || cols().kinds) name="이벤트"/>
            <Title x=Signal::derive(move || cols().rules) name="상관분석"/>
            <Title x=Signal::derive(move || cols().incidents + 24.0) name="인시던트"/>
            {widen(Region::Connectors, Signal::derive(move || cols().ribbon - 30.0))}
            {widen(Region::Kinds, Signal::derive(move || cols().kinds_end - 30.0))}
            {widen(Region::Rules, Signal::derive(move || cols().incidents - 34.0))}
            {widen(Region::Incidents, Signal::derive(move || frame.get().width - 40.0))}
            <For each=move || layout.with(|layout| layout.heads.clone()) key=|head| (head.0, head.1 as i64, head.2) let:head>
                <text class="g" x="26" y=head.1>{names::GROUPS[head.0]}</text>
                <text class="g" x=move || cols().ribbon - 10.0 y=head.1 text-anchor="end">{number(head.2 as i64)}</text>
            </For>
            <For each=move || layout.with(|layout| layout.bands.keys().copied().collect::<Vec<_>>()) key=|key| *key let:key>
                {
                    let band = Memo::new(move |_| layout.with(|layout| layout.bands.get(&key).cloned()));
                    let plain = key.1 == Key::Unclassified;
                    view! {
                        <path d=move || band.get().map(|band| band.path)
                            fill=move || match key.0 {
                                Key::Connector(at) if silent(at) => "url(#hatch)".to_owned(),
                                _ => format!("var(--g{})", band.with(|band| band.as_ref().map_or(0, |band| band.group))),
                            }
                            fill-opacity=if plain { ".3" } else { ".85" }
                            class:fade=move || faded(&[key.0, key.1])/>
                        <Show when=move || band.with(|band| band.as_ref().is_some_and(|band| band.grew))>
                            // A new element restarts the animation.
                            {move || {
                                shared.model.track();
                                view! {
                                    <path class="run" pathLength="1"
                                        d=layout.with_untracked(|layout| layout.bands.get(&key).map(|band| band.line.clone()))/>
                                }
                            }}
                        </Show>
                    }
                }
            </For>
            <For each=move || layout.with(|layout| layout.left.clone()) key=|key| *key let:key>
                <Item key act faded=Signal::derive(move || faded(&[key])) x=Signal::derive(|| 26.0)
                    width=Signal::derive(move || cols().ribbon - 26.0)/>
            </For>
            <For each=move || layout.with(|layout| layout.kinds.clone()) key=|key| *key let:key>
                <Item key act faded=Signal::derive(move || faded(&[key])) x=Signal::derive(move || cols().kinds)
                    width=Signal::derive(move || cols().kinds_end - cols().kinds)/>
            </For>
            <For each=move || layout.with(|layout| layout.rules.clone()) key=|key| *key let:key>
                <path class="end" class:fade=move || faded(&[key])
                    d=move || layout.with(|layout| layout.rows.get(&key).map(|row| {
                        let (end, y) = (cols().incidents + 24.0, row.y);
                        format!("M{:.0} {y:.1}H{:.0}C{:.0} {y:.1} {:.0} {:.1} {end:.0} {:.1}",
                            end - 68.0, end - 50.0, end - 25.0, end - 25.0, ends(0), ends(0))
                    }))/>
                <Item key act faded=Signal::derive(move || faded(&[key])) x=Signal::derive(move || cols().rules)
                    width=Signal::derive(move || cols().incidents - cols().rules - 56.0)/>
            </For>
            {STATES.into_iter().enumerate().map(|(at, name)| view! {
                <g class="k" role="button" tabindex="0" aria-label=name
                    transform=move || format!("translate({:.1} {:.1})", cols().incidents + 34.0, ends(at))
                    on:keydown=move |event| if event.key() == "Enter" { shared.page.set(Page::Incidents) }
                    on:click=move |event| { event.stop_propagation(); shared.page.set(Page::Incidents) }>
                    <rect class="hit" x="-16" y="-38" width=move || (frame.get().width - cols().incidents - 36.0).min(230.0) height="76" rx="8"/>
                    <circle r="6.5" stroke-width="2" stroke=if at == 2 { "var(--ok)" } else { "var(--text)" }
                        fill=["var(--text)", "none", "var(--ok)"][at]/>
                    <text class="s" x="28" y="-14">{name}</text>
                    <text class="big" x="26" y="24">{move || number(if at == 0 { waiting() } else { 0 })}</text>
                </g>
            }).collect_view()}
        </svg>
    }
}

impl Act {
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

#[component]
fn Title(x: Signal<f64>, name: &'static str) -> impl IntoView {
    view! { <text class="h" x=x y="24">{name}</text> }
}

#[component]
fn Item(
    key: Key,
    act: Act,
    faded: Signal<bool>,
    x: Signal<f64>,
    width: Signal<f64>,
) -> impl IntoView {
    let row = act.row(key);
    let get = move |of: fn(&Row) -> f64| row.with(|row| row.as_ref().map_or(0.0, of));
    let one_line = move || get(|row| row.h) < 41.0;
    let rule = matches!(key, Key::Rule(_) | Key::Rest(REST_RULES));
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
    let icons = move || {
        row.with(|row| row.as_ref().map(|row| row.icons.clone()).unwrap_or_default())
            .into_iter()
            .take(MAX_ICONS)
            .enumerate()
            .map(|(at, icon)| {
                view! {
                    <g transform=format!("translate({} -9)", at * 20)>
                        {rule.then(|| view! { <circle cx="9" cy="9" r="12.5" fill="var(--bg)" stroke="var(--dim)"/> })}
                        <path class="st" transform=if rule { "translate(2 2) scale(.58)" } else { "scale(.75)" } d=icon/>
                    </g>
                }
            })
            .collect_view()
    };
    view! {
        <g class="k" class:fade=faded class:on=move || act.open.get() == Some(key) tabindex="0" role="button"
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
                width=move || width.get() + if rule { 14.0 } else { 6.0 }/>
            {icons}
            <text class="t" x=text y=move || if one_line() { 5.0 } else { -3.0 }>
                {move || row.with(|row| row.as_ref().map(|row| {
                    short(&row.name, width.get() - text.get() - if one_line() { 56.0 } else { 12.0 })
                }))}
            </text>
            <text class="s" text-anchor=move || if one_line() { "end" } else { "start" }
                x=move || if one_line() { width.get() - 12.0 } else { text.get() } y=move || if one_line() { 5.0 } else { 15.0 }>
                {move || row.with(|row| row.as_ref().map(|row| number(row.count as i64)))}
            </text>
            <Show when=move || row.with(|row| row.as_ref().is_some_and(|row| row.silent))>
                <g role="img" aria-label="수신 끊김" style:color="var(--s4)">
                    <path class="st" d=names::OFFLINE transform=move || if one_line() {
                        format!("translate({:.0} -8) scale(.66)", width.get() - 66.0)
                    } else {
                        format!("translate({:.0} 2) scale(.66)", width.get() - 34.0)
                    }/>
                </g>
            </Show>
        </g>
    }
}

/// Sums of the whole period.
#[component]
fn Sums() -> impl IntoView {
    let shared = expect_context::<Shared>();
    let bars = move |of: fn(&Overview) -> Vec<i64>| {
        Memo::new(move |_| {
            shared
                .overview
                .with(|one| one.as_ref().map(of).unwrap_or_default())
        })
    };
    let all = bars(|one| sum(one.flows.iter().map(|flow| &flow.bars)));
    let classified = bars(|one| {
        sum(one
            .flows
            .iter()
            .filter(|flow| flow.kind.is_some())
            .map(|flow| &flow.bars))
    });
    let found = bars(|one| sum(one.rules.iter().map(|rule| &rule.bars)));
    let one = move |name: &'static str, values: Memo<Vec<i64>>, color: &'static str| {
        view! {
            <div class="me">
                <span>{name}</span>
                <b>{move || number(values.with(|values| values.iter().sum()))}</b>
                <Bars values color/>
            </div>
        }
    };
    view! {
        {one("수집", all, "var(--sub)")}
        {one("분류", classified, "var(--g0)")}
        {one("인시던트", found, "var(--s3)")}
    }
}

#[component]
fn Close(open: RwSignal<Option<Key>>) -> impl IntoView {
    view! { <button class="x" aria-label="닫기" on:click=move |_| open.set(None)><Icon path=names::CLOSE/></button> }
}

/// A number from the overview, for a part that shows one thing.
fn from_overview<T: Clone + PartialEq + Send + Sync + 'static>(
    of: impl Fn(&Overview) -> T + Send + Sync + 'static,
) -> Memo<Option<T>> {
    let shared = expect_context::<Shared>();
    Memo::new(move |_| shared.overview.with(|overview| overview.as_ref().map(&of)))
}

#[component]
fn RuleDetail(id: String, open: RwSignal<Option<Key>>) -> impl IntoView {
    let shared = expect_context::<Shared>();
    let name = id.clone();
    let rule = from_overview(move |overview| {
        overview
            .rules
            .iter()
            .find(|rule| rule.name == name)
            .cloned()
    });
    let rule = Memo::new(move |_| rule.get().flatten());
    let reads = Memo::new(move |_| {
        rule.with(|rule| {
            rule.as_ref()
                .map(|rule| rule.reads.clone())
                .unwrap_or_default()
        })
    });
    let findings = RwSignal::new(Vec::<Finding>::new());
    api::poll(
        || {
            Some(Resource::Findings {
                before: None,
                limit: 200,
            })
        },
        move |mut answer: Vec<Finding>| {
            answer.sort_by_key(|one| -one.last_at);
            findings.set(answer);
        },
    );
    let title = names::rule(&id);
    view! {
        <Close open/>
        <div class="d1">
            <h2>{title}</h2>
            <div class="mt">
                <p><span>"인시던트"</span><b>{move || rule.with(|rule| rule.as_ref().map(|rule| number(rule.findings)))}</b></p>
                <p><span>"상관분석 중"</span><b>{move || rule.with(|rule| rule.as_ref().map(|rule| number(rule.waiting)))}</b></p>
            </div>
            {move || rule.with(|rule| rule.as_ref().and_then(|rule| rule.skipped.clone()))
                .map(|_| view! { <p class="bad">"상한 초과로 건너뜀"</p> })}
        </div>
        <div class="d2">
            <h3>"조건"</h3>
            <ul class="kinds">
                {move || reads.get().into_iter().map(|id| {
                    let (name, icon) = names::kind(&id);
                    view! { <li><Icon path=icon/>{name}</li> }
                }).collect_view()}
            </ul>
        </div>
        <div class="d3">
            <h3>"추이"</h3>
            <Bars values=Signal::derive(move || rule.with(|rule| rule.as_ref().map(|rule| rule.bars.clone()).unwrap_or_default()))
                color="var(--s3)" height=72 axis=true/>
        </div>
        <div class="d3">
            <h3>"최근 인시던트"</h3>
            <ul class="re">
                {move || findings.with(|findings| {
                    let rows: Vec<_> = findings.iter().filter(|one| one.rule == id && one.merged_into.is_none()).take(5)
                        .map(|one| {
                            let number = one.number;
                            view! {
                                <li><button on:click=move |_| shared.show_finding(number)>
                                    <time>{time(one.last_at)}</time><span>{entity(&one.entity).to_owned()}</span>
                                </button></li>
                            }
                        }).collect();
                    if rows.is_empty() { view! { <li class="no">"없음"</li> }.into_any() } else { rows.into_any() }
                })}
            </ul>
        </div>
    }
}

#[component]
fn KindDetail(id: String, open: RwSignal<Option<Key>>) -> impl IntoView {
    let shared = expect_context::<Shared>();
    let (name, icon) = names::kind(&id);
    let wanted = id.clone();
    let flows = from_overview(move |overview| {
        let flows = overview.flows.iter();
        flows
            .filter(|flow| flow.kind.as_deref().unwrap_or("") == wanted)
            .cloned()
            .collect::<Vec<_>>()
    });
    let flows = Memo::new(move |_| flows.get().unwrap_or_default());
    let kind = id.clone();
    view! {
        <Close open/>
        <div class="d1">
            <h2><Icon path=icon/>{name}</h2>
            <div class="mt">
                <p><span>"이벤트"</span><b>{move || number(flows.with(|flows| flows.iter().map(|flow| flow.events).sum()))}</b></p>
            </div>
            <button class="b" on:click=move |_| shared.show_events(None, Some(kind.clone()))>"이벤트 보기"</button>
        </div>
        <div class="d2">
            <h3>"커넥터"</h3>
            <ul class="kinds">
                {move || flows.with(|flows| flows.iter().map(|flow| {
                    let (name, icon) = names::connector(&flow.connector);
                    view! { <li><Icon path=icon/>{name}<b>{number(flow.events)}</b></li> }
                }).collect_view())}
            </ul>
        </div>
        <div class="d3">
            <h3>"추이"</h3>
            <Bars values=Signal::derive(move || flows.with(|flows| sum(flows.iter().map(|flow| &flow.bars)))) height=72 axis=true/>
        </div>
        <div class="d3">
            <h3>"최근 이벤트"</h3>
            <Recent connector=None kind=Some(id) limit=5/>
        </div>
    }
}

#[component]
fn ConnectorDetail(id: String, open: RwSignal<Option<Key>>) -> impl IntoView {
    let shared = expect_context::<Shared>();
    let (name, icon) = names::connector(&id);
    let label = name.clone();
    let wanted = id.clone();
    let one = from_overview(move |overview| {
        overview
            .connectors
            .iter()
            .find(|one| one.name == wanted)
            .cloned()
    });
    let one = Memo::new(move |_| one.get().flatten());
    let wanted = id.clone();
    let flows = from_overview(move |overview| {
        let flows = overview.flows.iter();
        flows
            .filter(|flow| flow.connector == wanted)
            .cloned()
            .collect::<Vec<_>>()
    });
    let flows = Memo::new(move |_| flows.get().unwrap_or_default());
    let events = move |classified: bool| {
        flows.with(|flows| {
            flows
                .iter()
                .filter(|flow| flow.kind.is_some() == classified)
                .map(|flow| flow.events)
                .sum::<i64>()
        })
    };
    let quarantined = move || one.with(|one| one.as_ref().map_or(0, |one| one.quarantined));
    let silent = move || one.with(|one| one.as_ref().is_some_and(|one| one.silent));
    let stage = move |name: &'static str,
                      count: Signal<i64>,
                      lost: &'static str,
                      lost_count: Signal<i64>,
                      bad: bool| {
        view! {
            <li class:w=move || bad && (lost_count.get() > 0)>
                <b>{name}</b><span>{move || number(count.get())}</span>
                {move || (lost_count.get() > 0).then(|| view! { <small>{lost}" "{number(lost_count.get())}</small> })}
            </li>
        }
    };
    let all = id.clone();
    view! {
        <aside class="drawer" aria-label=label on:click=|event| event.stop_propagation()>
            <div class="dh"><Icon path=icon/><h2>{name}</h2>
                <button aria-label="닫기" on:click=move |_| open.set(None)><Icon path=names::CLOSE/></button>
            </div>
            <div class="ds" class:bad=silent>
                {move || if silent() { view! { <Icon path=names::OFFLINE/>"수신 끊김" }.into_any() }
                    else { view! { <i></i>"수신 중" }.into_any() }}
                <small>{move || one.with(|one| one.as_ref().and_then(|one| one.last_received_at).map(time))}</small>
            </div>
            <h3>"추이"</h3>
            <Bars values=Signal::derive(move || flows.with(|flows| sum(flows.iter().map(|flow| &flow.bars)))) axis=true/>
            <h3>"처리 단계"</h3>
            <ol class="dp">
                {stage("수신", Signal::derive(move || events(true) + events(false) + quarantined()), "", Signal::derive(|| 0), false)}
                {stage("정규화", Signal::derive(move || events(true) + events(false)), "격리", Signal::derive(quarantined), true)}
                {stage("분류", Signal::derive(move || events(true)), "분류 안 됨", Signal::derive(move || events(false)), false)}
            </ol>
            <h3>"이벤트"</h3>
            <ul class="kinds">
                {move || flows.with(|flows| flows.iter().map(|flow| {
                    let (name, icon) = names::kind(flow.kind.as_deref().unwrap_or(""));
                    view! { <li><Icon path=icon/>{name}<b>{number(flow.events)}</b></li> }
                }).collect_view())}
            </ul>
            <h3>"최근 이벤트"</h3>
            <Recent connector=Some(id) kind=None limit=6/>
            <div class="df"><button class="b" on:click=move |_| shared.show_events(Some(all.clone()), None)>"이벤트 보기"</button></div>
        </aside>
    }
}

/// Where a connector, a kind or a rule is in the model.
pub fn key_of(model: &Model, region: Region, id: &str) -> Option<Key> {
    match region {
        Region::Connectors => model
            .connectors
            .iter()
            .position(|one| one.id == id)
            .map(Key::Connector),
        Region::Kinds if id.is_empty() => Some(Key::Unclassified),
        Region::Kinds => model
            .kinds
            .iter()
            .position(|one| one.id == id)
            .map(Key::Kind),
        Region::Rules => model
            .rules
            .iter()
            .position(|one| one.id == id)
            .map(Key::Rule),
        Region::Incidents => None,
    }
}
