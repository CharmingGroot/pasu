//! The main screen: what arrives, what it is and what the rules make of it.

use std::time::Duration;

use leptos::ev;
use leptos::prelude::*;

use super::flows::{Act, Flows};
use super::incidents::List;
use super::moving::{calm, on_leave, rolling, Moving, Spread};
use super::parts::{Bars, Icon, Live, Recent};
use super::search::Dated;
use super::Shared;
use crate::api::{self, Incident, Overview, Resource};
use crate::data::sum;
use crate::layout::{columns, Frame, Key, Layout, Region};
use crate::names;
use crate::text::{entity, number, time};
use crate::web::{Node, Stage};

/// Heights of the parts above and below the lists, as in the styles.
const AROUND: f64 = 72.0 + 208.0;
const AROUND_LOW: f64 = 60.0 + 168.0;
const LOW: f64 = 760.0;
const RAIL: f64 = 64.0;
/// How long the list of incidents takes to open. The same as in the styles.
const TURN: Duration = Duration::from_millis(480);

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
        if event.key() == "Escape" && !shared.filtering.get_untracked() {
            if open.get_untracked().is_some() {
                open.set(None);
            } else if wide.get_untracked() == Some(Region::Incidents)
                && shared.group.get_untracked().is_some()
            {
                shared.group.set(None);
            } else {
                wide.set(None);
            }
        }
    });
    on_cleanup(move || {
        resized.remove();
        escaped.remove();
    });

    let target = Memo::new(move |_| model.with(|model| Layout::new(model, frame.get())));
    let still = Signal::derive(move || wide.get().is_some());
    let Moving { moment, layout } = Moving::new(target, frame, still);
    // Incidents are a list. The other regions are parts of one picture, which
    // stays and gives the open one more room.
    let list = Memo::new(move |_| wide.get() == Some(Region::Incidents));
    let opened = Signal::derive(move || wide.get().filter(|one| *one != Region::Incidents));
    let act = Act {
        hover,
        open,
        wide,
        frame,
        layout,
        outs: super::flows::outs(layout, moment),
        moment,
        spread: Spread::new(frame, opened),
    };
    on_leave(move || hover.set(None));
    Effect::new(move |_| {
        wide.track();
        hover.set(None);
    });
    // While the list opens or closes, the lines and the list are both there.
    let shown = RwSignal::new(false);
    let turning = RwSignal::new(None::<bool>);
    let turn = StoredValue::new(0_u32);
    Effect::new(move |before: Option<bool>| {
        let now = list.get();
        if before.is_none_or(|before| before == now) {
            return now;
        }
        if now || calm() {
            shown.set(now);
        }
        if calm() {
            return now;
        }
        turning.set(Some(now));
        turn.update_value(|turn| *turn = turn.wrapping_add(1));
        let mine = turn.get_value();
        set_timeout(
            move || {
                if turn.try_get_value() == Some(mine) {
                    turning.set(None);
                    shown.set(list.get_untracked());
                }
            },
            TURN,
        );
        now
    });
    let lines = Memo::new(move |_| !shown.get() || turning.get().is_some());
    let side = move || format!("{:.0}px", columns(frame.get().width, None).incidents);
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
                <Dated/>
                <Live/>
            </header>
            <div class="flow" class:grow=move || turning.get() == Some(true) class:shrink=move || turning.get() == Some(false)
                style=("--l", side)>
                {move || lines.get().then(|| view! { <Flows act/> })}
                {move || shown.get().then(|| view! {
                    <div class="table">
                        // Where the other regions have theirs.
                        <button class="fold" aria-label="인시던트 접기" aria-pressed="true"
                            on:click=move |event| { event.stop_propagation(); wide.set(None) }><Icon path=names::NARROW/></button>
                        <List/>
                    </div>
                })}
            </div>
            <footer class:on=move || matches!(open.get(), Some(Key::Rule(_) | Key::Kind(_) | Key::Unclassified)) on:click=|event| event.stop_propagation()>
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
    let found = bars(|one| one.incidents.bars.clone());
    let one = move |name: &'static str, values: Memo<Vec<i64>>, color: &'static str| {
        let total = rolling(Signal::derive(move || {
            values.with(|values| values.iter().sum())
        }));
        view! {
            <div class="me">
                <span>{name}</span>
                <b>{move || number(total.get())}</b>
                <Bars values color/>
            </div>
        }
    };
    view! {
        {one("이벤트", all, "var(--sub)")}
        {one("분류된 이벤트", classified, "var(--text)")}
        {one("인시던트", found, "var(--inc)")}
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
    let incidents = RwSignal::new(Vec::<Incident>::new());
    api::poll(
        || Some(Resource::incidents(None, 200)),
        move |answer| incidents.set(answer),
    );
    let title = shared.rule(&id);
    let own = Node::new(Stage::Rule, &id);
    view! {
        <Close open/>
        <div class="d1">
            <h2>{title}</h2>
            <div class="mt">
                <p><span>"결과"</span><b>{move || rule.with(|rule| rule.as_ref().map(|rule| number(rule.findings)))}</b></p>
                <p><span>"상관분석 중"</span><b>{move || rule.with(|rule| rule.as_ref().map(|rule| number(rule.waiting)))}</b></p>
            </div>
            {move || rule.with(|rule| rule.as_ref().and_then(|rule| rule.skipped.clone()))
                .map(|_| view! { <p class="bad">"상한 초과로 건너뜀"</p> })}
            <button class="b" on:click=move |_| shared.show_setup(own.clone())>"상관분석 관리"</button>
        </div>
        <div class="d2">
            <h3>"조건"</h3>
            <ul class="kinds">
                {move || reads.get().into_iter().map(|id| {
                    let (name, icon) = shared.kind(&id);
                    view! { <li><Icon path=icon/>{name}</li> }
                }).collect_view()}
            </ul>
        </div>
        <div class="d3">
            <h3>"추이"</h3>
            <Bars values=Signal::derive(move || rule.with(|rule| rule.as_ref().map(|rule| rule.bars.clone()).unwrap_or_default()))
                color="var(--inc)" height=72 axis=true/>
        </div>
        <div class="d3">
            <h3>"최근 인시던트"</h3>
            <ul class="re">
                {move || incidents.with(|incidents| {
                    let rows: Vec<_> = incidents.iter().filter(|one| one.rules.contains(&id)).take(5)
                        .map(|one| {
                            let number = one.number;
                            view! {
                                <li><button on:click=move |_| shared.show_incident(number)>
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
    let (name, icon) = shared.kind(&id);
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
    let own = Node::new(Stage::Kind, &id);
    view! {
        <Close open/>
        <div class="d1">
            <h2><Icon path=icon/>{name}</h2>
            <div class="mt">
                <p><span>"이벤트"</span><b>{move || number(flows.with(|flows| flows.iter().map(|flow| flow.events).sum()))}</b></p>
            </div>
            <button class="b" on:click=move |_| shared.show_events(None, Some(kind.clone()))>"이벤트 보기"</button>
            {(!own.id.is_empty()).then(|| view! { <button class="b" on:click=move |_| shared.show_setup(own.clone())>"유형 관리"</button> })}
        </div>
        <div class="d2">
            <h3>"커넥터"</h3>
            <ul class="kinds">
                {move || flows.with(|flows| flows.iter().map(|flow| {
                    let (name, icon) = shared.connector(&flow.connector);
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
    let (name, icon) = shared.connector(&id);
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
    let (all, own) = (id.clone(), id.clone());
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
            {move || one.with(|one| one.as_ref().and_then(|one| one.held.clone())).map(|held| view! {
                <div class="ds bad"><Icon path=names::STOPPED/>"전송 대기"
                    <small>{names::reason(&held.reason)}", "{time(held.since)}"부터"</small></div>
            })}
            <h3>"추이"</h3>
            <Bars values=Signal::derive(move || flows.with(|flows| sum(flows.iter().map(|flow| &flow.bars)))) axis=true/>
            <h3>"처리 단계"</h3>
            <ol class="dp">
                {stage("수신", Signal::derive(move || events(true) + events(false) + quarantined()), "", Signal::derive(|| 0), false)}
                {stage("정규화", Signal::derive(move || events(true) + events(false)), "변환 실패", Signal::derive(quarantined), true)}
                {stage("분류", Signal::derive(move || events(true)), "분류 안 됨", Signal::derive(move || events(false)), false)}
            </ol>
            <h3>"이벤트"</h3>
            <ul class="kinds">
                {move || flows.with(|flows| flows.iter().map(|flow| {
                    let (name, icon) = shared.kind(flow.kind.as_deref().unwrap_or(""));
                    view! { <li><Icon path=icon/>{name}<b>{number(flow.events)}</b></li> }
                }).collect_view())}
            </ul>
            <h3>"최근 이벤트"</h3>
            <Recent connector=Some(id) kind=None limit=6/>
            <div class="da"><button class="b" on:click=move |_| shared.show_events(Some(all.clone()), None)>"이벤트 보기"</button>
                <button class="b" on:click=move |_| shared.show_setup(Node::new(Stage::Connector, &own))>"커넥터 설정"</button></div>
        </aside>
    }
}
