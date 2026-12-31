//! The incidents of a state, and one incident with its events.

use leptos::ev;
use leptos::prelude::*;
use leptos::task::spawn_local;

use super::events::{Fields, Severity};
use super::parts::{wanted, Find, Icon, Live, Periods};
use super::Shared;
use crate::api::{self, Incident, IncidentStory, Resource, State, Verdict};
use crate::graph::{Graph, HEIGHT, WIDTH};
use crate::names::{self, STATES, SUBJECTS, VERDICTS};
use crate::text::{actor, entity, length, number, short, target, time};

const LIMIT: u32 = 200;

#[component]
pub fn Incidents() -> impl IntoView {
    let shared = expect_context::<Shared>();
    move || match shared.incident.get() {
        Some(number) => view! { <Detail number/> }.into_any(),
        None => view! { <All/> }.into_any(),
    }
}

#[component]
fn All() -> impl IntoView {
    let shared = expect_context::<Shared>();
    let words = move || wanted(shared.in_incidents);
    // A search looks in every state, to say where there is something.
    let list = Asked::new(move || (words().is_none().then(|| shared.state.get()), words()));
    let count = move |state: State| {
        if words().is_some() {
            return list
                .rows
                .get()
                .map(|rows| number(rows.iter().filter(|one| one.state == state).count() as i64));
        }
        shared.overview.with(|overview| {
            overview.as_ref().map(|overview| {
                let total = &overview.incidents;
                number(match state {
                    State::Waiting => total.waiting,
                    State::Running => total.running,
                    State::Resolved => total.resolved,
                })
            })
        })
    };
    view! {
        <main class="page" id="incidents">
            <header><h1>"인시던트"</h1><Periods/><Find words=shared.in_incidents/><Live/></header>
            <aside>
                {STATES.into_iter().map(|(state, name, class)| view! {
                    <button class="wn" aria-pressed=move || (shared.state.get() == state).to_string()
                        on:click=move |_| shared.state.set(state)>
                        <span><i class=class></i>{name}</span>
                        <b>{move || count(state)}</b>
                    </button>
                }).collect_view()}
            </aside>
            <section><Table list state=Signal::derive(move || Some(shared.state.get()))/></section>
        </main>
    }
}

#[component]
fn Mark(state: State) -> impl IntoView {
    let (name, class) = names::state(state);
    view! { <span class="state"><i class=class></i>{name}</span> }
}

/// Incidents that the server is asked for, the newest first. Resolved ones are
/// those of the period.
#[derive(Clone, Copy)]
struct Asked {
    rows: Memo<Option<Vec<Incident>>>,
    /// Whether the rows are the answer to what is asked now.
    current: Memo<bool>,
}

impl Asked {
    fn new(ask: impl Fn() -> (Option<State>, Option<String>) + Send + Sync + 'static) -> Self {
        let shared = expect_context::<Shared>();
        let ask = Memo::new(move |_| ask());
        let answer = RwSignal::new(None);
        api::poll(
            move || {
                let (state, q) = ask.get();
                Some(Resource::Incidents {
                    state,
                    q,
                    before: None,
                    limit: LIMIT,
                })
            },
            move |rows: Vec<Incident>| {
                let new = Some((ask.get_untracked(), rows));
                if answer.with_untracked(|old| *old != new) {
                    answer.set(new);
                }
            },
        );
        let since = Memo::new(move |_| {
            shared
                .overview
                .with(|overview| overview.as_ref().map_or(0, |overview| overview.since))
        });
        let rows = Memo::new(move |_| {
            let (_, mut rows) = answer.get()?;
            rows.retain(|one| one.state != State::Resolved || one.state_since >= since.get());
            Some(rows)
        });
        let current = Memo::new(move |_| {
            answer.with(|answer| {
                answer
                    .as_ref()
                    .is_some_and(|(asked, _)| *asked == ask.get())
            })
        });
        Self { rows, current }
    }
}

/// The incidents of every state.
#[component]
pub fn List() -> impl IntoView {
    view! { <Table list=Asked::new(|| (None, None)) state=Signal::stored(None)/> }
}

/// Those in a state, or in any.
#[component]
fn Table(list: Asked, state: Signal<Option<State>>) -> impl IntoView {
    let shown = move || {
        let mut rows = list.rows.get().unwrap_or_default();
        rows.retain(|one| state.get().is_none_or(|state| state == one.state));
        rows
    };
    view! {
        <div class="tw cases" class:all=move || state.get().is_none()>
            <div class="tr th">
                <span>"인시던트"</span><span>"대상"</span><span>"심각도"</span>
                {move || state.get().is_none().then(|| view! { <span>"상태"</span> })}
                <span>"이벤트"</span><span>"마지막 이벤트"</span>
            </div>
            // A row that did not change stays, with the focus on it.
            <For each=shown key=Incident::clone let:one>
                <Row one any=state.get_untracked().is_none()/>
            </For>
            {move || (list.current.get() && shown().is_empty()).then(|| view! { <p class="no">"없음"</p> })}
        </div>
    }
}

#[component]
fn Row(one: Incident, any: bool) -> impl IntoView {
    let shared = expect_context::<Shared>();
    let at = one.number;
    let node = NodeRef::<leptos::html::Button>::new();
    if shared.left.get_untracked() == Some(at) {
        shared.left.set(None);
        request_animation_frame(move || {
            if let Some(node) = node.try_get_untracked().flatten() {
                let _ = node.focus();
            }
        });
    }
    let rule = one.rule().to_owned();
    let name = {
        let rule = rule.clone();
        move || shared.rule(&rule)
    };
    let icons = move || {
        shared.model.with(|model| {
            let known = model.rules.iter().find(|one| one.id == rule);
            let icons = known.map(|one| one.icons.clone()).unwrap_or_default();
            icons
                .into_iter()
                .take(3)
                .map(|icon| view! { <i><Icon path=icon/></i> })
                .collect_view()
        })
    };
    view! {
        <button class="tr" node_ref=node on:click=move |_| shared.show_incident(at)>
            <span class="ics"><em class="bundle">{icons}</em><b>{name}</b></span>
            <span>{entity(&one.entity).to_owned()}</span>
            <Severity id=one.severity.clone()/>
            {any.then(|| view! { <Mark state=one.state/> })}
            <span>{number(one.event_count)}</span>
            <span class="u">{time(one.last_at)}</span>
        </button>
    }
}

#[component]
fn Detail(number: i64) -> impl IntoView {
    let shared = expect_context::<Shared>();
    let answer = RwSignal::new(None::<IncidentStory>);
    api::poll(
        move || Some(Resource::Incident { number }),
        move |one: IncidentStory| {
            if answer.with_untracked(|old| old.as_ref() != Some(&one)) {
                answer.set(Some(one));
            }
        },
    );
    let back = move || {
        shared.left.set(Some(number));
        shared.incident.set(None);
    };
    let choosing = RwSignal::new(false);
    let refused = RwSignal::new(None::<&'static str>);
    let escaped = window_event_listener(ev::keydown, move |event| {
        if event.key() != "Escape" {
            return;
        }
        if choosing.get_untracked() {
            choosing.set(false);
        } else {
            back();
        }
    });
    on_cleanup(move || escaped.remove());
    let state = Memo::new(move |_| answer.with(|one| one.as_ref().map(|one| one.incident.state)));
    view! {
        <main class="page" id="incident">
            <header>
                <button class="bk" aria-label="목록으로" on:click=move |_| back()><Icon path=names::BACK/></button>
                <h1>{move || answer.with(|one| one.as_ref().map(|one| shared.rule(one.incident.rule())))}</h1>
                {move || state.get().map(|state| view! { <Mark state/><Steps number state choosing refused/> })}
                <span class="bad" role="alert">{refused}</span>
                <Live/>
            </header>
            {move || answer.get().map(|one| view! { <Story one/> })}
        </main>
    }
}

/// What a person can do with an incident in this state.
#[component]
fn Steps(
    number: i64,
    state: State,
    choosing: RwSignal<bool>,
    /// Why the last change was not made. Stays when the state is another one.
    refused: RwSignal<Option<&'static str>>,
) -> impl IntoView {
    let shared = expect_context::<Shared>();
    let busy = RwSignal::new(false);
    let closed = window_event_listener(ev::click, move |_| choosing.set(false));
    on_cleanup(move || closed.remove());
    let change = move |to: State, verdict: Option<Verdict>| {
        if busy.get_untracked() {
            return;
        }
        busy.set(true);
        choosing.set(false);
        spawn_local(async move {
            let answer = api::change(number, state, to, verdict).await;
            // The page can be closed, or show another state by now.
            let _ = busy.try_set(false);
            let _ = refused.try_set(answer.err().map(api::Problem::text));
            shared.refresh();
        });
    };
    let other = match state {
        State::Waiting => Some((State::Running, "처리 시작")),
        State::Running => Some((State::Waiting, "대기로")),
        State::Resolved => None,
    };
    let (label, class) = match state {
        State::Resolved => ("판정 변경", "b"),
        _ => ("해결", "b p"),
    };
    view! {
        <div class="do">
            {other.map(|(to, name)| view! {
                <button class="b" disabled=busy on:click=move |_| change(to, None)>{name}</button>
            })}
            <button class=class disabled=busy aria-expanded=move || choosing.get().to_string()
                on:click=move |event| { event.stop_propagation(); choosing.update(|open| *open = !*open) }>{label}</button>
            <Show when=move || choosing.get()>
                <div class="pop" on:click=|event| event.stop_propagation()>
                    <h3>"판정"</h3>
                    {VERDICTS.into_iter().map(|(verdict, name)| view! {
                        <button class="b" on:click=move |_| change(State::Resolved, Some(verdict))>{name}</button>
                    }).collect_view()}
                </div>
            </Show>
        </div>
    }
}

/// The events in order, and who acted on what in them.
#[component]
fn Story(one: IncidentStory) -> impl IntoView {
    let shared = expect_context::<Shared>();
    let IncidentStory {
        incident,
        events,
        changes,
    } = one;
    let graph = Graph::new(&events.iter().map(|one| &one.event).collect::<Vec<_>>());
    // Events to point out: the one under the pointer, or those of a node.
    let marked = RwSignal::new(None::<Vec<usize>>);
    let open = RwSignal::new(None::<usize>);
    let away = move |places: &[usize]| {
        marked.with(|marked| {
            marked
                .as_ref()
                .is_some_and(|marked| !places.iter().any(|at| marked.contains(at)))
        })
    };
    let steps = events
        .iter()
        .enumerate()
        .map(|(at, one)| {
            let event = one.event.clone();
            let (name, icon) = shared.kind(event.kind());
            let text = format!("{} → {}", actor(&event), target(&event));
            view! {
                <li class:off=move || away(&[at])>
                    <button class:on=move || open.get() == Some(at)
                        on:mouseenter=move |_| marked.set(Some(vec![at]))
                        on:mouseleave=move |_| marked.set(None)
                        on:click=move |_| open.update(|open| *open = (*open != Some(at)).then_some(at))>
                        <Icon path=icon/>
                        <span><b>{name}</b><small>{text}</small></span>
                        <time>{time(event.occurred_at)}</time>
                    </button>
                    {move || (open.get() == Some(at)).then(|| view! { <Fields event=event.clone()/> })}
                </li>
            }
        })
        .collect_view();

    let edges = graph
        .edges
        .iter()
        .map(|edge| {
            let (from, to) = (&graph.nodes[edge.from], &graph.nodes[edge.to]);
            let mid = f64::midpoint(from.x, to.x);
            let places = edge.events.clone();
            view! {
                <path class="ed" class:off=move || away(&places)
                    stroke-width=(1.0 + (edge.events.len() as f64).sqrt()).min(7.0)
                    d=format!("M{:.0} {:.0}C{mid:.0} {:.0} {mid:.0} {:.0} {:.0} {:.0}", from.x, from.y, from.y, to.y, to.x, to.y)/>
            }
        })
        .collect_view();
    let nodes = graph
        .nodes
        .iter()
        .map(|node| {
            let (_, field, icon) = SUBJECTS[node.field];
            let (places, shown) = (node.events.clone(), node.events.clone());
            view! {
                <g class="nd" class:off=move || away(&places) transform=format!("translate({:.0} {:.0})", node.x, node.y)
                    on:mouseenter=move |_| marked.set(Some(shown.clone()))
                    on:mouseleave=move |_| marked.set(None)>
                    <title>{node.name.clone()}</title>
                    <circle r="21"/>
                    <path class="st" transform="translate(-10 -10) scale(.83)" d=icon/>
                    <text class="t" y="40">{short(&node.name, 150.0)}</text>
                    <text class="s" y="57">{field}</text>
                </g>
            }
        })
        .collect_view();
    let mut kinds: Vec<(&str, i64)> = Vec::new();
    for one in &events {
        match kinds.iter_mut().find(|(kind, _)| *kind == one.event.kind()) {
            Some((_, count)) => *count += 1,
            None => kinds.push((one.event.kind(), 1)),
        }
    }
    let kinds = kinds
        .into_iter()
        .map(|(id, count)| {
            let (name, icon) = shared.kind(id);
            view! { <li><Icon path=icon/>{name}<b>{number(count)}</b></li> }
        })
        .collect_view();
    let log = changes
        .iter()
        .rev()
        .map(|one| {
            let who = if one.actor == "person" { "사람" } else { "상관분석" };
            view! {
                <li>
                    <span>{names::state(one.state).0}{one.verdict.map(|one| format!(", {}", names::verdict(one)))}</span>
                    <small>{who}</small>
                    <time>{time(one.at)}</time>
                </li>
            }
        })
        .collect_view();
    view! {
        <aside><ol class="tl">{steps}</ol></aside>
        <section class="gr">
            <svg viewBox=format!("0 0 {WIDTH} {HEIGHT}") role="img" aria-label="이벤트 관계">{edges}{nodes}</svg>
        </section>
        <aside class="about">
            <dl class="fl">
                <dt>"대상"</dt><dd>{entity(&incident.entity).to_owned()}</dd>
                <dt>"심각도"</dt><dd><Severity id=incident.severity.clone()/></dd>
                {incident.verdict.map(|one| view! { <dt>"판정"</dt><dd>{names::verdict(one)}</dd> })}
                <dt>"시작"</dt><dd>{time(incident.first_at)}</dd>
                <dt>"마지막"</dt><dd>{time(incident.last_at)}</dd>
                <dt>"지속"</dt><dd>{length(incident.last_at - incident.first_at)}</dd>
                {incident.previous.map(|number| view! {
                    <dt>"이전"</dt>
                    <dd><button class="to" on:click=move |_| shared.show_incident(number)>"인시던트 "{number}</button></dd>
                })}
            </dl>
            <h3>"이벤트 "{number(incident.event_count)}</h3>
            <ul class="kinds">{kinds}</ul>
            <h3>"상관분석"</h3>
            <ul class="kinds">{incident.rules.iter().map(|rule| view! { <li>{shared.rule(rule)}</li> }).collect_view()}</ul>
            <h3>"처리 기록"</h3>
            <ol class="log">{log}</ol>
        </aside>
    }
}
