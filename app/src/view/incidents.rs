//! What the rules found, and one finding with its events.

use leptos::ev;
use leptos::prelude::*;

use super::events::{Fields, Severity};
use super::parts::{Icon, Live};
use super::Shared;
use crate::api::{self, Finding, FindingEvents, Resource};
use crate::graph::{Graph, HEIGHT, WIDTH};
use crate::names::{self, SUBJECTS};
use crate::text::{actor, entity, length, number, short, target, time};

const LIMIT: u32 = 200;

#[component]
pub fn Incidents() -> impl IntoView {
    let shared = expect_context::<Shared>();
    move || match shared.finding.get() {
        Some(number) => view! { <Detail number/> }.into_any(),
        None => view! { <All/> }.into_any(),
    }
}

#[component]
fn All() -> impl IntoView {
    let state = RwSignal::new(0_usize);
    let count = RwSignal::new(0_usize);
    view! {
        <main class="page" id="incidents">
            <header><h1>"인시던트"</h1><Live/></header>
            <aside>
                {["대기", "실행 중", "해결"].into_iter().enumerate().map(|(at, name)| view! {
                    <button class="wn" aria-pressed=move || (state.get() == at).to_string() on:click=move |_| state.set(at)>
                        <span><i class=["w", "r", "d"][at]></i>{name}</span>
                        <b>{move || number(if at == 0 { count.get() as i64 } else { 0 })}</b>
                    </button>
                }).collect_view()}
            </aside>
            <section>
                // Until the server keeps incidents, every result waits.
                <div class:gone=move || state.get() != 0><List count/></div>
                <Show when=move || state.get() != 0><p class="no">"없음"</p></Show>
            </section>
        </main>
    }
}

/// Findings, the newest first.
#[component]
pub fn List(#[prop(optional)] count: Option<RwSignal<usize>>) -> impl IntoView {
    let shared = expect_context::<Shared>();
    let findings = RwSignal::new(None::<Vec<Finding>>);
    api::poll(
        || {
            Some(Resource::Findings {
                before: None,
                limit: LIMIT,
            })
        },
        move |mut answer: Vec<Finding>| {
            answer.retain(|one| one.merged_into.is_none());
            answer.sort_by_key(|one| -one.last_at);
            if let Some(count) = count {
                count.set(answer.len());
            }
            findings.set(Some(answer));
        },
    );
    let icons = move |rule: &str| {
        shared.model.with(|model| {
            model
                .rules
                .iter()
                .find(|one| one.id == rule)
                .map(|one| one.icons.clone())
                .unwrap_or_default()
        })
    };
    view! {
        <div class="tw cases">
            <div class="tr th"><span>"규칙"</span><span>"대상"</span><span>"이벤트"</span><span>"마지막 이벤트"</span></div>
            {move || findings.with(|findings| {
                let Some(findings) = findings else { return ().into_any() };
                if findings.is_empty() {
                    return view! { <p class="no">"없음"</p> }.into_any();
                }
                findings.iter().map(|one| {
                    let at = one.number;
                    view! {
                        <button class="tr" on:click=move |_| shared.show_finding(at)>
                            <span class="ics">
                                <em class="bundle">{icons(&one.rule).into_iter().take(3).map(|icon| view! { <i><Icon path=icon/></i> }).collect_view()}</em>
                                <b>{shared.rule(&one.rule)}</b>
                            </span>
                            <span>{entity(&one.entity).to_owned()}</span>
                            <span>{number(one.event_count)}</span>
                            <span class="u">{time(one.last_at)}</span>
                        </button>
                    }
                }).collect_view().into_any()
            })}
        </div>
    }
}

#[component]
fn Detail(number: i64) -> impl IntoView {
    let shared = expect_context::<Shared>();
    let answer = RwSignal::new(None::<FindingEvents>);
    api::poll(
        move || Some(Resource::Finding { number }),
        move |one: FindingEvents| {
            if answer.with_untracked(|old| old.as_ref() != Some(&one)) {
                answer.set(Some(one));
            }
        },
    );
    let back = move || shared.finding.set(None);
    let escaped = window_event_listener(ev::keydown, move |event| {
        if event.key() == "Escape" {
            back();
        }
    });
    on_cleanup(move || escaped.remove());
    view! {
        <main class="page" id="incident">
            <header>
                <button class="bk" aria-label="목록으로" on:click=move |_| back()><Icon path=names::BACK/></button>
                <h1>{move || answer.with(|one| one.as_ref().map(|one| shared.rule(&one.finding.rule)))}</h1>
                <Live/>
            </header>
            {move || answer.get().map(|one| view! { <Story one/> })}
        </main>
    }
}

/// The events in order, and who acted on what in them.
#[component]
fn Story(one: FindingEvents) -> impl IntoView {
    let shared = expect_context::<Shared>();
    let FindingEvents { finding, events } = one;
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
    // The times of a finding are those of its results, not of all its events.
    let times = events.iter().map(|one| one.event.occurred_at);
    let first = times.clone().min().unwrap_or(finding.first_at);
    let last = times.max().unwrap_or(finding.last_at).max(finding.last_at);
    let highest = events
        .iter()
        .map(|one| &one.event.severity)
        .max_by_key(|id| names::severity(id).1)
        .cloned();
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
    view! {
        <aside><ol class="tl">{steps}</ol></aside>
        <section class="gr">
            <svg viewBox=format!("0 0 {WIDTH} {HEIGHT}") role="img" aria-label="이벤트 관계">{edges}{nodes}</svg>
        </section>
        <aside class="about">
            <dl class="fl">
                <dt>"상태"</dt><dd>"대기"</dd>
                <dt>"대상"</dt><dd>{entity(&finding.entity).to_owned()}</dd>
                <dt>"심각도"</dt><dd>{highest.map(|id| view! { <Severity id/> })}</dd>
                <dt>"시작"</dt><dd>{time(first)}</dd>
                <dt>"마지막"</dt><dd>{time(last)}</dd>
                <dt>"지속"</dt><dd>{length(last - first)}</dd>
            </dl>
            <h3>"이벤트 "{number(finding.event_count)}</h3>
            <ul class="kinds">{kinds}</ul>
        </aside>
    }
}
