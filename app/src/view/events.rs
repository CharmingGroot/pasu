//! The events of the period, newest first, narrowed by a search, connector and kind.

use std::collections::BTreeMap;

use leptos::ev;
use leptos::prelude::*;
use leptos::task::spawn_local;

use super::parts::{Bars, Icon, Live};
use super::search::{Field, Nothing, Search};
use super::Shared;
use crate::api::{self, Event, Flow, Numbered, Resource};
use crate::data::sum;
use crate::names;
use crate::text::{actor, number, plain, target, time};

const PAGE: u32 = 100;

#[component]
pub fn Events() -> impl IntoView {
    let shared = expect_context::<Shared>();
    let events = RwSignal::new(BTreeMap::<i64, Event>::new());
    let more = RwSignal::new(false);
    let answered = RwSignal::new(false);
    let loading = RwSignal::new(false);
    let open = RwSignal::new(None::<i64>);
    let escaped = window_event_listener(ev::keydown, move |event| {
        if event.key() == "Escape" && !shared.filtering.get_untracked() {
            open.set(None);
        }
    });
    on_cleanup(move || escaped.remove());
    let ask = move |before: Option<i64>| Resource::Events {
        connector: shared.connector.get(),
        kind: shared.kind.get(),
        period: shared.period.get(),
        severity: shared.in_events.values("severity"),
        q: shared.in_events.words(),
        asset: shared.in_events.values("asset"),
        before,
        limit: PAGE,
    };
    Effect::new(move |_| {
        shared.connector.track();
        shared.kind.track();
        shared.period.track();
        shared.in_events.track();
        // The old rows stay until there are new ones.
        answered.set(false);
        open.set(None);
    });
    api::poll(
        move || Some(ask(None)),
        move |page: Vec<Numbered>| {
            let full = page.len() == PAGE as usize;
            let changed = !answered.get_untracked();
            answered.set(true);
            events.update(|events| {
                // More new events than one page: the older ones no longer join.
                let joins = page.last().is_none_or(|last| {
                    events
                        .keys()
                        .next_back()
                        .is_some_and(|newest| *newest >= last.seq)
                });
                if changed || !joins || events.is_empty() {
                    events.clear();
                    more.set(full);
                }
                events.extend(page.into_iter().map(|one| (one.seq, one.event)));
            });
        },
    );
    let older = move |_| {
        let Some(first) = events.with_untracked(|events| events.keys().next().copied()) else {
            return;
        };
        if loading.get_untracked() || !answered.get_untracked() {
            return;
        }
        loading.set(true);
        let resource = untrack(|| ask(Some(first)));
        spawn_local(async move {
            let answer = api::read::<Vec<Numbered>>(&resource).await;
            loading.try_set(false);
            if untrack(|| events.try_get_untracked().is_none() || ask(Some(first)) != resource) {
                return;
            }
            shared.problem.set(answer.as_ref().err().copied());
            if let Ok(page) = answer {
                more.set(page.len() == PAGE as usize);
                events.update(|events| {
                    events.extend(page.into_iter().map(|one| (one.seq, one.event)))
                });
            }
        });
    };

    let fits = move |connector: &str, kind: Option<&str>| {
        shared
            .connector
            .with(|wanted| wanted.as_deref().is_none_or(|wanted| wanted == connector))
            && shared.kind.with(|wanted| {
                wanted
                    .as_deref()
                    .is_none_or(|wanted| wanted == kind.unwrap_or(""))
            })
    };
    // What was searched for, or everything as the overview has it.
    let found = RwSignal::new(None::<Vec<Flow>>);
    api::poll(
        move || {
            shared.in_events.any().then(|| Resource::Flows {
                period: shared.period.get(),
                severity: shared.in_events.values("severity"),
                q: shared.in_events.words(),
                asset: shared.in_events.values("asset"),
            })
        },
        move |flows| found.set(Some(flows)),
    );
    Effect::new(move |_| {
        if !shared.in_events.any() {
            found.set(None);
        }
    });
    // Before the answer: what was there, but never everything as if it was found.
    let known = Memo::new(move |before: Option<&Option<Vec<Flow>>>| {
        if shared.in_events.any() {
            return found.get().or_else(|| before.cloned().flatten());
        }
        shared
            .overview
            .with(|overview| overview.as_ref().map(|overview| overview.flows.clone()))
    });
    let flows = Memo::new(move |_| known.get().unwrap_or_default());
    let bars = Memo::new(move |_| {
        flows.with(|flows| {
            sum(flows
                .iter()
                .filter(|flow| fits(&flow.connector, flow.kind.as_deref()))
                .map(|flow| &flow.bars))
        })
    });
    let narrowed = Signal::derive(move || {
        let chosen = |one: RwSignal<Option<String>>| one.with(Option::is_some);
        shared.in_events.any()
            || shared.hurried()
            || chosen(shared.connector)
            || chosen(shared.kind)
    });
    let clear = move || {
        shared.in_events.clear();
        shared.connector.set(None);
        shared.kind.set(None);
        shared.take_time();
    };
    let fields = Signal::derive(move || {
        let asset = Field {
            id: "asset",
            name: "자산",
            choices: shared.about.get().into_iter().collect(),
        };
        vec![asset, Field::severity("심각도")]
    });
    view! {
        <main class="page" id="events">
            <header><h1>"이벤트"</h1><Search sought=shared.in_events fields dated=Signal::derive(|| true)/><Live/></header>
            <aside>
                <Facet title="커넥터" flows chosen=shared.connector other=shared.kind connector=true/>
                <Facet title="유형" flows chosen=shared.kind other=shared.connector connector=false/>
            </aside>
            <section>
                <div class="hs">
                    <b>{move || known.with(Option::is_some).then(|| number(bars.with(|bars| bars.iter().sum())))}</b>
                    <Bars values=bars height=64 axis=true/>
                </div>
                <div class="tw">
                    <div class="tr th"><span>"시각"</span><span>"유형"</span><span>"누가"</span><span>"대상"</span><span>"심각도"</span></div>
                    <For each=move || events.with(|events| events.keys().rev().copied().collect::<Vec<_>>()) key=|seq| *seq let:seq>
                        {events.with_untracked(|events| events.get(&seq).cloned()).map(|event| view! { <Line seq event open/> })}
                    </For>
                    {move || (answered.get() && events.with(BTreeMap::is_empty)).then(|| view! { <Nothing narrowed clear/> })}
                    <Show when=move || more.get()>
                        <button class="b more" disabled=loading on:click=older>"더 보기"</button>
                    </Show>
                </div>
            </section>
        </main>
    }
}

/// Values of one column with their number of events. Pressing one again clears it.
#[component]
fn Facet(
    title: &'static str,
    flows: Memo<Vec<Flow>>,
    chosen: RwSignal<Option<String>>,
    other: RwSignal<Option<String>>,
    connector: bool,
) -> impl IntoView {
    let shared = expect_context::<Shared>();
    let rows = Memo::new(move |_| {
        let mut counts: BTreeMap<String, i64> = BTreeMap::new();
        flows.with(|flows| {
            for flow in flows {
                let kind = flow.kind.clone().unwrap_or_default();
                let (own, others) = if connector {
                    (flow.connector.clone(), kind)
                } else {
                    (kind, flow.connector.clone())
                };
                if other.with(|other| other.as_ref().is_none_or(|other| *other == others)) {
                    *counts.entry(own).or_default() += flow.events;
                }
            }
        });
        if let Some(chosen) = chosen.get() {
            counts.entry(chosen).or_default();
        }
        let mut rows: Vec<_> = counts.into_iter().collect();
        rows.sort_by_key(|(id, count)| (id.is_empty(), -count));
        rows
    });
    view! {
        <Show when=move || rows.with(|rows| !rows.is_empty())><h3>{title}</h3></Show>
        {move || rows.get().into_iter().map(|(id, count)| {
            let (name, icon) = if connector { shared.connector(&id) } else { shared.kind(&id) };
            let pressed = chosen.with(|chosen| chosen.as_ref() == Some(&id));
            view! {
                <button class="fa" aria-pressed=pressed.to_string()
                    on:click=move |_| chosen.set((!pressed).then(|| id.clone()))>
                    <Icon path=icon/><span>{name}</span><small>{number(count)}</small>
                </button>
            }
        }).collect_view()}
    }
}

#[component]
pub fn Severity(id: String) -> impl IntoView {
    let (name, level) = names::severity(&id);
    view! { <span class=format!("sv v{level}")><i></i>{name}</span> }
}

#[component]
fn Line(seq: i64, event: Event, open: RwSignal<Option<i64>>) -> impl IntoView {
    let shared = expect_context::<Shared>();
    let (name, icon) = shared.kind(event.kind());
    let shown = move || open.get() == Some(seq);
    let (who, what) = (actor(&event).to_owned(), target(&event));
    let severity = event.severity.clone();
    view! {
        <button class="tr" class:on=shown aria-expanded=move || shown().to_string()
            on:click=move |_| open.update(|open| *open = (*open != Some(seq)).then_some(seq))>
            <span class="u">{time(event.occurred_at)}</span>
            <span class="ics"><Icon path=icon/>{name}</span>
            <span>{who}</span>
            <span>{what}</span>
            <Severity id=severity/>
        </button>
        {move || shown().then(|| view! { <Fields event=event.clone()/> })}
    }
}

#[component]
pub fn Fields(event: Event) -> impl IntoView {
    let shared = expect_context::<Shared>();
    let techniques = event
        .class
        .as_ref()
        .map(|class| class.techniques.join(", "))
        .filter(|text| !text.is_empty());
    let subjects = names::SUBJECTS.iter().filter_map(|(field, name, _)| {
        Some(((*name).to_owned(), event.subject(field)?.to_owned()))
    });
    let values = event
        .values
        .iter()
        .map(|(name, value)| (names::field(name).to_owned(), plain(value)));
    let rows: Vec<_> = [("커넥터".to_owned(), shared.connector(&event.connector).0)]
        .into_iter()
        .chain(techniques.map(|text| ("ATT&CK 기법".to_owned(), text)))
        .chain(subjects)
        .chain(values)
        .collect();
    view! {
        <dl class="fl">{rows.into_iter().map(|(name, value)| view! { <dt>{name}</dt><dd>{value}</dd> }).collect_view()}</dl>
    }
}
