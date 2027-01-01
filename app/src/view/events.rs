//! The events of the period, newest first, narrowed by a search, connector and kind.

use std::collections::{BTreeMap, BTreeSet};

use leptos::ev;
use leptos::prelude::*;
use leptos::task::spawn_local;

use super::parts::{Bars, Icon, Live};
use super::search::{Field, Nothing, Search, Time};
use super::Shared;
use crate::api::{self, Event, Flow, Numbered, Resource};
use crate::data::sum;
use crate::names;
use crate::rows::Rows;
use crate::text::{actor, number, plain, target, time};

const PAGE: u32 = 100;

fn numbered(page: Vec<Numbered>) -> Vec<(i64, Event)> {
    page.into_iter().map(|one| (one.seq, one.event)).collect()
}

#[component]
pub fn Events() -> impl IntoView {
    let shared = expect_context::<Shared>();
    let rows = RwSignal::new(Rows::<Event>::default());
    let table = NodeRef::<leptos::html::Div>::new();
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
    // Whoever reads is at a place: nothing moves until they ask for it.
    let reading = move || {
        let scrolled = || {
            let table = table.try_get_untracked().flatten();
            table.is_some_and(|table| table.scroll_top() > 0)
        };
        open.get_untracked().is_some() || scrolled()
    };
    let to_top = move || {
        if let Some(table) = table.try_get_untracked().flatten() {
            table.set_scroll_top(0);
        }
    };
    api::poll(
        move || Some(ask(None)),
        move |page: Vec<Numbered>| {
            let changed = !answered.get_untracked();
            answered.set(true);
            rows.update(|rows| {
                if changed {
                    rows.clear();
                }
                let full = page.len() == PAGE as usize;
                rows.take(numbered(page), full, !changed && reading());
            });
            if changed {
                to_top();
            }
        },
    );
    let newest = move |_| {
        open.set(None);
        rows.update(Rows::join);
        to_top();
    };
    let older = move |_| {
        let Some(first) = rows.with_untracked(|rows| rows.shown.keys().next().copied()) else {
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
            if untrack(|| loading.try_get_untracked().is_none() || ask(Some(first)) != resource) {
                return;
            }
            shared.problem.set(answer.as_ref().err().copied());
            if let Ok(page) = answer {
                let full = page.len() == PAGE as usize;
                rows.update(|rows| rows.older(numbered(page), full));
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
        let asset = shared.in_events.asset_field();
        vec![asset, Field::severity("심각도")]
    });
    view! {
        <main class="page" id="events">
            <header><h1>"이벤트"</h1><Search sought=shared.in_events fields dated=Signal::stored(Time::Usual)/><Live/></header>
            <aside>
                <Facet title="커넥터" flows chosen=shared.connector other=shared.kind connector=true/>
                <Facet title="유형" flows chosen=shared.kind other=shared.connector connector=false/>
            </aside>
            <section>
                <div class="hs">
                    <b>{move || known.with(Option::is_some).then(|| number(bars.with(|bars| bars.iter().sum())))}</b>
                    <Bars values=bars height=64 axis=true/>
                </div>
                <div class="tw" node_ref=table>
                    <div class="tr th"><span>"시각"</span><span>"유형"</span><span>"누가"</span><span class="nw">"대상"
                            {move || rows.with(Rows::waiting).map(|(count, above)| view! {
                                <button on:click=newest>"새 이벤트 "{number(count as i64)}{if above { "건 이상" } else { "건" }}</button>
                            })}
                        </span><span>"심각도"</span></div>
                    <For each=move || rows.with(|rows| rows.shown.keys().rev().copied().collect::<Vec<_>>()) key=|seq| *seq let:seq>
                        {rows.with_untracked(|rows| rows.shown.get(&seq).cloned()).map(|event| view! { <Line seq event open/> })}
                    </For>
                    {move || (answered.get() && rows.with(|rows| rows.shown.is_empty())).then(|| view! { <Nothing narrowed clear/> })}
                    <Show when=move || rows.with(|rows| rows.more)>
                        <button class="b more" disabled=loading on:click=older>"더 보기"</button>
                    </Show>
                </div>
            </section>
        </main>
    }
}

/// Values that a column has before it is unfolded.
const FEW: usize = 8;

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
    let whole = RwSignal::new(false);
    // At least two are folded: the button takes the room of one.
    let folded = Memo::new(move |_| {
        rows.with(|rows| {
            let keep = |id: &String| chosen.with(|chosen| chosen.as_ref() == Some(id));
            let rest = rows.iter().skip(FEW).filter(|(id, _)| !keep(id));
            let rest: BTreeSet<_> = rest.map(|(id, _)| id.clone()).collect();
            if rest.len() > 1 {
                rest
            } else {
                BTreeSet::new()
            }
        })
    });
    let shown = move || {
        let mut rows = rows.get();
        if !whole.get() {
            folded.with(|folded| rows.retain(|(id, _)| !folded.contains(id)));
        }
        rows
    };
    view! {
        <Show when=move || rows.with(|rows| !rows.is_empty())><h3>{title}</h3></Show>
        {move || shown().into_iter().map(|(id, count)| {
            let (name, icon) = if connector { shared.connector(&id) } else { shared.kind(&id) };
            let pressed = chosen.with(|chosen| chosen.as_ref() == Some(&id));
            view! {
                <button class="fa" aria-pressed=pressed.to_string()
                    on:click=move |_| chosen.set((!pressed).then(|| id.clone()))>
                    <Icon path=icon/><span>{name}</span><small>{number(count)}</small>
                </button>
            }
        }).collect_view()}
        {move || folded.with(|folded| !folded.is_empty()).then(|| view! {
            <button class="fa rest" aria-expanded=move || whole.get().to_string() on:click=move |_| whole.update(|whole| *whole = !*whole)>
                <Icon path=names::MORE/><span>{move || if whole.get() { "접기".to_owned() } else { format!("그 외 {}개", folded.with(BTreeSet::len)) }}</span>
            </button>
        })}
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
