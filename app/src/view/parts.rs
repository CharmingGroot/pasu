//! Small parts that several screens use.

use std::time::Duration;

use leptos::html::Input;
use leptos::leptos_dom::helpers::TimeoutHandle;
use leptos::prelude::*;

use super::Shared;
use crate::api::{Numbered, Period, Resource};
use crate::text::{actor, clock, day, number, target, time};
use crate::{api, names};

#[component]
pub fn Icon(#[prop(into)] path: Signal<&'static str>) -> impl IntoView {
    view! { <svg class="i" viewBox="0 0 24 24" aria-hidden="true"><path d=path/></svg> }
}

/// The sign of the project.
#[component]
pub fn Mark(size: u32) -> impl IntoView {
    view! {
        <svg class="mark" viewBox="0 0 64 64" width=size height=size aria-label="pasu" role="img">
            <rect x=".5" y=".5" width="63" height="63" rx="13" fill="#1b1e21" stroke="#454a50"/>
            <path fill="#f4f3ed" fill-rule="evenodd" d="M15 12h26l10 10v13L41 45H29v-9h8l5-5v-5l-5-5H15z"/>
            <path fill="#ffa552" d="M15 26h21l-5 5h-7v17l-9 6z"/>
        </svg>
    }
}

#[component]
pub fn Periods() -> impl IntoView {
    let shared = expect_context::<Shared>();
    let one = move |period: Period, name: &'static str| {
        view! {
            <button aria-pressed=move || (shared.period.get() == period).to_string()
                on:click=move |_| shared.period.set(period)>{name}</button>
        }
    };
    view! {
        <div class="pd">
            {one(Period::Hour, "1시간")}
            {one(Period::Day, "24시간")}
            {one(Period::Week, "7일")}
        </div>
    }
}

/// How long after the last key a search begins.
const PAUSE: Duration = Duration::from_millis(250);

/// The field for words, the same in every list. `words` has no spaces around
/// it and is empty for everything.
#[component]
pub fn Find(words: RwSignal<String>) -> impl IntoView {
    let field = NodeRef::<Input>::new();
    let typed = RwSignal::new(!words.with_untracked(String::is_empty));
    let waiting = StoredValue::new(None::<TimeoutHandle>);
    let value = move || {
        field
            .get_untracked()
            .map(|field| field.value())
            .unwrap_or_default()
    };
    let stop = move || {
        if let Some(Some(handle)) = waiting.try_update_value(Option::take) {
            handle.clear();
        }
    };
    let search = move || {
        stop();
        let new = value().trim().to_owned();
        if words.with_untracked(|words| *words != new) {
            words.set(new);
        }
    };
    let clear = move || {
        if let Some(field) = field.get_untracked() {
            field.set_value("");
            let _ = field.focus();
        }
        typed.set(false);
        search();
    };
    // Another part of the page can change the words. What is typed is left
    // alone, as a syllable can be unfinished.
    Effect::new(move |_| {
        let words = words.get();
        if let Some(field) = field.get() {
            if field.value().trim() != words {
                typed.set(!words.is_empty());
                field.set_value(&words);
            }
        }
    });
    on_cleanup(stop);
    view! {
        <div class="find" role="search">
            <Icon path=names::FIND/>
            <input type="text" node_ref=field aria-label="검색" placeholder="검색" maxlength="200"
                spellcheck="false" autocomplete="off"
                on:input=move |_| {
                    typed.set(!value().is_empty());
                    stop();
                    waiting.set_value(set_timeout_with_handle(search, PAUSE).ok());
                }
                on:keydown=move |event| match event.key().as_str() {
                    "Enter" if !event.is_composing() => search(),
                    "Escape" => {
                        // The page would close what is open.
                        event.stop_propagation();
                        if typed.get_untracked() {
                            clear();
                        } else if let Some(field) = field.get_untracked() {
                            let _ = field.blur();
                        }
                    }
                    _ => {}
                }/>
            <Show when=move || typed.get()>
                <button aria-label="지우기" on:click=move |_| clear()><Icon path=names::CLOSE/></button>
            </Show>
        </div>
    }
}

/// The words as a request has them.
pub fn wanted(words: RwSignal<String>) -> Option<String> {
    Some(words.get()).filter(|words| !words.is_empty())
}

/// How fresh the numbers are, or why they are not.
#[component]
pub fn Live() -> impl IntoView {
    let shared = expect_context::<Shared>();
    let problem = move || shared.problem.get();
    view! {
        <button class="lv" class:bad=move || problem().is_some()
            aria-pressed=move || shared.live.get().to_string()
            on:click=move |event| {
                event.stop_propagation();
                shared.live.update(|live| *live = !*live);
            }>
            {move || {
                // A new element restarts the ring.
                shared.tick.track();
                match (problem(), shared.live.get()) {
                    (Some(_), _) => view! { <Icon path=names::OFFLINE/> }.into_any(),
                    (None, live) => view! {
                        <svg class="ring" class:go=live viewBox="0 0 16 16" aria-hidden="true">
                            <circle cx="8" cy="8" r="6"/><circle class="r" cx="8" cy="8" r="6" pathLength="1"/>
                        </svg>
                    }.into_any(),
                }
            }}
            {move || match (problem(), shared.live.get()) {
                (Some(problem), _) => problem.text(),
                (None, true) => "5초마다 갱신",
                (None, false) => "갱신 멈춤",
            }}
        </button>
    }
}

/// Bars over the period of the overview.
#[component]
pub fn Bars(
    #[prop(into)] values: Signal<Vec<i64>>,
    #[prop(default = "var(--sub)")] color: &'static str,
    #[prop(default = 56)] height: u32,
    #[prop(default = false)] axis: bool,
) -> impl IntoView {
    let shared = expect_context::<Shared>();
    let hover = RwSignal::new(None::<usize>);
    let place = RwSignal::new((0.0, 0.0));
    let time_of = move |at: usize| {
        shared.overview.with(|overview| {
            let Some(overview) = overview else {
                return String::new();
            };
            let from = overview.since + overview.bar_width * at as i64;
            let to = (from + overview.bar_width).min(overview.now);
            format!("{} {}–{}", day(from), clock(from), clock(to))
        })
    };
    Effect::new(move |_| {
        let tip = hover.get().and_then(|at| {
            let count = values.with(|values| values.get(at).copied())?;
            let (x, y) = place.get();
            Some((x, y, format!("{}\n{}건", time_of(at), number(count))))
        });
        // Another chart can show its own text already.
        if tip.is_some() || shared.tip.with_untracked(Option::is_some) {
            shared.tip.set(tip);
        }
    });
    on_cleanup(move || {
        shared.tip.try_set(None);
    });
    let node = NodeRef::<leptos::svg::Svg>::new();
    let moved = move |event: web_sys::PointerEvent| {
        let Some(node) = node.get_untracked() else {
            return;
        };
        let area = node.get_bounding_client_rect();
        let count = values.with_untracked(Vec::len);
        let x = f64::from(event.client_x()) - area.left();
        let at = (x / area.width().max(1.0) * count as f64).max(0.0) as usize;
        place.set((f64::from(event.client_x()), area.top()));
        hover.set((at < count).then_some(at));
    };
    let tall = Memo::new(move |_| {
        values.with(|values| {
            let most = values.iter().copied().max().unwrap_or(0).max(1) as f64;
            let tall =
                |value: &i64| (*value as f64 / most * 96.0).max(if *value > 0 { 3.0 } else { 0.0 });
            values.iter().map(tall).collect::<Vec<_>>()
        })
    });
    // The elements stay, so that a bar can grow.
    let count = Memo::new(move |_| tall.with(Vec::len));
    let bars = move || {
        (0..count.get())
            .map(|at| {
                let tall = Memo::new(move |_| tall.with(|tall| tall.get(at).copied().unwrap_or(0.0)));
                view! {
                    <rect x=at as f64 * 10.0 + 1.0 width="8" y=move || 100.0 - tall.get() height=tall
                        class:on=move || hover.get() == Some(at)/>
                }
            })
            .collect_view()
    };
    let edge = move |last: bool| {
        shared.overview.with(|overview| {
            overview.as_ref().map(|overview| {
                let at = if last { overview.now } else { overview.since };
                format!("{} {}", day(at), clock(at))
            })
        })
    };
    view! {
        <svg class="bars" node_ref=node preserveAspectRatio="none" fill=color
            style:height=format!("{height}px")
            viewBox=move || format!("0 0 {} 100", values.with(Vec::len).max(1) * 10)
            on:pointermove=moved on:pointerleave=move |_| hover.set(None)>
            {bars}
        </svg>
        {axis.then(|| view! { <div class="ax"><span>{move || edge(false)}</span><span>{move || edge(true)}</span></div> })}
    }
}

/// The last events of a connector or a kind.
#[component]
pub fn Recent(connector: Option<String>, kind: Option<String>, limit: u32) -> impl IntoView {
    let events = RwSignal::new(None::<Vec<Numbered>>);
    let shared = expect_context::<Shared>();
    let ask = move || Resource::Events {
        connector: connector.clone(),
        kind: kind.clone(),
        period: shared.period.get(),
        q: None,
        before: None,
        limit,
    };
    api::poll(move || Some(ask()), move |answer| events.set(Some(answer)));
    view! {
        <ul class="re">
            {move || events.with(|events| {
                let Some(events) = events else { return ().into_any() };
                if events.is_empty() {
                    return view! { <li class="no">"없음"</li> }.into_any();
                }
                events.iter().map(|one| view! {
                    <li><time>{time(one.event.occurred_at)}</time><span>{actor(&one.event).to_owned()}</span><span>{target(&one.event)}</span></li>
                }).collect_view().into_any()
            })}
        </ul>
    }
}
