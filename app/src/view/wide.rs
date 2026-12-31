//! One region of the main screen as a table that takes the whole width.

use leptos::prelude::*;

use super::incidents::List;
use super::parts::{Bars, Icon};
use super::status::key_of;
use super::Shared;
use crate::api::Overview;
use crate::data::sum;
use crate::layout::Key;
use crate::names;
use crate::text::{number, time};

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Region {
    Connectors,
    Kinds,
    Rules,
    Incidents,
}

impl Region {
    pub fn name(self) -> &'static str {
        match self {
            Self::Connectors => "커넥터",
            Self::Kinds => "이벤트",
            Self::Rules => "상관분석",
            Self::Incidents => "인시던트",
        }
    }

    fn head(self) -> [&'static str; 5] {
        match self {
            Self::Connectors => ["커넥터", "추이", "이벤트", "격리", "마지막 수신"],
            Self::Kinds => ["유형", "추이", "이벤트", "커넥터", ""],
            Self::Rules => ["규칙", "추이", "결과", "상관분석 중", "조건"],
            Self::Incidents => [""; 5],
        }
    }
}

#[derive(Clone, PartialEq)]
struct Line {
    id: String,
    name: String,
    icon: &'static str,
    bars: Vec<i64>,
    count: i64,
    /// Values of the last two columns.
    fourth: String,
    icons: Vec<(String, &'static str)>,
    last: Option<i64>,
    silent: bool,
}

fn lines(overview: &Overview, region: Region) -> Vec<Line> {
    let flows = &overview.flows;
    match region {
        Region::Connectors => overview
            .connectors
            .iter()
            .map(|one| {
                let (name, icon) = overview.names.connector(&one.name);
                let of = || flows.iter().filter(|flow| flow.connector == one.name);
                Line {
                    id: one.name.clone(),
                    name,
                    icon,
                    bars: sum(of().map(|flow| &flow.bars)),
                    count: of().map(|flow| flow.events).sum(),
                    fourth: number(one.quarantined),
                    icons: Vec::new(),
                    last: one.last_received_at,
                    silent: one.silent,
                }
            })
            .collect(),
        Region::Kinds => {
            let mut ids: Vec<&str> = Vec::new();
            let configured = overview.connectors.iter().flat_map(|one| &one.kinds);
            let received = flows.iter().map(|flow| flow.kind.as_deref().unwrap_or(""));
            for id in configured.map(String::as_str).chain(received) {
                if !ids.contains(&id) {
                    ids.push(id);
                }
            }
            let of = |id: &str| {
                flows
                    .iter()
                    .filter(|flow| flow.kind.as_deref().unwrap_or("") == id)
                    .collect::<Vec<_>>()
            };
            let mut lines: Vec<_> = ids
                .into_iter()
                .map(|id| {
                    let (name, icon) = overview.names.kind(id);
                    let flows = of(id);
                    Line {
                        id: id.to_owned(),
                        name,
                        icon,
                        bars: sum(flows.iter().map(|flow| &flow.bars)),
                        count: flows.iter().map(|flow| flow.events).sum(),
                        fourth: String::new(),
                        icons: flows
                            .iter()
                            .map(|flow| overview.names.connector(&flow.connector))
                            .collect(),
                        last: None,
                        silent: false,
                    }
                })
                .collect();
            lines.sort_by_key(|line| (line.id.is_empty(), -line.count));
            lines
        }
        Region::Rules => overview
            .rules
            .iter()
            .map(|rule| Line {
                id: rule.name.clone(),
                name: overview.names.rule(&rule.name),
                icon: names::CASE,
                bars: rule.bars.clone(),
                count: rule.findings,
                fourth: number(rule.waiting),
                icons: rule
                    .reads
                    .iter()
                    .map(|id| overview.names.kind(id))
                    .collect(),
                last: None,
                silent: false,
            })
            .collect(),
        Region::Incidents => Vec::new(),
    }
}

#[component]
pub fn Wide(region: Region, open: RwSignal<Option<Key>>) -> impl IntoView {
    let shared = expect_context::<Shared>();
    if region == Region::Incidents {
        return view! { <List state=Signal::stored(None)/> }.into_any();
    }
    let rows = Memo::new(move |_| {
        shared.overview.with(|overview| {
            overview
                .as_ref()
                .map(|one| lines(one, region))
                .unwrap_or_default()
        })
    });
    let key = move |id: &str| shared.model.with(|model| key_of(model, region, id));
    view! {
        <div class="tw wide">
            <div class="tr th">{region.head().into_iter().map(|name| view! { <span>{name}</span> }).collect_view()}</div>
            <For each=move || rows.with(|rows| rows.iter().map(|row| row.id.clone()).collect::<Vec<_>>()) key=Clone::clone let:id>
                {
                    let line = {
                        let id = id.clone();
                        Memo::new(move |_| rows.with(|rows| rows.iter().find(|row| row.id == id).cloned()))
                    };
                    let get = move || line.get();
                    let (pressed, clicked) = (id.clone(), id);
                    view! {
                        <button class="tr" class:on=move || open.get().is_some() && open.get() == key(&pressed)
                            on:click=move |event| {
                                event.stop_propagation();
                                let key = key(&clicked);
                                open.update(|open| *open = if *open == key { None } else { key });
                            }>
                            <span class="ics">
                                <Icon path=Signal::derive(move || line.with(|line| line.as_ref().map_or("", |line| line.icon)))/>
                                <b>{move || get().map(|line| line.name)}</b>
                                {move || line.with(|line| line.as_ref().is_some_and(|line| line.silent)).then(|| view! {
                                    <em class="bad" role="img" aria-label="수신 끊김"><Icon path=names::OFFLINE/></em>
                                })}
                            </span>
                            <span><Bars values=Signal::derive(move || get().map(|line| line.bars).unwrap_or_default()) height=28/></span>
                            <span>{move || get().map(|line| number(line.count))}</span>
                            {move || get().map(|line| {
                                let icons = line.icons.into_iter().map(|(name, icon)| view! { <Icon path=icon/>{name} }).collect_view();
                                if region == Region::Kinds {
                                    view! { <span class="ics u">{icons}</span><span></span> }.into_any()
                                } else {
                                    view! {
                                        <span>{line.fourth}</span>
                                        <span class="ics u">{icons}{line.last.map(time)}</span>
                                    }.into_any()
                                }
                            })}
                        </button>
                    }
                }
            </For>
        </div>
    }
    .into_any()
}
