//! Adding a connector, and what its sender needs to reach it.

use std::collections::BTreeMap;
use std::time::Duration;

use leptos::html;
use leptos::prelude::*;
use leptos::task::spawn_local;
use wasm_bindgen::prelude::*;

use super::applying::SETTLED;
use super::making::Own;
use super::parts::{Icon, Reason};
use super::setup::on_escape;
use super::Shared;
use crate::api::{self, Check, Connected, Label, Overview, Problem, Resource, Setup, Template};
use crate::names;
use crate::text::time;
use crate::web::{Node, Stage};

/// How long a button says that it copied.
const COPIED: Duration = Duration::from_millis(1400);

#[wasm_bindgen]
extern "C" {
    // The other way needs a permission that the window does not give.
    #[wasm_bindgen(js_namespace = document, js_name = execCommand)]
    fn exec_command(name: &str) -> bool;
}

/// A value to take to another program.
#[component]
fn Value(name: &'static str, #[prop(into)] value: Signal<String>) -> impl IntoView {
    let field = NodeRef::<html::Input>::new();
    let copied = RwSignal::new(false);
    let copy = move |_| {
        let Some(field) = field.get_untracked() else {
            return;
        };
        field.select();
        copied.set(exec_command("copy"));
        set_timeout(
            move || {
                copied.try_set(false);
            },
            COPIED,
        );
    };
    view! {
        <label>{name}<input type="text" readonly node_ref=field spellcheck="false" prop:value=value/></label>
        <button class="b" on:click=copy>{move || if copied.get() { "복사됨" } else { "복사" }}</button>
    }
}

/// The address and, right after it was made, the token.
#[component]
pub fn Reached(
    #[prop(into)] path: Signal<String>,
    #[prop(into)] token: Signal<Option<String>>,
) -> impl IntoView {
    let shared = expect_context::<Shared>();
    let server = RwSignal::new(String::new());
    spawn_local(async move {
        match api::address().await {
            Ok(address) => {
                server.try_set(address);
            }
            Err(problem) => shared.problem.set(Some(problem)),
        }
    });
    view! {
        <div class="vl">
            <Value name="주소" value=Signal::derive(move || format!("{}{}", server.get(), path.get()))/>
            <Show when=move || token.with(Option::is_some)>
                <Value name="토큰 (한 번만 표시)" value=Signal::derive(move || token.get().unwrap_or_default())/>
            </Show>
        </div>
    }
}

/// When the last record came, if that was after `since`: one with the same name
/// can have been there before.
#[component]
pub fn Received(connector: String, since: i64) -> impl IntoView {
    let shared = expect_context::<Shared>();
    let last = Memo::new(move |_| {
        shared.overview.with(|now| {
            let mut all = now.as_ref()?.connectors.iter();
            let last = all.find(|one| one.name == connector)?.last_received_at;
            last.filter(|at| *at > since)
        })
    });
    view! {
        <p class="rc" class:ok=move || last.get().is_some() role="status">
            <Icon path=Signal::derive(move || if last.get().is_some() { names::CHECK } else { names::DOTS })/>
            {move || match last.get() {
                Some(at) => format!("수신 {}", time(at)),
                None => "수신 전".to_owned(),
            }}
        </p>
    }
}

/// The bundles to choose from, and what the chosen one brings.
#[component]
pub fn Adding(setup: Memo<Setup>) -> impl IntoView {
    let shared = expect_context::<Shared>();
    let settings = shared.settings;
    let all = RwSignal::new(None::<Vec<Template>>);
    Effect::new(move |_| {
        shared.tick.track();
        if all.with_untracked(Option::is_some) {
            return;
        }
        spawn_local(async move {
            match api::read::<Vec<Template>>(&Resource::Templates).await {
                Ok(found) => {
                    all.try_set(Some(found));
                }
                Err(problem) => shared.problem.set(Some(problem)),
            }
        });
    });
    let there = move |id: &str| setup.with(|setup| setup.connectors.iter().any(|one| one.id == id));
    let chosen = RwSignal::new(None::<String>);
    let own = settings.own;
    // The first one that is not there yet.
    Effect::new(move |_| {
        if chosen.with(Option::is_some) {
            return;
        }
        let first = all.with(|all| {
            let mut all = all.iter().flatten();
            all.find(|one| !there(&one.id)).map(|one| one.id.clone())
        });
        if first.is_some() {
            chosen.set(first);
        }
    });
    let template = Memo::new(move |_| {
        let id = chosen.get()?;
        all.with(|all| all.iter().flatten().find(|one| one.id == id).cloned())
    });
    let groups = move || {
        let mut groups: BTreeMap<usize, Vec<Template>> = BTreeMap::new();
        for one in all.get().into_iter().flatten() {
            groups
                .entry(names::group(&one.group))
                .or_default()
                .push(one);
        }
        groups
    };
    let row = move |one: Template| {
        let (name, icon) = names::shown(one.names.connector.as_ref(), &one.id);
        let note = match one.assets {
            true => "자산 목록".to_owned(),
            false => format!("유형 {}개", one.kinds.len()),
        };
        let (here, known, id) = (one.id.clone(), one.id.clone(), one.id);
        view! {
            <button class="fa as" aria-pressed=move || (!own.get() && chosen.get().as_ref() == Some(&here)).to_string()
                on:click=move |_| { own.set(false); chosen.set(Some(id.clone())) }>
                <Icon path=icon/>
                <span>{name}<small>{note}</small></span>
                {move || there(&known).then(|| view! { <span class="in" title="추가됨"><Icon path=names::CHECK/></span> })}
            </button>
        }
    };
    on_escape(move || settings.adding.set(false));
    view! {
        <div class="hd">
            <Icon path=names::ADD/><h2>"커넥터 추가"</h2>
        </div>
        <div class="tm">
            <div>
                {move || groups().into_iter().map(|(group, rows)| view! {
                    <h3>{names::GROUPS[group]}</h3>
                    {rows.into_iter().map(row).collect_view()}
                }).collect_view()}
                <h3>"새 형식"</h3>
                <button class="fa as" aria-pressed=move || own.get().to_string() on:click=move |_| own.set(true)>
                    <Icon path=names::ADD/><span>"예시로 만들기"<small>"JSON"</small></span>
                </button>
            </div>
            <Show when=move || own.get()><Own setup/></Show>
            {move || template.get().filter(|_| !own.get()).map(|template| view! { <Offer setup template/> })}
        </div>
    }
}

/// A name, its icon and what else is said of it.
type Part = (String, &'static str, Signal<Option<String>>);

fn parts(title: &'static str, parts: Vec<Part>) -> impl IntoView {
    let one = |(name, icon, note): Part| {
        let note = move || note.get().map(|note| view! { <small>{note}</small> });
        view! { <li><Icon path=icon/>{name}{note}</li> }
    };
    (!parts.is_empty()).then(|| {
        view! { <h3>{title}</h3><ul class="mv">{parts.into_iter().map(one).collect_view()}</ul> }
    })
}

/// One bundle. Once it is added, what its sender needs.
#[component]
fn Offer(setup: Memo<Setup>, template: Template) -> impl IntoView {
    let shared = expect_context::<Shared>();
    let settings = shared.settings;
    let id = template.id.clone();
    let there = {
        let id = id.clone();
        Memo::new(move |_| setup.with(|setup| setup.connectors.iter().any(|one| one.id == id)))
    };
    let check = RwSignal::new(None::<Check>);
    let refused = RwSignal::new(None::<Problem>);
    let busy = RwSignal::new(false);
    let token = RwSignal::new(None::<String>);
    let since = RwSignal::new(0);
    let note = RwSignal::new(String::new());
    let files = StoredValue::new(template.files.clone());
    if !there.get_untracked() {
        let id = id.clone();
        spawn_local(async move {
            let answer = api::check(&id, &files.get_value()).await;
            match answer {
                Ok(answer) => {
                    check.try_set(Some(answer));
                }
                Err(problem) => {
                    refused.try_set(Some(problem));
                }
            }
        });
    }
    let usable =
        move || check.with(|check| check.as_ref().is_some_and(|one| one.problems.is_empty()));
    let automatic = move || {
        check.with(|check| {
            let automatic = check.iter().flat_map(|one| &one.automatic);
            automatic.map(|one| one.name.clone()).collect::<Vec<_>>()
        })
    };
    let add = move |_| {
        busy.set(true);
        // By the clock of the server.
        let now = |now: &Option<Overview>| now.as_ref().map_or(0, |now| now.now);
        since.set(shared.overview.with_untracked(now));
        let (automatic, why) = (untrack(automatic), note.get_untracked());
        spawn_local(async move {
            let answer = api::add_connector(&files.get_value(), automatic, &why).await;
            busy.try_set(false);
            match answer {
                Ok(given) => {
                    token.try_set(Some(given.token));
                }
                Err(problem) => {
                    refused.try_set(Some(problem));
                }
            }
            shared.refresh();
        });
    };
    let (name, icon) = names::shown(template.names.connector.as_ref(), &id);
    let (received, opened) = (id.clone(), id);
    let path = template.path.clone();
    let called = &template.names;
    let kind = |id: &String| {
        let own = called.kinds.get(id);
        let (name, icon) = own.map_or_else(|| shared.kind(id), |own| names::shown(Some(own), id));
        (name, icon, Signal::stored(None))
    };
    let kinds = template.kinds.iter().map(kind).collect();
    let rule = |(id, label): (&String, &Label)| {
        let name = names::shown(Some(label), id).0;
        (name, names::RULE, Signal::stored(None))
    };
    let rules = called.rules.iter().map(rule).collect();
    let playbook = |(id, label): (&String, &Label)| {
        let (name, id) = (names::shown(Some(label), id).0, id.clone());
        let note = Signal::derive(move || {
            let itself = automatic().contains(&id);
            itself.then(|| "자동 실행".to_owned())
        });
        (name, names::PLAY, note)
    };
    let playbooks = called.playbooks.iter().map(playbook).collect();
    let brings = view! {
        <div class="br">{parts("유형", kinds)}{parts("상관분석", rules)}{parts("플레이북", playbooks)}</div>
    };
    let problems = move || {
        check.with(|check| {
            let problems = check.iter().flat_map(|one| one.problems.clone());
            problems
                .map(|one| view! { <p class="bad">{one.reason}</p> })
                .collect_view()
        })
    };
    view! {
        <section>
            <h2><Icon path=icon/>{name}</h2>
            <Show when=move || token.with(Option::is_some)>
                <Reached path=path.clone() token/>
                <Received connector=received.clone() since=since.get_untracked()/>
            </Show>
            {brings}
            <div class="ap" class:on=move || token.with(Option::is_some)>
                <div class="rs">{problems}{move || refused.get().map(|one| view! { <p class="bad">{one.text()}</p> })}</div>
                <div class="do">
                    {move || if there.get() || token.with(Option::is_some) {
                        let id = opened.clone();
                        view! {
                            <button class="b" class:p=move || token.with(Option::is_some)
                                on:click=move |_| settings.choose(Node::new(Stage::Connector, id.clone()))>"설정 열기"</button>
                        }.into_any()
                    } else {
                        view! {
                            <Reason note/>
                            <button class="b p" disabled=move || busy.get() || !usable() on:click=add>
                                {move || if automatic().is_empty() { "추가" } else { "자동 실행으로 추가" }}
                            </button>
                        }.into_any()
                    }}
                </div>
            </div>
        </section>
    }
}

/// What may be done to a connector that was added here, after a second press.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Step {
    Token,
    Remove,
}

/// How a connector is reached. One that was added here can also get another
/// token or be removed.
#[component]
pub fn Connection(#[prop(into)] one: Signal<Option<Connected>>) -> impl IntoView {
    let shared = expect_context::<Shared>();
    let settings = shared.settings;
    let open = RwSignal::new(false);
    let token = RwSignal::new(None::<String>);
    let sure = RwSignal::new(None::<Step>);
    let busy = RwSignal::new(false);
    // A second press of a double click is not an answer.
    let settled = RwSignal::new(true);
    let refused = RwSignal::new(None::<Problem>);
    super::parts::close_outside(".cn", open);
    let id = Memo::new(move |_| one.with(|one| one.as_ref().map(|one| one.id.clone())));
    Effect::new(move |_| {
        id.track();
        token.set(None);
        open.set(false);
    });
    // A token stays until somebody says that it was taken.
    let shown = Memo::new(move |_| open.get() || token.with(Option::is_some));
    Effect::new(move |_| {
        if !shown.get() {
            sure.set(None);
            refused.set(None);
        }
    });
    let take = move |step: Step| {
        if sure.get_untracked() != Some(step) {
            sure.set(Some(step));
            settled.set(false);
            let settle = move || {
                settled.try_set(true);
            };
            set_timeout(settle, SETTLED);
            return;
        }
        if !settled.get_untracked() {
            return;
        }
        let Some(id) = id.get_untracked() else { return };
        busy.set(true);
        spawn_local(async move {
            let answer = match step {
                Step::Token => api::replace_token(&id).await.map(|given| {
                    token.try_set(Some(given.token));
                }),
                Step::Remove => api::remove_connector(&id).await.map(|()| {
                    settings.forget(&id);
                }),
            };
            busy.try_set(false);
            sure.try_set(None);
            refused.try_set(answer.err());
            shared.refresh();
        });
    };
    let step = move |step: Step, name: &'static str, asked: &'static str| {
        view! {
            <button class="b" class:bad=move || sure.get() == Some(step)
                disabled=move || busy.get() || sure.get() == Some(step) && !settled.get() on:click=move |_| take(step)>
                {move || if sure.get() == Some(step) { asked } else { name }}
            </button>
        }
    };
    let path = move || one.with(|one| one.as_ref().map(|one| one.path.clone()).unwrap_or_default());
    let added = move || one.with(|one| one.as_ref().is_some_and(|one| one.added));
    view! {
        <Show when=move || !path().is_empty()>
            <div class="cn">
                <button aria-expanded=move || shown.get().to_string()
                    on:click=move |_| open.update(|open| *open = !*open)><Icon path=names::LINK/>"연결"</button>
                <Show when=move || shown.get()>
                    <div class="pop">
                        <Reached path=Signal::derive(path) token/>
                        {move || refused.get().map(|one| view! { <p class="bad">{one.text()}</p> })}
                        <Show when=added>
                            <div class="do">
                                <Show when=move || token.with(Option::is_none) fallback=move || view! {
                                    <button class="b p" on:click=move |_| { token.set(None); open.set(false); }>"확인"</button>
                                }>
                                    {step(Step::Token, "토큰 교체", "이전 토큰 중지하고 교체")}
                                    {step(Step::Remove, "제거", "수신 중지하고 제거")}
                                </Show>
                            </div>
                        </Show>
                    </div>
                </Show>
            </div>
        </Show>
    }
}
