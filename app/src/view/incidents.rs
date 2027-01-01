//! The incidents of a state, and one incident with its events.

use std::collections::BTreeMap;
use std::ops::Range;
use std::time::Duration;

use leptos::ev;
use leptos::prelude::*;
use leptos::task::spawn_local;

use super::course::Way;
use super::events::{Fields, Severity};
use super::handling::{self, Handling, Open, Pointed};
use super::parts::{Icon, Live, Reason};
use super::search::{Choice, Field, Nothing, Search, Sign, Sought, Time};
use super::{OpenGroup, Shared};
use crate::api::{
    self, Event, Group, Incident, IncidentStory, Named, Numbered, Progress, Resource, Run,
    RunState, State, StepState, Task, Verdict,
};
use crate::graph::Graph;
use crate::groups::{self, Entry, ASSETS};
use crate::map::Size;
use crate::names::{self, STATES, SUBJECTS, VERDICTS};
use crate::progress::{self, Look};
use crate::rows;
use crate::text::{actor, entity, length, number, short, target, time, until};

/// Incidents of an open group that one more press adds, and how many the server
/// gives at most.
pub(super) const STEP: u32 = 50;
const MOST: u32 = 500;
/// How often a page asks while a connector is at work.
const CLOSE: Duration = Duration::from_secs(1);
/// What became of the last playbook, as the server calls it.
const RUNS: [(&str, &str); 6] = [
    ("none", "실행 안 함"),
    ("running", "실행 중"),
    ("watching", "재발 확인"),
    ("stopped", "멈춤"),
    ("recurred", "재발함"),
    ("finished", "끝남"),
];
const JUDGED: [(&str, &str); 3] = [
    ("true_positive", "정탐"),
    ("false_positive", "오탐"),
    ("undecided", "판단 보류"),
];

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
    let sought = shared.in_incidents;
    // Of every state, for the numbers to say where something was found.
    let asked = Asked::new(Some(sought));
    let count = move |state: State| {
        if sought.any() || shared.active.with(Option::is_some) {
            return asked.groups.with(|groups| {
                let of_state = groups.as_ref()?.iter().filter(|one| one.state == state);
                Some(number(of_state.map(|one| one.count).sum()))
            });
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
    let escaped = window_event_listener(ev::keydown, move |event| {
        if event.key() == "Escape" && !shared.filtering.get_untracked() {
            shared.group.set(None);
        }
    });
    on_cleanup(move || escaped.remove());
    let fields = Memo::new(move |_| {
        let mut kinds: Vec<_> = shared.names.with(|names| {
            let choice = |id: &String| {
                let (name, icon) = names.kind(id);
                Choice {
                    id: id.clone(),
                    name,
                    sign: Sign::Icon(icon),
                }
            };
            names.kinds.keys().map(choice).collect()
        });
        kinds.sort_by(|one, other| one.name.cmp(&other.name));
        vec![
            sought.asset_field(),
            Field::severity("심각도"),
            Field::of("run", "플레이북", &RUNS),
            Field::of("verdict", "판정", &JUDGED),
            Field {
                id: "kind",
                name: "이벤트 유형",
                choices: kinds,
            },
        ]
    });
    // Those that are not resolved are shown whatever their age, unless asked.
    let dated = Signal::derive(move || match shared.state.get() {
        State::Resolved => Time::Usual,
        _ => Time::Any,
    });
    view! {
        <main class="page" id="incidents">
            <header>
                <h1>"인시던트"</h1>
                <Search sought fields dated/><Live/>
            </header>
            <aside>
                {STATES.into_iter().map(|(state, name, class)| view! {
                    <button class="wn" aria-pressed=move || (shared.state.get() == state).to_string()
                        on:click=move |_| shared.show_state(state)>
                        <span><i class=class></i>{name}</span>
                        <b>{move || count(state)}</b>
                    </button>
                }).collect_view()}
                <Automatic/>
            </aside>
            <section><Table asked any=false/></section>
        </main>
    }
}

/// The playbooks that start without a person, and one switch for all.
#[component]
fn Automatic() -> impl IntoView {
    let shared = expect_context::<Shared>();
    let known = Memo::new(move |_| {
        shared
            .overview
            .with(|one| one.as_ref().map(|one| one.automation.clone()))
            .unwrap_or_default()
    });
    let stopped = Memo::new(move |_| known.with(|one| one.stopped));
    let busy = RwSignal::new(false);
    let failed = RwSignal::new(None::<&'static str>);
    let turn = move |_| {
        busy.set(true);
        spawn_local(async move {
            let answer = api::automate(!stopped.get_untracked()).await;
            // The page can be closed by now.
            let _ = busy.try_set(false);
            let _ = failed.try_set(answer.err().map(api::Problem::text));
            shared.refresh();
        });
    };
    let names = move || {
        let names = known.with(|one| one.playbooks.clone());
        let row = |id: String| view! { <li>{shared.playbook(&id)}</li> };
        names.into_iter().map(row).collect_view()
    };
    view! {
        <Show when=move || known.with(|one| one.stopped || !one.playbooks.is_empty())>
            <div class="auto">
                <h3>"자동 실행"{move || stopped.get().then(|| {
                    let name = known.with(|one| one.name.clone());
                    let name = name.map(|name| format!(", {name}"));
                    view! { <small class="bad">"멈춤"{name}</small> }
                })}</h3>
                <ul class="kinds">{names}</ul>
                <button class="b" disabled=busy on:click=turn>
                    {move || if stopped.get() { "자동 실행 다시 켜기" } else { "자동 실행 모두 멈추기" }}
                </button>
                {move || failed.get().map(|text| view! { <p class="bad" role="alert">{text}</p> })}
            </div>
        </Show>
    }
}

#[component]
fn Mark(state: State) -> impl IntoView {
    let (name, class) = names::state(state);
    view! { <span class="state"><i class=class></i>{name}</span> }
}

/// The groups of incidents that the server is asked for. Resolved ones are
/// those of the period.
#[derive(Clone, Copy)]
struct Asked {
    /// What they are searched for.
    sought: Option<Sought>,
    groups: Memo<Option<Vec<Group>>>,
    /// Whether the groups are the answer to what is asked now.
    current: Memo<bool>,
}

impl Asked {
    fn new(sought: Option<Sought>) -> Self {
        let shared = expect_context::<Shared>();
        let ask = Memo::new(move |_| {
            let values = |field| sought.and_then(|sought| sought.values(field));
            Resource::Groups {
                severity: values("severity"),
                kind: values("kind"),
                run: values("run"),
                verdict: values("verdict"),
                q: sought.and_then(Sought::words),
                asset: values("asset"),
                period: shared.period.get(),
                active: sought.and_then(|_| shared.active.get()),
            }
        });
        let answer = RwSignal::new(None);
        api::poll(
            move || Some(ask.get()),
            move |groups: Vec<Group>| answer.set(Some((ask.get_untracked(), groups))),
        );
        Self {
            sought,
            groups: Memo::new(move |_| answer.with(|one| one.as_ref().map(|one| one.1.clone()))),
            current: Memo::new(move |_| {
                answer.with(|one| one.as_ref().is_some_and(|one| one.0 == ask.get()))
            }),
        }
    }
}

/// The incidents of every state.
#[component]
pub fn List() -> impl IntoView {
    let asked = Asked::new(None);
    view! { <Table asked any=true/> }
}

/// `any` is for incidents of several states.
#[component]
fn Table(asked: Asked, any: bool) -> impl IntoView {
    let shared = expect_context::<Shared>();
    let rows = Memo::new(move |_| {
        asked.groups.with(|groups| {
            let mut rows = groups::entries(groups.as_deref().unwrap_or_default());
            rows.retain(|row| {
                let (Entry::One(Incident { state, .. }) | Entry::Many(state, _)) = row;
                any || *state == shared.state.get()
            });
            rows
        })
    });
    let worst_first = move || any || shared.state.get() != State::Resolved;
    let narrowed = Signal::derive(move || {
        let hurried = || match shared.state.get() {
            State::Resolved => shared.hurried(),
            _ => shared.active.with(Option::is_some),
        };
        asked.sought.is_some_and(|sought| sought.any() || hurried())
    });
    let clear = move || {
        if let Some(sought) = asked.sought {
            sought.clear();
            match shared.state.get_untracked() {
                State::Resolved => shared.take_time(),
                _ => shared.active.set(None),
            }
        }
    };
    view! {
        <div class="tw cases" class:all=any>
            <div class="tr th">
                <span>"인시던트"</span><span>"대상"</span>
                <span>"심각도"{move || worst_first().then(|| view! { <i class="by" role="img" aria-label="높은 순">"↓"</i> })}</span>
                {any.then(|| view! { <span>"상태"</span> })}
                <span>"플레이북"</span><span>"마지막 이벤트"</span>
            </div>
            // A row that did not change stays, with the focus on it.
            <For each=move || rows.get() key=Entry::clone let:row>
                {match row {
                    Entry::One(one) => view! { <Row one any/> }.into_any(),
                    Entry::Many(state, rule) => view! { <Many state rule asked any/> }.into_any(),
                }}
            </For>
            {move || (asked.current.get() && rows.with(Vec::is_empty)).then(|| view! {
                <Nothing narrowed clear/>
            })}
        </div>
    }
}

/// A group in one row, and below it its incidents while it is open.
#[component]
fn Many(state: State, rule: String, asked: Asked, any: bool) -> impl IntoView {
    let shared = expect_context::<Shared>();
    let own = StoredValue::new(rule.clone());
    let id = rule.clone();
    let group = Memo::new(move |before: Option<&Option<Group>>| {
        let of_rule = |one: &&Group| one.state == state && one.rule == id;
        let now = asked.groups.with(|groups| {
            let groups = groups.as_deref().unwrap_or_default();
            groups.iter().find(of_rule).cloned()
        });
        now.or_else(|| before.cloned().flatten())
    });
    let count = Memo::new(move |_| group.with(|one| one.as_ref().map_or(0, |one| one.count)));
    let open = Memo::new(move |_| {
        let same = |one: &OpenGroup| one.state == state && own.with_value(|rule| one.rule == *rule);
        shared.group.with(|one| one.as_ref().is_some_and(same))
    });
    let turn = move |_| {
        let now = (!open.get_untracked()).then(|| OpenGroup {
            state,
            rule: own.get_value(),
            limit: STEP,
        });
        shared.group.set(now);
    };
    let name = {
        let rule = rule.clone();
        move || shared.rule(&rule)
    };
    let signs = rule.clone();
    let about = move || {
        let one = group.get()?;
        let worst = one.worst().unwrap_or_default().to_owned();
        let mut severities: Vec<_> = one
            .severities
            .iter()
            .map(|(id, count)| (names::severity(id), *count))
            .collect();
        severities.sort_by_key(|((_, level), _)| std::cmp::Reverse(*level));
        // One severity for all of them is already in its column.
        let mixed = (severities.len() > 1).then(|| {
            let parts = severities
                .iter()
                .map(|((name, _), count)| format!("{name} {}", number(*count)));
            view! { <small>{parts.collect::<Vec<_>>().join(", ")}</small> }
        });
        let bad = [RunState::Stopped, RunState::Recurred]
            .iter()
            .any(|state| one.runs.contains_key(state));
        let runs: Vec<_> = one
            .runs
            .iter()
            .map(|(state, count)| format!("{} {}", names::run(*state), number(*count)))
            .collect();
        let runs = match runs.is_empty() {
            true => "-".to_owned(),
            false => runs.join(", "),
        };
        Some(view! {
            <span class="sj"><Targets targets=one.targets/>{mixed}</span>
            <Severity id=worst/>
            {any.then(|| view! { <Mark state/> })}
            <span class:bad=bad title=runs.clone()>{runs.clone()}</span>
            <span class="u">{time(one.last_at)}</span>
        })
    };
    view! {
        <div class="many">
            <button class="tr" class:on=open aria-expanded=move || open.get().to_string() on:click=turn>
                <span class="ics"><Signs rule=signs kinds=Vec::new()/><b>{name}</b><small>{move || number(count.get())}</small><Icon path=names::MORE/></span>
                {about}
            </button>
            {move || open.get().then(|| view! { <Members state rule=rule.clone() sought=asked.sought count any/> })}
        </div>
    }
}

/// The incidents of a group, in the order of the list.
#[component]
fn Members(
    state: State,
    rule: String,
    sought: Option<Sought>,
    /// How many there are.
    count: Memo<i64>,
    any: bool,
) -> impl IntoView {
    let shared = expect_context::<Shared>();
    let limit = Memo::new(move |_| {
        let group = shared.group.get();
        group.map_or(STEP, |one| one.limit)
    });
    let more = move |_| {
        shared.group.update(|one| {
            if let Some(one) = one {
                one.limit = (one.limit + STEP).min(MOST);
            }
        });
    };
    let rows = RwSignal::new(Vec::<Incident>::new());
    let values = move |field| sought.and_then(|sought| sought.values(field));
    api::poll(
        move || {
            Some(Resource::Incidents {
                state: Some(state),
                severity: values("severity"),
                kind: values("kind"),
                run: values("run"),
                verdict: values("verdict"),
                q: sought.and_then(Sought::words),
                rule: Some(rule.clone()),
                period: Some(shared.period.get()),
                active: sought.and_then(|_| shared.active.get()),
                asset: values("asset"),
                worst_first: state != State::Resolved,
                before: None,
                limit: limit.get(),
            })
        },
        move |answer| rows.set(answer),
    );
    let rest = Memo::new(move |_| match rows.with(Vec::len) {
        0 => 0,
        shown => count.get() - shown as i64,
    });
    view! {
        <For each=move || rows.get() key=Incident::clone let:one>
            <Row one any within=true/>
        </For>
        {move || (rest.get() > 0).then(|| match limit.get() < MOST {
            true => view! {
                <button class="b more" on:click=more>"더 보기"</button>
            }.into_any(),
            false => view! { <p class="no">{move || format!("그 외 {}개", number(rest.get()))}</p> }.into_any(),
        })}
    }
}

/// The icons of what a rule waits for.
#[component]
fn Signs(
    rule: String,
    /// Kinds to show instead when the rule is gone.
    kinds: Vec<String>,
) -> impl IntoView {
    let shared = expect_context::<Shared>();
    let icons = move || {
        shared.model.with(|model| {
            let known = model.rules.iter().find(|one| one.id == rule);
            let of_kinds = || kinds.iter().map(|id| shared.kind(id).1).collect();
            let icons = known.map_or_else(of_kinds, |one| one.icons.clone());
            icons
                .into_iter()
                .take(3)
                .map(|icon| view! { <i><Icon path=icon/></i> })
                .collect_view()
        })
    };
    view! { <em class="bundle">{icons}</em> }
}

#[component]
fn Row(
    one: Incident,
    any: bool,
    /// Below the row of its group, which has the name.
    #[prop(optional)]
    within: bool,
) -> impl IntoView {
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
    let (targets, kinds) = (one.targets.clone(), one.kinds.clone());
    let what = match within {
        true => view! { <span class="u"><Kinds kinds/></span><span class="sj"><Targets targets/></span> }.into_any(),
        false => {
            let rule = one.rule().to_owned();
            let signs = (rule.clone(), one.kinds.keys().cloned().collect());
            view! {
                <span class="ics"><Signs rule=signs.0 kinds=signs.1/><b>{move || shared.rule(&rule)}</b></span>
                <span class="sj"><Targets targets/><small><Kinds kinds/></small></span>
            }.into_any()
        }
    };
    view! {
        <button class="tr" class:of=within node_ref=node on:click=move |_| shared.show_incident(at)>
            {what}
            <Severity id=one.severity.clone()/>
            {any.then(|| view! { <Mark state=one.state/> })}
            <Played run=one.run.clone()/>
            <span class="u">{time(one.last_at)}</span>
        </button>
    }
}

/// The accounts, hosts and addresses.
#[component]
fn Targets(targets: BTreeMap<String, Named>) -> impl IntoView {
    let known = |id: &&str| targets.contains_key(*id);
    let mut shown: Vec<_> = ASSETS.iter().copied().filter(known).collect();
    if shown.is_empty() {
        shown = SUBJECTS.iter().map(|one| one.0).filter(known).collect();
    }
    let targets = shown.into_iter().filter_map(|id| {
        let (_, field, icon) = SUBJECTS.into_iter().find(|one| one.0 == id)?;
        let named = targets.get(id)?;
        let first = named.values.first()?.clone();
        let title = format!("{field} {}", named.values.join(", "));
        let mark = match id {
            "dst_ip" => view! { <small>"→"</small> }.into_any(),
            _ => view! { <Icon path=icon/> }.into_any(),
        };
        let more =
            (named.count > 1).then(|| view! { <small>"외 "{number(named.count - 1)}</small> });
        Some(view! { <span title=title>{mark}<em>{first}</em>{more}</span> })
    });
    view! { <span>{targets.collect_view()}</span> }
}

/// What happened, the most frequent first.
#[component]
fn Kinds(kinds: BTreeMap<String, i64>) -> impl IntoView {
    let shared = expect_context::<Shared>();
    let mut kinds: Vec<_> = kinds.into_iter().collect();
    kinds.sort_by_key(|(_, count)| std::cmp::Reverse(*count));
    move || {
        let names = kinds
            .iter()
            .map(|(id, count)| format!("{} {}", shared.kind(id).0, number(*count)));
        names.collect::<Vec<_>>().join(", ")
    }
}

/// The last playbook, and how far it is.
#[component]
fn Played(run: Option<Progress>) -> impl IntoView {
    let shared = expect_context::<Shared>();
    let Some(run) = run else {
        return view! { <span>"-"</span> }.into_any();
    };
    let state = match run.state {
        RunState::Running if run.undo => format!("되돌리기 {}/{}", run.done, run.steps),
        RunState::Running => format!("{}/{}", run.done, run.steps),
        RunState::Finished if run.undo => "되돌림".to_owned(),
        RunState::Finished => String::new(),
        RunState::Stopped if run.undo => "되돌리기 멈춤".to_owned(),
        state => names::run(state).to_owned(),
    };
    let bad = matches!(run.state, RunState::Stopped | RunState::Recurred);
    view! {
        <span class="pb"><span>{move || shared.playbook(&run.playbook)}</span><small class:bad=bad>{state}</small></span>
    }
    .into_any()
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
    // The events stay as they are while something is done about them.
    let events = Memo::new(move |_| {
        answer.with(|one| one.as_ref().map_or(Vec::new(), |one| one.events.clone()))
    });
    let known = Memo::new(move |_| answer.with(Option::is_some));
    let pointed = Pointed::new(None);
    let at_work = Memo::new(move |_| {
        answer.with(|one| {
            one.as_ref()
                .is_some_and(|one| one.runs.iter().any(Run::at_work))
        })
    });
    let open = Open::new();
    let preview = Memo::new(move |_| answer.with(|one| open.preview(one.as_ref()?)));
    // It is the turn of a person to approve something.
    let offered = Memo::new(move |_| {
        answer.with(|one| one.as_ref().is_some_and(|one| !one.plans.is_empty()))
    });
    let touched = Memo::new(move |_| answer.with(|one| one.as_ref().map_or(Vec::new(), touched)));
    let asks = Memo::new(move |_| touched.with(|all| all.iter().any(|one| one.look == Look::Sent)));
    Effect::new(move |_| {
        if asks.get() {
            let timer = set_interval_with_handle(move || shared.refresh(), CLOSE);
            on_cleanup(move || {
                if let Ok(timer) = timer {
                    timer.clear();
                }
            });
        }
    });
    // The newest entry that was on the screen.
    let seen = StoredValue::new(None::<i64>);
    view! {
        <main class="page" id="incident">
            <header>
                <button class="bk" aria-label="목록으로" on:click=move |_| back()><Icon path=names::BACK/></button>
                <h1>{move || answer.with(|one| one.as_ref().map(|one| shared.rule(one.incident.rule())))}</h1>
                {move || state.get().map(|state| view! { <Mark state/><Steps number state at_work offered choosing refused/> })}
                <span class="bad" role="alert">{refused}</span>
                <Live/>
            </header>
            <Way answer preview pointed/>
            {move || known.get().then(|| view! { <Story events pointed touched/> })}
            <aside class="about">
                <Handling number answer refused pointed open/>
                {move || answer.get().map(|one| view! { <About one seen/> })}
            </aside>
        </main>
    }
}

/// What a person can do with an incident in this state.
#[component]
fn Steps(
    number: i64,
    state: State,
    /// Whether a playbook is.
    at_work: Memo<bool>,
    /// Whether there is one to approve.
    offered: Memo<bool>,
    choosing: RwSignal<bool>,
    /// Why the last change was not made. Stays when the state is another one.
    refused: RwSignal<Option<&'static str>>,
) -> impl IntoView {
    let shared = expect_context::<Shared>();
    let busy = RwSignal::new(false);
    let note = RwSignal::new(String::new());
    let closed = window_event_listener(ev::click, move |_| choosing.set(false));
    on_cleanup(move || closed.remove());
    let change = move |to: State, verdict: Option<Verdict>| {
        if busy.get_untracked() {
            return;
        }
        busy.set(true);
        choosing.set(false);
        // It was typed for a verdict, and not for the other button.
        let why = verdict.map(|_| note.get_untracked()).unwrap_or_default();
        spawn_local(async move {
            let answer = api::change(number, state, to, verdict, &why).await;
            // The page can be closed, or show another state by now.
            let _ = busy.try_set(false);
            if answer.is_ok() {
                note.try_set(String::new());
            }
            let _ = refused.try_set(answer.err().map(api::Problem::text));
            shared.refresh();
        });
    };
    let other = match state {
        State::Waiting => Some(State::Running),
        State::Running => Some(State::Waiting),
        State::Resolved => None,
    };
    let label = match state {
        State::Resolved => "판정 변경",
        _ => "해결",
    };
    // What comes next stands out, and not a way around it.
    let next = move || state != State::Resolved && !at_work.get() && !offered.get();
    view! {
        <div class="do">
            {other.map(|to| view! {
                <button class="b" disabled=busy on:click=move |_| change(to, None)>
                    {move || match (to, at_work.get()) {
                        (State::Running, _) => "직접 처리",
                        (_, true) => "실행 멈춤",
                        _ => "대기로",
                    }}
                </button>
            })}
            <button class="b" class:p=next disabled=busy aria-expanded=move || choosing.get().to_string()
                on:click=move |event| { event.stop_propagation(); choosing.update(|open| *open = !*open) }>{label}</button>
            <Show when=move || choosing.get()>
                <div class="pop" on:click=|event| event.stop_propagation()>
                    <h3>"판정"</h3>
                    {move || at_work.get().then(|| view! { <small class="bad">"실행 중인 플레이북이 멈춤"</small> })}
                    <Reason note/>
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
fn Story(
    events: Memo<Vec<Numbered>>,
    pointed: Pointed,
    /// What the playbook does something to.
    touched: Memo<Vec<Touched>>,
) -> impl IntoView {
    let shared = expect_context::<Shared>();
    let all = Memo::new(move |_| {
        events.with(|events| {
            let events = events.iter().map(|one| one.event.clone());
            events.collect::<Vec<_>>()
        })
    });
    let node = NodeRef::<leptos::html::Div>::new();
    let size = RwSignal::new(None::<Size>);
    let measure = move || {
        if let Some(node) = node.try_get_untracked().flatten() {
            let new = Size {
                width: f64::from(node.client_width()),
                height: f64::from(node.client_height()),
            };
            if size.get_untracked() != Some(new) {
                size.set(Some(new));
            }
        }
    };
    let resized = window_event_listener(ev::resize, move |_| measure());
    on_cleanup(move || resized.remove());
    Effect::new(move |_| {
        node.track();
        measure();
    });
    let graph = Memo::new(move |_| size.get().map(|size| all.with(|all| Graph::new(all, size))));
    // Events to point out: the one under the pointer, or those of a node.
    let marked = RwSignal::new(None::<Vec<usize>>);
    // By number: another event can come before them.
    let open = RwSignal::new(None::<i64>);
    let unfolded = RwSignal::new(None::<i64>);
    let away = move |places: &[usize]| {
        marked.with(|marked| {
            marked
                .as_ref()
                .is_some_and(|marked| !places.iter().any(|at| marked.contains(at)))
        })
    };
    // Whether the step under the pointer is about others, if there is one.
    let aside = move |subject: &BTreeMap<String, Option<String>>| {
        pointed.with(|pointed| {
            let (field, values) = pointed.as_ref()?;
            let own = subject.get(field).and_then(Option::as_ref);
            Some(!own.is_some_and(|own| values.contains(own)))
        })
    };
    let runs = Memo::new(move |_| {
        all.with(|all| {
            let looks: Vec<_> = all
                .iter()
                .map(|one| (one.kind().to_owned(), done(one)))
                .collect();
            rows::runs(&looks)
        })
    });
    // Another one when events are added to it.
    let key = move |run: &Range<usize>| {
        let first = events.with_untracked(|events| events.get(run.start).map(|one| one.seq));
        (run.clone(), first)
    };
    let step = move |run: Range<usize>| {
        let ones: Vec<Numbered> =
            events.with_untracked(|events| events.get(run.clone()).unwrap_or_default().to_vec());
        let (Some(first), Some(last)) = (ones.first().cloned(), ones.last()) else {
            return ().into_any();
        };
        let (seq, event, end) = (first.seq, first.event, last.event.occurred_at);
        let count = ones.len();
        let (name, icon) = shared.kind(event.kind());
        let text = done(&event);
        let began = event.occurred_at;
        let subjects: Vec<_> = ones.iter().map(|one| one.event.subject.clone()).collect();
        let places: Vec<usize> = run.clone().collect();
        let (own, over) = (places.clone(), places);
        let off = move || {
            let mut all = subjects.iter().map(aside);
            let aside = all.try_fold(true, |out, one| one.map(|one| out && one));
            aside.unwrap_or_else(|| away(&own))
        };
        let shown = move || {
            let now = if count > 1 { unfolded } else { open };
            now.get() == Some(seq)
        };
        let press = move |_| {
            let turn = |now: &mut Option<i64>| *now = (*now != Some(seq)).then_some(seq);
            open.update(|open| {
                if count > 1 {
                    *open = None;
                } else {
                    turn(open);
                }
            });
            if count > 1 {
                unfolded.update(turn);
            }
        };
        let fields = StoredValue::new(ones);
        let inside = move || {
            let ones = fields.get_value().into_iter().zip(run.clone());
            ones.map(|(one, at)| {
                let (seq, event) = (one.seq, one.event);
                let shown = move || open.get() == Some(seq);
                view! {
                    <li>
                        <button class:on=shown aria-expanded=move || shown().to_string()
                            on:mouseenter=move |_| marked.set(Some(vec![at]))
                            on:click=move |_| open.update(|open| *open = (*open != Some(seq)).then_some(seq))>
                            {time(event.occurred_at)}
                        </button>
                        {move || shown().then(|| view! { <Fields event=event.clone()/> })}
                    </li>
                }
            })
            .collect_view()
        };
        view! {
            <li class:off=off on:mouseleave=move |_| marked.set(None)>
                <button class:on=shown aria-expanded=move || shown().to_string()
                    on:mouseenter=move |_| marked.set(Some(over.clone()))
                    on:click=press>
                    <Icon path=icon/>
                    <span>
                        <b>{name}{(count > 1).then(|| view! { <i>"×"{number(count as i64)}</i><Icon path=names::MORE/> })}</b>
                        <small>{text}</small>
                    </span>
                    <time>{time(began)}{(end / 1000 != began / 1000).then(|| view! { <br/>"– "{until(began, end)} })}</time>
                </button>
                {move || shown().then(|| if count > 1 {
                    view! { <ol>{inside()}</ol> }.into_any()
                } else {
                    view! { <Fields event=event.clone()/> }.into_any()
                })}
            </li>
        }
        .into_any()
    };

    let picture = move |graph: Graph, events: &[Event]| {
        let edges = graph
        .edges
        .iter()
        .map(|edge| {
            let (from, to) = (&graph.nodes[edge.from], &graph.nodes[edge.to]);
            let mid = f64::midpoint(from.x, to.x);
            let places = edge.events.clone();
            view! {
                <path class="ed" class:off=move || pointed.with(Option::is_some) || away(&places)
                    stroke-width=(1.0 + (edge.events.len() as f64).sqrt()).min(7.0)
                    d=format!("M{:.0} {:.0}C{mid:.0} {:.0} {mid:.0} {:.0} {:.0} {:.0}", from.x, from.y, from.y, to.y, to.x, to.y)/>
            }
        })
        .collect_view();
        let nodes = graph
        .nodes
        .iter()
        .map(|node| {
            let (id, field, icon) = SUBJECTS[node.field];
            let (places, shown) = (node.events.clone(), node.events.clone());
            // One node can stand for several names.
            let subjects: Vec<_> = node
                .events
                .iter()
                .filter_map(|at| events.get(*at))
                .map(|one| BTreeMap::from([(id.to_owned(), one.subject.get(id).cloned().flatten())]))
                .collect();
            let values: Vec<_> = subjects.iter().filter_map(|one| one[id].clone()).collect();
            let has = StoredValue::new(values);
            let look = move |wanted: fn(Look) -> bool| {
                touched.with(|all| {
                    all.iter().any(|one| {
                        let same = |value| has.with_value(|has| has.contains(value));
                        wanted(one.look) && one.field == id && one.values.iter().any(same)
                    })
                })
            };
            let at_it = move || look(|look| look != Look::Done);
            let aside = move || {
                let mut all = subjects.iter().map(aside);
                all.try_fold(true, |out, one| one.map(|one| out && one))
            };
            view! {
                <g class="nd" class:at=at_it class:er=move || look(|look| look == Look::Failed) class:ok=move || !at_it() && look(|look| look == Look::Done) class:off=move || aside().unwrap_or_else(|| away(&places)) transform=format!("translate({:.0} {:.0})", node.x, node.y)
                    on:mouseenter=move |_| marked.set(Some(shown.clone()))
                    on:mouseleave=move |_| marked.set(None)>
                    <title>{node.name.clone()}</title>
                    <circle class="ro" r="25.5"/>
                    <circle r="21"/>
                    <path class="st" transform="translate(-10 -10) scale(.83)" d=icon/>
                    <text class="t" y=if node.above { -46 } else { 40 }>{short(&node.name, graph.room)}</text>
                    <text class="s" y=if node.above { -30 } else { 57 }>{field}</text>
                </g>
            }
        })
        .collect_view();
        let width = format!("{}px", graph.width);
        view! { <svg role="img" aria-label="이벤트 관계" style:width=width>{edges}{nodes}</svg> }
    };
    view! {
        <aside><h3>"이벤트 타임라인"<small>{move || number(events.with(Vec::len) as i64)}</small></h3><ol class="tl"><For each=move || runs.get() key children=step/></ol></aside>
        <section class="gr">
            <h3>"이벤트 관계"</h3>
            <div node_ref=node>{move || graph.get().map(|graph| all.with_untracked(|all| picture(graph, all)))}</div>
        </section>
    }
}

/// Who did it to what.
fn done(event: &Event) -> String {
    match (actor(event), target(event)) {
        (actor, target) if target == "-" => actor.to_owned(),
        (actor, target) => format!("{actor} → {target}"),
    }
}

/// The values of a field that a step is about, and how far the step is.
#[derive(Clone, PartialEq)]
struct Touched {
    field: String,
    values: Vec<String>,
    look: Look,
}

fn touched(story: &IncidentStory) -> Vec<Touched> {
    // What was taken back is not marked as done.
    if progress::run(story).is_none_or(|run| run.undoes.is_some()) {
        return Vec::new();
    }
    let of = |one: progress::Stage| match one.task {
        Some(Task::Action { target, values, .. })
            if matches!(one.look, Look::Sent | Look::Done | Look::Failed) =>
        {
            Some(Touched {
                field: target,
                values,
                look: one.look,
            })
        }
        _ => None,
    };
    let all = progress::stages(story, None);
    all.into_iter().filter_map(of).collect()
}

#[component]
fn About(
    one: IncidentStory,
    /// The newest entry of the log that was there before.
    seen: StoredValue<Option<i64>>,
) -> impl IntoView {
    let shared = expect_context::<Shared>();
    let IncidentStory {
        incident,
        events,
        changes,
        runs,
        held,
        ..
    } = one;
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
    let mut log: Vec<_> = changes
        .iter()
        .map(|one| {
            let verdict = one.verdict.map(names::verdict);
            let state = names::state(one.state).0;
            let text = verdict.map_or(state.to_owned(), |verdict| format!("{state}, {verdict}"));
            (
                one.at,
                text,
                names::who(&one.actor, one.name.as_deref()),
                one.note.clone(),
            )
        })
        .collect();
    for run in &runs {
        let (what, actor) = match run.automatic {
            true => ("자동 실행", "playbook"),
            false => ("승인", run.actor.as_deref().unwrap_or("person")),
        };
        let who = names::who(actor, run.name.as_deref());
        let name = handling::title(shared, &run.playbook, run.undoes.is_some());
        log.push((
            run.started_at,
            format!("{name} {what}"),
            who,
            run.note.clone(),
        ));
        for one in &run.changes {
            let step = run.steps.iter().find(|step| step.number == one.step);
            let name = step.map_or(String::new(), |step| handling::label(shared, &step.task).0);
            let state = match one.state {
                // A failed attempt that the server repeats is not recorded.
                StepState::Pending => "이어서 실행",
                state => names::step(state),
            };
            let reason = one.reason.as_deref().map(names::reason);
            let reason = reason.map_or(String::new(), |reason| format!(", {reason}"));
            log.push((
                one.at,
                format!("{name} {state}{reason}"),
                names::who(&one.actor, one.name.as_deref()),
                one.note.clone(),
            ));
        }
    }
    for run in &runs {
        let (Some(left), Some(at)) = (run.unwatched(), run.ended_at) else {
            continue;
        };
        let by = changes.iter().find(|one| one.at == at);
        let who = by.map(|one| names::who(&one.actor, one.name.as_deref()));
        let text = format!("재발 확인 중단, {} 남음", length(left));
        log.push((at, text, who.unwrap_or_default(), None));
    }
    if let Some(held) = held {
        let text = names::held(&held.reason).to_owned();
        log.push((held.at, text, names::who("playbook", None), None));
    }
    log.sort_by_key(|(at, ..)| std::cmp::Reverse(*at));
    let before = seen.get_value();
    seen.set_value(log.first().map(|(at, ..)| *at).or(before));
    let new = move |at: i64| before.is_some_and(|before| at > before);
    let log = log
        .into_iter()
        .map(|(at, text, who, note)| view! {
            <li class:new=new(at)><span>{text}</span><small>{who}</small><time>{time(at)}</time>{note.map(|note| view! { <q>{note}</q> })}</li>
        })
        .collect_view();
    view! {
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
            <h3>"이벤트 유형"</h3>
            <ul class="kinds">{kinds}</ul>
            <h3>"상관분석"</h3>
            <ul class="kinds">{incident.rules.iter().map(|rule| view! { <li>{shared.rule(rule)}</li> }).collect_view()}</ul>
            <h3>"처리 기록"</h3>
            <ol class="log">{log}</ol>
    }
}
