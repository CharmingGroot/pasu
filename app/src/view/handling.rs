//! What is done about one incident: the playbooks that fit, and the run of one.

use std::future::Future;

use leptos::prelude::*;
use leptos::task::spawn_local;

use super::parts::{Icon, Reason, Send};
use super::Shared;
use crate::api::{
    self, IncidentStory, Plan, Planned, Problem, Run, RunState, RunStep, Start, State, StepState,
    Task, Undo,
};
use crate::names::{self, SUBJECTS};
use crate::progress::Preview;
use crate::text::{length, number, time};

/// What a step is called, with an icon.
pub fn label(shared: Shared, task: &Task) -> (String, &'static str) {
    match task {
        Task::Action { action, .. } => shared.action(action),
        Task::Manual { text } => (text.clone(), names::USER),
    }
}

/// Which connector is asked, and about whom.
pub fn reach(shared: Shared, task: &Task) -> Option<String> {
    let Task::Action {
        action,
        target,
        values,
    } = task
    else {
        return None;
    };
    let connector = action
        .split_once('.')
        .map_or("", |(connector, _)| connector);
    let connector = shared.names.with(|names| names.connector(connector).0);
    let field = SUBJECTS.iter().find(|(id, ..)| id == target);
    let field = field.map_or(target.as_str(), |(_, name, _)| name);
    Some(format!("{connector} → {field} {}", values.join(", ")))
}

/// The other incidents that had the same done to one of the targets.
fn also(others: &[i64]) -> Option<String> {
    let numbers: Vec<_> = others.iter().map(i64::to_string).collect();
    (!numbers.is_empty()).then(|| format!("인시던트 {}에서도 실행함", numbers.join(", ")))
}

/// What a person can ask the server for here.
#[derive(Clone, Copy)]
struct Hand {
    number: i64,
    shared: Shared,
    busy: RwSignal<bool>,
    refused: RwSignal<Option<&'static str>>,
    pointed: Pointed,
    /// Why, for whatever is asked next.
    note: RwSignal<String>,
    open: Open,
}

/// Which playbook is open, and whether it was approved.
#[derive(Clone, Copy)]
pub struct Open {
    /// A single one is open, unless it was closed.
    chosen: RwSignal<Option<Option<Start>>>,
    /// Until the page has the run.
    approved: RwSignal<bool>,
}

impl Open {
    pub fn new() -> Self {
        Self {
            chosen: RwSignal::new(None),
            approved: RwSignal::new(false),
        }
    }

    /// What would be done if the open playbook was approved.
    pub fn preview(self, story: &IncidentStory) -> Option<Preview> {
        let plans = &story.plans;
        let (steps, quiet_for) = match self.chosen.get() {
            Some(None) => return None,
            Some(Some(Start::Playbook(name))) => {
                let plan = plans.iter().find(|one| one.playbook == name)?;
                (&plan.steps, plan.quiet_for)
            }
            Some(Some(Start::Undoes(run))) => {
                (&story.undos.iter().find(|one| one.run == run)?.steps, None)
            }
            None => match &plans[..] {
                [plan] if story.runs.iter().all(|one| one.undoes.is_some()) => {
                    (&plan.steps, plan.quiet_for)
                }
                _ => return None,
            },
        };
        Some(Preview {
            steps: steps.clone(),
            quiet_for,
            approved: self.approved.get(),
        })
    }
}

/// The field and the values of the step under the pointer.
pub type Pointed = RwSignal<Option<(String, Vec<String>)>>;

impl Hand {
    fn point(self, task: &Task) -> impl Fn() + 'static {
        let at = match task {
            Task::Action { target, values, .. } => Some((target.clone(), values.clone())),
            Task::Manual { .. } => None,
        };
        move || self.pointed.set(at.clone())
    }

    fn ask(self, work: impl Future<Output = Result<(), Problem>> + 'static) {
        if self.busy.get_untracked() {
            return;
        }
        self.busy.set(true);
        spawn_local(async move {
            let answer = work.await;
            if answer.is_ok() {
                self.note.try_set(String::new());
            } else {
                self.open.approved.try_set(false);
            }
            // The page can be closed by now.
            let _ = self.busy.try_set(false);
            let _ = self.refused.try_set(answer.err().map(Problem::text));
            self.shared.refresh();
        });
    }
}

#[component]
pub fn Handling(
    number: i64,
    answer: RwSignal<Option<IncidentStory>>,
    refused: RwSignal<Option<&'static str>>,
    pointed: Pointed,
    open: Open,
) -> impl IntoView {
    let hand = Hand {
        number,
        shared: expect_context(),
        busy: RwSignal::new(false),
        refused,
        pointed,
        note: RwSignal::new(String::new()),
        open,
    };
    let of = move |what: fn(&IncidentStory) -> Option<Run>| {
        answer.with(|one| one.as_ref().and_then(what))
    };
    let run =
        Memo::new(move |_| of(|one| one.runs.iter().rfind(|one| one.undoes.is_none()).cloned()));
    // Taking something back is a run of its own, below what it is about.
    let undoing =
        Memo::new(move |_| of(|one| one.runs.last().filter(|one| one.undoes.is_some()).cloned()));
    let undone = Memo::new(move |_| {
        answer.with(|one| {
            let runs = one.as_ref().map_or(&[][..], |one| &one.runs);
            let last = runs.iter().rfind(|one| one.undoes.is_none());
            last.is_some_and(|last| runs.iter().any(|one| one.undoes == Some(last.number)))
        })
    });
    let plans = Memo::new(move |_| {
        answer.with(|one| {
            let plans = one.as_ref()?.plans.iter().cloned();
            Some(plans.map(Offer::from).collect::<Vec<_>>())
        })
    });
    let undos = Memo::new(move |_| {
        answer.with(|one| {
            let undos = one.iter().flat_map(|one| one.undos.iter().cloned());
            undos.map(Offer::from).collect::<Vec<_>>()
        })
    });
    let resolved = Memo::new(move |_| {
        answer.with(|one| {
            one.as_ref()
                .is_some_and(|one| one.incident.state == State::Resolved)
        })
    });
    let held = Memo::new(move |_| {
        answer.with(|one| {
            let one = one.as_ref().filter(|one| one.runs.is_empty())?;
            let held = one.held.as_ref()?;
            (one.incident.state == State::Waiting).then(|| names::held(&held.reason))
        })
    });
    let chosen = open.chosen;
    // The approval stays on the screen until there is a run in its place.
    Effect::new(move |_| {
        answer.track();
        if open.approved.get_untracked() && !hand.busy.get_untracked() {
            open.approved.set(false);
            chosen.set(None);
        }
    });
    // What was under the pointer can be gone without the pointer leaving it.
    Effect::new(move |_| {
        run.track();
        undoing.track();
        plans.track();
        undos.track();
        chosen.track();
        pointed.set(None);
    });
    let nothing = move || {
        run.with(Option::is_none) && plans.with(|plans| plans.as_ref().is_some_and(Vec::is_empty))
    };
    view! {
        <h3>"플레이북"{move || held.get().map(|text| view! { <small>{text}</small> })}</h3>
        {move || run.get().map(|run| view! { <Running run hand over=Signal::derive(move || resolved.get() || undone.get())/> })}
        {move || undoing.get().map(|run| view! { <Running run hand over=Signal::stored(false)/> })}
        {move || plans.get().filter(|plans| !plans.is_empty()).map(|plans| {
            let single = plans.len() == 1 && run.with(Option::is_none);
            view! {
                <div class="plan">
                    {plans.into_iter().map(|offer| view! { <Offered offer hand single/> }).collect_view()}
                </div>
            }
        })}
        {move || Some(undos.get()).filter(|undos| !undos.is_empty()).map(|undos| view! {
            <div class="plan">
                {undos.into_iter().map(|offer| view! { <Offered offer hand single=false/> }).collect_view()}
            </div>
        })}
        {move || nothing().then(|| view! { <p class="no">"없음"</p> })}
    }
}

/// Steps to approve: of a playbook that fits, or to take back a run.
#[derive(Clone, PartialEq)]
struct Offer {
    /// Of what was shown.
    id: String,
    what: Start,
    playbook: String,
    automatic: bool,
    steps: Vec<Planned>,
    kept: Vec<Task>,
    quiet_for: Option<i64>,
}

impl From<Plan> for Offer {
    fn from(plan: Plan) -> Self {
        Self {
            id: plan.id,
            what: Start::Playbook(plan.playbook.clone()),
            playbook: plan.playbook,
            automatic: plan.automatic.is_some(),
            steps: plan.steps,
            kept: Vec::new(),
            quiet_for: plan.quiet_for,
        }
    }
}

impl From<Undo> for Offer {
    fn from(undo: Undo) -> Self {
        Self {
            id: undo.id,
            what: Start::Undoes(undo.run),
            playbook: undo.playbook,
            automatic: false,
            steps: undo.steps,
            kept: undo.kept,
            quiet_for: None,
        }
    }
}

/// The name of a playbook, or of taking it back.
pub fn title(shared: Shared, playbook: &str, undo: bool) -> String {
    let name = shared.playbook(playbook);
    if undo {
        format!("{name} 되돌리기")
    } else {
        name
    }
}

#[component]
fn Offered(offer: Offer, hand: Hand, single: bool) -> impl IntoView {
    let shared = hand.shared;
    let Open { chosen, approved } = hand.open;
    let id = StoredValue::new(offer.what.clone());
    let undo = matches!(offer.what, Start::Undoes(_));
    let playbook = offer.playbook.clone();
    let open = move || match chosen.get() {
        Some(open) => id.with_value(|id| open.as_ref() == Some(id)),
        None => single,
    };
    let count = offer.steps.len() as i64;
    let automatic = offer.automatic;
    let plan = StoredValue::new(offer);
    let steps = move || {
        plan.with_value(|plan| {
            plan.steps
                .iter()
                .map(|step| {
                    let (name, icon) = label(shared, &step.task);
                    let problem = step.problem.as_deref().map(names::reason);
                    let bad = problem.is_some();
                    let text = problem.or_else(|| reach(shared, &step.task));
                    let point = hand.point(&step.task);
                    view! {
                        <li class="now" class:er=bad on:mouseenter=move |_| point() on:mouseleave=move |_| hand.pointed.set(None)>
                            <Icon path=icon/><span>{name}</span>
                            {text.map(|text| view! { <small class:bad=bad>{text}</small> })}
                            {also(&step.also).map(|text| view! { <small class="bad">{text}</small> })}
                        </li>
                    }
                })
                .collect_view()
        })
    };
    let kept = move || {
        plan.with_value(|plan| {
            let row = |task: &Task| {
                let (name, icon) = label(shared, task);
                let text = reach(shared, task);
                view! {
                    <li>
                        <Icon path=icon/><span>{name}</span>
                        {text.map(|text| view! { <small>{text}</small> })}
                        <small>"되돌릴 수 없음"</small>
                    </li>
                }
            };
            plan.kept.iter().map(row).collect_view()
        })
    };
    let ready = plan.with_value(|plan| plan.steps.iter().all(|step| step.problem.is_none()));
    let quiet = plan.with_value(|plan| plan.quiet_for);
    view! {
        <button class="pt" aria-expanded=move || open().to_string()
            on:click=move |_| {
                let next = (!open()).then(|| id.get_value());
                chosen.set(Some(next));
            }>
            <Icon path=names::MORE/><b>{move || title(shared, &playbook, undo)}</b><small>{automatic.then_some("자동, ")}{number(count)}"단계"{quiet.map(|_| " + 재발 확인")}</small>
        </button>
        <Show when=open>
            <ol class="sp">
                {steps}{kept}
                {quiet.map(|quiet| view! {
                    <li class="now"><Icon path=names::EYE/><span>"재발 확인"</span><small>{length(quiet)}</small></li>
                })}
            </ol>
            <div class="act">
                <Reason note=hand.note/>
                <Send name=if undo { "승인하고 되돌리기" } else { "승인하고 실행" } busy=approved
                    attr:disabled=move || !ready || hand.busy.get() && !approved.get()
                    on:click=move |_| {
                        if hand.busy.get_untracked() || approved.get_untracked() {
                            return;
                        }
                        approved.set(true);
                        let plan = plan.with_value(|plan| plan.id.clone());
                        hand.ask(async move {
                            api::start(hand.number, id.get_value(), plan, &hand.note.get_untracked()).await
                        });
                    }/>
            </div>
        </Show>
    }
}

/// The last run, and what a person can do about the step that it is at.
#[component]
fn Running(
    run: Run,
    hand: Hand,
    /// Nothing can be done about it any more.
    #[prop(into)]
    over: Signal<bool>,
) -> impl IntoView {
    let shared = hand.shared;
    let at = run.current().map(|step| step.number);
    let (state, name, undo) = (run.state, run.playbook.clone(), run.undoes.is_some());
    let automatic = run.automatic;
    let bad = matches!(state, RunState::Stopped | RunState::Recurred);
    let steps = run
        .steps
        .iter()
        .map(|step| {
            let now = at == Some(step.number) && state != RunState::Finished;
            view! { <Step step=step.clone() state run=run.number now hand over/> }
        })
        .collect_view();
    let cut = run.unwatched();
    let watch = run.quiet_for.map(|quiet| {
        let until = run.watched_from.filter(|_| state == RunState::Watching);
        let text = match until {
            Some(from) => format!("{}까지", time(from + quiet)),
            None if state == RunState::Recurred => "재발함".to_owned(),
            None if cut.is_some() => "중단됨".to_owned(),
            None => length(quiet),
        };
        let done = state == RunState::Finished && cut.is_none();
        let icon = if done { names::CHECK } else { names::EYE };
        view! {
            <li class:dn=done class:now=state == RunState::Watching class:er=state == RunState::Recurred>
                <Icon path=icon/><span>"재발 확인"</span><small>{text}</small>
            </li>
        }
    });
    let said = cut.map_or(names::run(state), |_| "재발 확인 중단");
    view! {
        <div class="plan" class:live=run.at_work()>
            <div class="pt"><b>{move || title(shared, &name, undo)}</b><small class:bad=bad>{automatic.then_some("자동, ")}{said}</small></div>
            <ol class="sp">{steps}{watch}</ol>
        </div>
    }
}

#[component]
fn Step(
    step: RunStep,
    /// Of the run.
    state: RunState,
    run: i64,
    now: bool,
    hand: Hand,
    over: Signal<bool>,
) -> impl IntoView {
    let shared = hand.shared;
    let (name, icon) = label(shared, &step.task);
    let manual = matches!(step.task, Task::Manual { .. });
    let bad = matches!(step.state, StepState::Failed | StepState::Unknown);
    let icon = match step.state {
        StepState::Done => names::CHECK,
        _ if bad => names::CASE,
        _ => icon,
    };
    let reason = step.reason.as_deref().map(names::reason);
    let became = match (step.state, reason) {
        (StepState::Pending, Some(reason)) => Some(match step.give_up_at {
            Some(until) => format!("{reason}, {}까지 다시 시도", time(until)),
            None => format!("다시 시도함, {reason}"),
        }),
        (StepState::Pending | StepState::Done, _) => None,
        (state, Some(reason)) => Some(format!("{}, {reason}", names::step(state))),
        (state, None) => Some(names::step(state).to_owned()),
    };
    // A name for each thing that can be said about the step.
    let choices: Vec<(&str, StepState)> = match (state, step.state) {
        (RunState::Running, StepState::Pending) if manual => vec![("완료", StepState::Done)],
        (RunState::Stopped, StepState::Pending) => vec![("이어서 실행", StepState::Pending)],
        (RunState::Stopped, StepState::Failed | StepState::Unknown) => vec![
            ("다시 실행", StepState::Pending),
            ("완료로 표시", StepState::Done),
        ],
        _ => Vec::new(),
    };
    let choices = StoredValue::new(choices);
    let (at, from) = (step.number, step.state);
    let point = hand.point(&step.task);
    let can = move || now && !over.get() && choices.with_value(|all| !all.is_empty());
    view! {
        <li class:dn=step.state == StepState::Done class:er=bad class:now=now
            on:mouseenter=move |_| point() on:mouseleave=move |_| hand.pointed.set(None)>
            <Icon path=icon/><span>{name}</span>
            {reach(shared, &step.task).map(|text| view! { <small>{text}</small> })}
            {became.map(|text| view! { <small class:bad=bad>{text}</small> })}
            <Show when=can>
                <div class="act">
                    <Reason note=hand.note/>
                    {choices.get_value().into_iter().map(|(name, to)| view! {
                        <button class="b" disabled=hand.busy
                            on:click=move |_| hand.ask(async move {
                                api::decide(hand.number, run, at, from, to, &hand.note.get_untracked()).await
                            })>{name}</button>
                    }).collect_view()}
                </div>
            </Show>
        </li>
    }
}
