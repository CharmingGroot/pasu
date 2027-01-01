//! Where the handling of an incident is, over the whole width of its page.

use leptos::prelude::*;

use super::handling::{label, reach, Pointed};
use super::parts::Icon;
use super::Shared;
use crate::api::{IncidentStory, Run, State, Task};
use crate::names;
use crate::progress::{self, Key, Look, Preview, Stage};
use crate::text::{length, time};

/// More stages than this have names only where something happens.
const NAMED: usize = 9;
/// Between two stages that end with the same answer, in milliseconds.
const APART: usize = 220;

/// The stages, and how many of them had passed before the last change.
type Course = (Vec<Stage>, usize);

#[component]
pub fn Way(
    answer: RwSignal<Option<IncidentStory>>,
    #[prop(into)] preview: Signal<Option<Preview>>,
    pointed: Pointed,
) -> impl IntoView {
    let shared = expect_context::<Shared>();
    let course = Memo::new(move |old: Option<&Course>| {
        let all = answer.with(|one| {
            let preview = preview.get();
            one.as_ref()
                .map_or(Vec::new(), |one| progress::stages(one, preview.as_ref()))
        });
        let passed = |all: &[Stage]| all.iter().take_while(|one| one.passed).count();
        let before = old.filter(|old| !old.0.is_empty());
        let before = before.map_or(passed(&all), |old| passed(&old.0));
        (all, before)
    });
    let keys = move || course.with(|(all, _)| all.iter().map(|one| one.key).collect::<Vec<_>>());
    let works = move || {
        let at_work = |one: &Stage| matches!(one.look, Look::Sent | Look::Watched);
        course.with(|(all, _)| all.iter().any(at_work))
    };
    view! {
        <ol class="way" class:on=works class:many=move || course.with(|(all, _)| all.len() > NAMED) aria-label="처리 진행">
            <For each=keys key=|key| *key let:key>
                {
                    let one = Memo::new(move |_| {
                        course.with(|(all, _)| all.iter().find(|one| one.key == key).cloned())
                    });
                    let look = move || one.with(|one| one.as_ref().map_or(Look::Next, |one| one.look));
                    let delay = move || course.with(|(all, before)| {
                        let at = all.iter().position(|one| one.key == key).unwrap_or(0);
                        format!("{}ms", at.saturating_sub(*before) * APART)
                    });
                    let icon = Signal::derive(move || one.with(|one| icon(shared, one.as_ref())));
                    // Names can be cut off.
                    let title = move || one.with(|one| {
                        let one = one.as_ref()?;
                        let reach = one.task.as_ref().and_then(|task| reach(shared, task));
                        let reach = reach.map_or(String::new(), |reach| format!(", {reach}"));
                        Some(format!("{}{reach}", name(shared, one)))
                    });
                    let text = move || answer.with(|story| {
                        one.with(|one| said(story.as_ref()?, one.as_ref()?, preview.with(Option::is_some)))
                    });
                    // It was begun, so it is not as faint as what never was.
                    let cut = move || key == Key::Watch && look() == Look::Skipped && answer.with(|story| {
                        let run = story.as_ref().and_then(progress::run);
                        run.and_then(Run::unwatched).is_some()
                    });
                    // The ring fills while nothing new happens.
                    let watch = move || (look() == Look::Watched).then(|| answer.with(|story| {
                        let run = progress::run(story.as_ref()?)?;
                        let gone = js_sys::Date::now() as i64 - run.watched_from?;
                        Some(format!("animation-duration:{}ms;animation-delay:{}ms", run.quiet_for?, -gone))
                    })).flatten();
                    let point = move |_| pointed.set(one.with(|one| match one.as_ref()?.task.as_ref()? {
                        Task::Action { target, values, .. } => Some((target.clone(), values.clone())),
                        Task::Manual { .. } => None,
                    }));
                    view! {
                        <li class=move || class(look()) class:past=move || one.with(|one| one.as_ref().is_some_and(|one| one.passed))
                            class:cut=cut
                            aria-current=move || matches!(look(), Look::Turn | Look::Sent | Look::Watched).then_some("step")
                            style:--d=delay title=title
                            on:mouseenter=point on:mouseleave=move |_| pointed.set(None)>
                            <i class="at">
                                <Icon path=icon/>
                                <svg viewBox="0 0 34 34" aria-hidden="true"><circle cx="17" cy="17" r="15.6" pathLength="1" style=watch/></svg>
                            </i>
                            <i class="ln"><i></i></i>
                            <b>{move || one.with(|one| one.as_ref().map(|one| name(shared, one)))}</b>
                            <small>{text}</small>
                        </li>
                    }
                }
            </For>
        </ol>
    }
}

fn class(look: Look) -> &'static str {
    match look {
        Look::Planned => "planned",
        Look::Next => "next",
        Look::Turn => "now",
        Look::Sent => "now sent",
        Look::Watched => "now watched",
        Look::Done => "done",
        Look::Failed => "failed",
        Look::Skipped => "skipped",
    }
}

fn name(shared: Shared, one: &Stage) -> String {
    match (&one.task, one.key) {
        (Some(task), _) => label(shared, task).0,
        (None, Key::Person) => "직접 처리".to_owned(),
        (None, Key::Watch) => "재발 확인".to_owned(),
        (None, Key::Resolved) => names::state(State::Resolved).0.to_owned(),
        (None, Key::Waiting | Key::Step(_)) => names::state(State::Waiting).0.to_owned(),
    }
}

fn icon(shared: Shared, one: Option<&Stage>) -> &'static str {
    let Some(one) = one else { return names::CHECK };
    match (one.look, &one.task, one.key) {
        (Look::Done, ..) | (_, None, Key::Resolved) => names::CHECK,
        (Look::Failed, ..) => names::CASE,
        (_, Some(task), _) => label(shared, task).1,
        (_, None, Key::Person) => names::USER,
        (_, None, Key::Watch) => names::EYE,
        (_, None, Key::Waiting | Key::Step(_)) => names::CLOCK,
    }
}

/// The words below the name.
fn said(story: &IncidentStory, one: &Stage, offered: bool) -> Option<String> {
    let run = progress::run(story);
    let quiet = run.and_then(|run| run.quiet_for);
    let begun = story
        .changes
        .iter()
        .rfind(|one| one.state == State::Running);
    let reason = one.reason.as_deref().map(names::reason);
    match (one.key, one.look) {
        (Key::Watch, Look::Skipped) if run.and_then(Run::unwatched).is_some() => {
            Some("중단됨".to_owned())
        }
        (_, Look::Skipped) => Some("안 함".to_owned()),
        (Key::Waiting, Look::Turn) if offered => Some("승인 필요".to_owned()),
        (Key::Waiting, Look::Turn) => (!story.plans.is_empty()).then(|| "플레이북 선택".to_owned()),
        (Key::Waiting, _) => {
            // Without a playbook the next stage says who.
            let run = run.filter(|run| run.at_work() || story.incident.state != State::Running)?;
            Some(match run.automatic {
                true => "자동 실행".to_owned(),
                false => {
                    let actor = run.actor.as_deref().unwrap_or("person");
                    format!("{} 승인", names::who(actor, run.name.as_deref()))
                }
            })
        }
        (Key::Person, _) => begun.map(|one| names::who(&one.actor, one.name.as_deref())),
        (Key::Step(_), Look::Turn) => Some("사람이 할 일".to_owned()),
        (Key::Step(_), Look::Sent) if reason.is_some() => Some("다시 시도 중".to_owned()),
        (Key::Step(_), Look::Sent) => Some("실행 중".to_owned()),
        (Key::Step(_), Look::Failed) => Some(reason.unwrap_or_else(|| "멈춤".to_owned())),
        (Key::Step(_), _) => one.at.map(time),
        (Key::Watch, Look::Watched) => Some(format!("{}까지", time(run?.watched_from? + quiet?))),
        (Key::Watch, Look::Next) => quiet.map(length),
        (Key::Watch, Look::Failed) => run.map(|run| names::run(run.state).to_owned()),
        (Key::Watch, _) => None,
        (Key::Resolved, _) => story
            .incident
            .verdict
            .map(names::verdict)
            .map(str::to_owned),
    }
}
