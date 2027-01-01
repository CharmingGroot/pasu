//! How far the handling of one incident is, as a line of stages. No DOM.

use crate::api::{IncidentStory, Planned, Run, RunState, State, StepState, Task};

/// Stays the same from the plan to the end of the run.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Key {
    Waiting,
    Step(usize),
    /// Someone handles it without a playbook.
    Person,
    Watch,
    Resolved,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Look {
    /// Would be done if the plan was approved.
    Planned,
    Next,
    /// It is a person's turn.
    Turn,
    /// A connector is asked.
    Sent,
    Watched,
    Done,
    Failed,
    /// Not done, or not to its end, and the incident is resolved.
    Skipped,
}

#[derive(Clone, PartialEq)]
pub struct Stage {
    pub key: Key,
    pub look: Look,
    /// What comes after it has begun.
    pub passed: bool,
    pub task: Option<Task>,
    pub reason: Option<String>,
    /// When it was done.
    pub at: Option<i64>,
}

/// Steps that a person can approve, and how long nothing new may happen then.
#[derive(Clone, PartialEq)]
pub struct Preview {
    pub steps: Vec<Planned>,
    pub quiet_for: Option<i64>,
    /// The approval is on its way to the server.
    pub approved: bool,
}

/// The run that the page is about: the one at work, or the last playbook.
pub fn run(story: &IncidentStory) -> Option<&Run> {
    let runs = &story.runs;
    let at_work = runs.iter().rfind(|run| run.at_work());
    at_work.or_else(|| runs.iter().rfind(|run| run.undoes.is_none()))
}

pub fn stages(story: &IncidentStory, preview: Option<&Preview>) -> Vec<Stage> {
    let state = story.incident.state;
    let run = run(story).filter(|run| run.at_work() || state != State::Running);
    let first = |state| story.changes.iter().find(|one| one.state == state);
    let middle = match (run, preview) {
        (Some(run), _) if run.at_work() => of_run(run, state),
        (_, Some(preview)) => of_plan(preview),
        (Some(run), None) => of_run(run, state),
        (None, None) => {
            let begun = first(State::Running);
            let look = match state {
                State::Running => Some(Look::Turn),
                State::Resolved if begun.is_some() => Some(Look::Done),
                _ => None,
            };
            let at = begun.map(|one| one.at);
            look.map(|look| Stage {
                at,
                ..stage(Key::Person, look)
            })
            .into_iter()
            .collect()
        }
    };
    let begins = |one: &Stage| !matches!(one.look, Look::Planned | Look::Next);
    let waits = state == State::Waiting && !middle.iter().any(begins);
    let look = if waits { Look::Turn } else { Look::Done };
    let mut all = vec![stage(Key::Waiting, look)];
    all.extend(middle);
    all.push(match state {
        State::Resolved => stage(Key::Resolved, Look::Done),
        _ => stage(Key::Resolved, Look::Next),
    });
    all
}

fn stage(key: Key, look: Look) -> Stage {
    Stage {
        key,
        look,
        passed: look == Look::Done,
        task: None,
        reason: None,
        at: None,
    }
}

fn of_plan(preview: &Preview) -> Vec<Stage> {
    let steps = preview.steps.iter().enumerate().map(|(at, step)| {
        let sent = preview.approved && at == 0;
        let look = if sent { Look::Sent } else { Look::Planned };
        Stage {
            task: Some(step.task.clone()),
            ..stage(Key::Step(at), look)
        }
    });
    let watch = preview.quiet_for.map(|_| stage(Key::Watch, Look::Planned));
    steps.chain(watch).collect()
}

fn of_run(run: &Run, state: State) -> Vec<Stage> {
    let current = run.current().map(|step| step.number);
    let rest = match state {
        State::Resolved => Look::Skipped,
        _ => Look::Next,
    };
    let steps = run.steps.iter().enumerate().map(|(at, step)| {
        let look = match step.state {
            StepState::Done => Look::Done,
            StepState::Failed | StepState::Unknown => Look::Failed,
            StepState::Sending => Look::Sent,
            StepState::Pending if current != Some(step.number) => rest,
            StepState::Pending => match (run.state, &step.task) {
                (RunState::Running, Task::Manual { .. }) => Look::Turn,
                (RunState::Running, Task::Action { .. }) => Look::Sent,
                _ if state == State::Resolved => Look::Skipped,
                _ => Look::Failed,
            },
        };
        let last = run.changes.iter().rfind(|one| one.step == step.number);
        Stage {
            // Also a failed one, when the run goes on after it.
            passed: look == Look::Done || look == Look::Failed && current != Some(step.number),
            task: Some(step.task.clone()),
            reason: step.reason.clone(),
            at: last.map(|one| one.at).filter(|_| look == Look::Done),
            ..stage(Key::Step(at), look)
        }
    });
    let watch = run.quiet_for.map(|_| {
        let look = match run.state {
            RunState::Watching => Look::Watched,
            RunState::Finished if run.unwatched().is_some() => Look::Skipped,
            RunState::Finished => Look::Done,
            RunState::Recurred => Look::Failed,
            RunState::Stopped if current.is_none() && state != State::Resolved => Look::Failed,
            RunState::Running | RunState::Stopped => rest,
        };
        stage(Key::Watch, look)
    });
    steps.chain(watch).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn story(state: &str, runs: &str) -> IncidentStory {
        let text = format!(
            r#"{{"incident":{{"number":1,"state":"{state}","severity":"high","entity":"host=a",
                "rules":["r"],"first_at":1,"last_at":2,"state_since":2,"event_count":1,"kinds":{{}},"targets":{{}}}},
                "events":[],"changes":[],"runs":{runs}}}"#
        );
        serde_json::from_str(&text).unwrap()
    }

    /// Two requests with a task for a person between them.
    fn runs(state: &str, steps: [&str; 3]) -> String {
        let action = r#""do":"action","action":"a.b","target":"host","values":["a"]"#;
        let [one, two, three] = steps;
        format!(
            r#"[{{"number":1,"playbook":"p","state":"{state}","quiet_for":60,"started_at":1,"watched_from":null,
                "changes":[{{"at":5,"actor":"playbook","step":1,"state":"done","reason":null}}],"steps":[
                {{"number":1,{action},"keep_going":true,"state":"{one}","reason":null}},
                {{"number":2,"do":"manual","text":"t","keep_going":false,"state":"{two}","reason":null}},
                {{"number":3,{action},"keep_going":false,"state":"{three}","reason":null}}]}}]"#
        )
    }

    fn looks(story: &IncidentStory, preview: Option<&Preview>) -> Vec<Look> {
        stages(story, preview).iter().map(|one| one.look).collect()
    }

    #[test]
    fn a_run_goes_from_stage_to_stage() {
        use Look::{Done, Failed, Next, Sent, Skipped, Turn, Watched};
        let pending = ["pending"; 3];
        for (state, run, steps, expected) in [
            (
                "running",
                "running",
                pending,
                [Done, Sent, Next, Next, Next, Next],
            ),
            (
                "running",
                "running",
                ["done", "pending", "pending"],
                [Done, Done, Turn, Next, Next, Next],
            ),
            (
                "running",
                "running",
                ["failed", "done", "sending"],
                [Done, Failed, Done, Sent, Next, Next],
            ),
            (
                "running",
                "watching",
                ["done"; 3],
                [Done, Done, Done, Done, Watched, Next],
            ),
            (
                "waiting",
                "stopped",
                ["done", "done", "failed"],
                [Done, Done, Done, Failed, Next, Next],
            ),
            (
                "waiting",
                "stopped",
                ["done", "pending", "pending"],
                [Done, Done, Failed, Next, Next, Next],
            ),
            (
                "waiting",
                "stopped",
                ["done"; 3],
                [Done, Done, Done, Done, Failed, Next],
            ),
            (
                "waiting",
                "recurred",
                ["done"; 3],
                [Done, Done, Done, Done, Failed, Next],
            ),
            (
                "resolved",
                "stopped",
                ["done", "pending", "pending"],
                [Done, Done, Skipped, Skipped, Skipped, Done],
            ),
            (
                "resolved",
                "finished",
                ["done"; 3],
                [Done, Done, Done, Done, Done, Done],
            ),
        ] {
            let story = story(state, &runs(run, steps));
            assert_eq!(looks(&story, None), expected, "{state} {run} {steps:?}");
        }
        let story = story("running", &runs("running", ["failed", "done", "pending"]));
        let all = stages(&story, None);
        let passed: Vec<_> = all.iter().map(|one| one.passed).collect();
        assert_eq!(passed, [true, true, true, false, false, false]);
    }

    #[test]
    fn a_watch_that_a_person_ended_is_not_done() {
        let text = runs("finished", ["done"; 3]);
        for (ended, left, look) in [
            (1030, Some(30), Look::Skipped),
            (1060, None, Look::Done),
            (1075, None, Look::Done),
        ] {
            let watched = format!(r#""watched_from":1000,"ended_at":{ended}"#);
            let text = text.replace(r#""watched_from":null"#, &watched);
            let story = story("resolved", &text);
            assert_eq!(story.runs[0].unwatched(), left);
            assert_eq!(looks(&story, None)[4], look, "{ended}");
        }
    }

    #[test]
    fn a_plan_becomes_the_run_in_the_same_places() {
        use Look::{Done, Next, Planned, Sent, Turn};
        let action = r#"{"do":"action","action":"a.b","target":"host","values":["a"]}"#;
        let mut preview = Preview {
            steps: vec![serde_json::from_str(action).unwrap(); 3],
            quiet_for: Some(60),
            approved: false,
        };
        let before = story("waiting", "[]");
        assert_eq!(looks(&before, None), [Turn, Next]);
        assert_eq!(
            looks(&before, Some(&preview)),
            [Turn, Planned, Planned, Planned, Planned, Next]
        );
        preview.approved = true;
        assert_eq!(
            looks(&before, Some(&preview)),
            [Done, Sent, Planned, Planned, Planned, Next]
        );
        let after = story("running", &runs("running", ["pending"; 3]));
        let keys = |all: Vec<Stage>| all.iter().map(|one| one.key).collect::<Vec<_>>();
        // The plan of another playbook does not hide a run that is at work.
        assert_eq!(
            keys(stages(&before, Some(&preview))),
            keys(stages(&after, Some(&preview)))
        );
        assert_eq!(
            looks(&after, Some(&preview)),
            [Done, Sent, Next, Next, Next, Next]
        );
    }

    #[test]
    fn a_person_can_handle_it_without_a_playbook() {
        use Look::{Done, Next, Turn};
        assert_eq!(looks(&story("running", "[]"), None), [Done, Turn, Next]);
        assert_eq!(looks(&story("resolved", "[]"), None), [Done, Done]);
        // A run that was stopped before is not what happens now.
        let stopped = story("running", &runs("stopped", ["done", "pending", "pending"]));
        assert_eq!(looks(&stopped, None), [Done, Turn, Next]);
    }
}
