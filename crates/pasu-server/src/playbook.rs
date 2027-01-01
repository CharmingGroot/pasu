//! What a person can have done about an incident: when a playbook fits, its
//! steps, and whom they would reach.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::detect::RuleInfo;
use crate::event::Millis;
use crate::incident::Incident;
use crate::normalize::Connector;
use crate::run::{Run, RunState, RunStep, StepState};

const MAX_STEPS: usize = 20;
const MAX_TEXT: usize = 200;
/// A step for more targets than this is one that nobody can check.
pub const MAX_TARGETS: usize = 20;
/// A limit above this is none.
const MAX_PER_HOUR: u32 = 100;
const MAX_QUIET: Millis = 7 * 24 * 60 * 60 * 1000;

/// The part of an event that an action is about.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Target {
    Host,
    User,
    Process,
    SrcIp,
    DstIp,
    Run,
}

impl Target {
    /// The name of the field in a stored event.
    #[must_use]
    pub fn field(self) -> &'static str {
        match self {
            Self::Host => "host",
            Self::User => "user",
            Self::Process => "process",
            Self::SrcIp => "src_ip",
            Self::DstIp => "dst_ip",
            Self::Run => "run",
        }
    }
}

/// Something that a connector can be asked to do.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Action {
    pub target: Target,
    /// The action of the same connector that takes it back.
    pub undo: Option<String>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Playbook {
    name: String,
    when: When,
    steps: Vec<Step>,
    verify: Option<Verify>,
    /// Without it, a person approves each run.
    automatic: Option<Limit>,
    /// Another one when the file changes.
    #[serde(skip)]
    version: String,
    /// The name of its file.
    #[serde(skip)]
    file: String,
}

/// What a playbook looks at and asks for.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct PlaybookInfo {
    pub name: String,
    pub file: String,
    pub rules: Vec<String>,
    pub kinds: Vec<String>,
    pub actions: Vec<String>,
    /// How often in one hour it starts without a person, if it does.
    pub automatic: Option<u32>,
}

/// What an automatic playbook may do at most.
#[derive(Clone, Copy, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Limit {
    /// Incidents that it is started for in any hour.
    per_hour: u32,
}

/// A playbook that starts without a person.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Automatic {
    pub name: String,
    #[serde(skip)]
    pub version: String,
    /// What it asks connectors for.
    pub actions: Vec<String>,
}

/// Both parts have to fit. A part that is left out is not looked at.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct When {
    rules: Option<Rules>,
    kinds: Option<Kinds>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Rules {
    any: Vec<String>,
}

/// Has one of the two.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Kinds {
    any: Option<Vec<String>>,
    all: Option<Vec<String>>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Step {
    /// `connector.action`
    run: Option<String>,
    /// What a person has to do.
    manual: Option<String>,
    #[serde(default)]
    on_failure: OnFailure,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
enum OnFailure {
    #[default]
    Stop,
    Continue,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Verify {
    quiet_for: String,
}

/// A playbook with the targets of one incident. A person approves exactly
/// this: `id` is another one when anything in it changes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Plan {
    pub id: String,
    pub playbook: String,
    pub steps: Vec<Planned>,
    /// How long nothing new may happen before the incident is resolved.
    pub quiet_for: Option<Millis>,
    /// How often in one hour it starts without a person, if it does.
    pub automatic: Option<u32>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Planned {
    #[serde(flatten)]
    pub task: Task,
    pub keep_going: bool,
    /// Why the step cannot be done.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub problem: Option<Problem>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "do")]
pub enum Task {
    /// Asks a connector to do something.
    Action {
        /// `connector.action`
        action: String,
        target: Target,
        values: Vec<String>,
    },
    Manual {
        text: String,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Problem {
    /// No event of the incident names one.
    NoTarget,
    TooManyTargets,
    /// The configuration has no address for the actions of the connector.
    NoAddress,
}

impl Plan {
    #[must_use]
    pub fn is_ready(&self) -> bool {
        self.steps.iter().all(|step| step.problem.is_none())
    }
}

/// What a run had connectors do, to take back in the opposite order. A person
/// approves exactly this.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Undo {
    pub id: String,
    pub run: i64,
    pub playbook: String,
    pub steps: Vec<UndoStep>,
    /// What no action of the connector takes back.
    pub kept: Vec<Task>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct UndoStep {
    #[serde(flatten)]
    pub task: Task,
    /// The number of the step in the run.
    pub step: i64,
    #[serde(skip)]
    pub undone: String,
    /// Other incidents that had the same done to one of these targets.
    pub also: Vec<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub problem: Option<Problem>,
}

impl Undo {
    #[must_use]
    pub fn is_ready(&self) -> bool {
        self.steps.iter().all(|step| step.problem.is_none())
    }

    #[must_use]
    pub fn sealed(mut self) -> Self {
        self.id = String::new();
        self.id = hash(&serde_json::json!(self).to_string());
        self
    }
}

/// What an incident has that playbooks look at.
#[derive(Clone, Debug, Default)]
pub struct Facts {
    pub kinds: BTreeSet<String>,
    /// Up to [`MAX_TARGETS`] and one more, sorted.
    pub targets: BTreeMap<Target, Vec<String>>,
}

/// The playbooks of all bundles.
#[derive(Debug, Default)]
pub struct Playbooks {
    playbooks: Vec<Playbook>,
    /// By `connector.action`, with whether there is an address for it.
    actions: BTreeMap<String, (Action, bool)>,
}

impl Playbooks {
    /// Reads the playbooks of all connectors together: a step can use the
    /// actions of another one. Each connector comes with whether there is an
    /// address for its actions. Also says what is odd about them.
    pub fn new(
        connectors: &[(&Connector, bool)],
        rules: &[RuleInfo],
    ) -> Result<(Self, Vec<String>), String> {
        let mut out = Self::default();
        for (connector, usable) in connectors {
            for (action, about) in connector.actions() {
                let name = format!("{}.{action}", connector.name());
                out.actions.insert(name, (about.clone(), *usable));
            }
        }
        let rule_names: BTreeSet<&str> = rules.iter().map(|rule| rule.name.as_str()).collect();
        let kinds: BTreeSet<&str> = connectors
            .iter()
            .flat_map(|(connector, _)| connector.kinds())
            .map(String::as_str)
            .collect();
        let mut warnings = Vec::new();
        let mut names = BTreeSet::new();
        for (connector, _) in connectors {
            for (file, text) in connector.playbooks() {
                let mut playbook = Playbook::read(connector.name(), text)
                    .and_then(|one| out.check_actions(&one).map(|()| one))
                    .map_err(|reason| format!("{file}: {reason}"))?;
                if !names.insert(playbook.name.clone()) {
                    return Err(format!("{file}: another playbook has the same name"));
                }
                for odd in playbook.oddities(&rule_names, &kinds) {
                    warnings.push(format!("{file}: {odd}"));
                }
                for action in playbook.steps.iter().filter_map(|step| step.run.as_ref()) {
                    if !out.actions[action].1 {
                        warnings.push(format!(
                            "{file}: `{action}` has no address in the configuration"
                        ));
                    }
                }
                playbook.file.clone_from(file);
                out.playbooks.push(playbook);
            }
        }
        out.playbooks.sort_by(|a, b| a.name.cmp(&b.name));
        Ok((out, warnings))
    }

    fn check_actions(&self, playbook: &Playbook) -> Result<(), String> {
        let mut actions = playbook.steps.iter().filter_map(|step| step.run.as_ref());
        match actions.find(|name| !self.actions.contains_key(*name)) {
            Some(name) => Err(format!("no connector has the action `{name}`")),
            None => Ok(()),
        }
    }

    #[must_use]
    pub fn names(&self) -> Vec<&str> {
        self.playbooks.iter().map(|one| one.name.as_str()).collect()
    }

    #[must_use]
    pub fn infos(&self) -> Vec<PlaybookInfo> {
        let playbooks = self.playbooks.iter();
        playbooks
            .map(|one| PlaybookInfo {
                name: one.name.clone(),
                file: one.file.clone(),
                rules: one.when.rules().cloned().collect(),
                kinds: one.when.kinds().cloned().collect(),
                actions: one.actions(),
                automatic: one.automatic.map(|limit| limit.per_hour),
            })
            .collect()
    }

    #[must_use]
    pub fn automatic(&self) -> Vec<Automatic> {
        let automatic = self.playbooks.iter().filter(|one| one.automatic.is_some());
        automatic
            .map(|one| Automatic {
                name: one.name.clone(),
                version: one.version.clone(),
                actions: one.actions(),
            })
            .collect()
    }

    #[must_use]
    pub fn actions(&self) -> Vec<&str> {
        self.actions.keys().map(String::as_str).collect()
    }

    /// Every target that an action can have.
    #[must_use]
    pub fn targets(&self) -> BTreeSet<Target> {
        self.actions
            .values()
            .map(|(action, _)| action.target)
            .collect()
    }

    /// Whether a playbook fits an incident of these rules and kinds and has an
    /// address for each of its actions.
    #[must_use]
    pub fn can_start(&self, rules: &[String], kinds: &BTreeSet<String>) -> bool {
        self.playbooks.iter().any(|one| {
            let mut actions = one.steps.iter().filter_map(|step| step.run.as_ref());
            one.when.fits(rules, kinds) && actions.all(|action| self.actions[action].1)
        })
    }

    /// The playbooks that fit an incident, with whom their steps would reach.
    #[must_use]
    pub fn plans(&self, incident: &Incident, facts: &Facts) -> Vec<Plan> {
        self.playbooks
            .iter()
            .filter(|playbook| playbook.when.fits(&incident.rules, &facts.kinds))
            .map(|playbook| self.plan(playbook, incident.number, facts))
            .collect()
    }

    fn plan(&self, playbook: &Playbook, incident: i64, facts: &Facts) -> Plan {
        let steps = playbook
            .steps
            .iter()
            .map(|step| {
                let (task, problem) = match (&step.run, &step.manual) {
                    (Some(action), _) => self.action(action, facts),
                    (None, text) => {
                        let text = text.clone().unwrap_or_default();
                        (Task::Manual { text }, None)
                    }
                };
                Planned {
                    task,
                    keep_going: step.on_failure == OnFailure::Continue,
                    problem,
                }
            })
            .collect();
        let mut plan = Plan {
            id: String::new(),
            playbook: playbook.name.clone(),
            steps,
            quiet_for: playbook.quiet_for(),
            automatic: playbook.automatic.map(|limit| limit.per_hour),
        };
        plan.id = digest(incident, &plan);
        plan
    }

    /// `None` for a run that is at work, or that has nothing to take back. A
    /// step that may have been carried out is taken back too.
    #[must_use]
    pub fn undo(&self, run: &Run) -> Option<Undo> {
        let at_work = matches!(run.state, RunState::Running | RunState::Watching);
        let sending = |step: &RunStep| step.state == StepState::Sending;
        if at_work || run.undoes.is_some() || run.steps.iter().any(sending) {
            return None;
        }
        let (mut steps, mut kept) = (Vec::new(), Vec::new());
        for step in run.steps.iter().rev() {
            let Task::Action {
                action: undone,
                target,
                values,
            } = &step.task
            else {
                continue;
            };
            if !matches!(step.state, StepState::Done | StepState::Unknown) {
                continue;
            }
            let known = self.actions.get(undone);
            let known = known.filter(|(action, _)| action.target == *target);
            let undo = known.and_then(|(action, usable)| Some((action.undo.as_ref()?, usable)));
            let (Some((undo, usable)), Some((connector, _))) = (undo, undone.split_once('.'))
            else {
                kept.push(step.task.clone());
                continue;
            };
            steps.push(UndoStep {
                task: Task::Action {
                    action: format!("{connector}.{undo}"),
                    target: *target,
                    values: values.clone(),
                },
                step: step.number,
                undone: undone.clone(),
                also: Vec::new(),
                problem: (!usable).then_some(Problem::NoAddress),
            });
        }
        (!steps.is_empty()).then(|| Undo {
            id: String::new(),
            run: run.number,
            playbook: run.playbook.clone(),
            steps,
            kept,
        })
    }

    fn action(&self, name: &str, facts: &Facts) -> (Task, Option<Problem>) {
        let (action, usable) = &self.actions[name];
        let mut values = facts
            .targets
            .get(&action.target)
            .cloned()
            .unwrap_or_default();
        let problem = if values.is_empty() {
            Some(Problem::NoTarget)
        } else if values.len() > MAX_TARGETS {
            Some(Problem::TooManyTargets)
        } else {
            (!usable).then_some(Problem::NoAddress)
        };
        values.truncate(MAX_TARGETS);
        let task = Task::Action {
            action: name.to_owned(),
            target: action.target,
            values,
        };
        (task, problem)
    }
}

fn digest(incident: i64, plan: &Plan) -> String {
    hash(&serde_json::json!([incident, plan]).to_string())
}

fn hash(text: &str) -> String {
    let digest = Sha256::digest(text);
    digest[..16]
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

impl Playbook {
    fn read(bundle: &str, text: &str) -> Result<Self, String> {
        let mut one: Self = yaml_serde::from_str(text).map_err(|error| error.to_string())?;
        let is_name = |c: char| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-';
        if !one.name.starts_with(&format!("{bundle}-")) || !one.name.chars().all(is_name) {
            return Err(format!(
                "the name must begin with `{bundle}-` and have only the characters a-z, 0-9 and -"
            ));
        }
        if let Some(kinds) = &one.when.kinds {
            if kinds.any.is_some() == kinds.all.is_some() {
                return Err("`kinds` has either `any` or `all`".to_owned());
            }
        }
        if !(1..=MAX_STEPS).contains(&one.steps.len()) {
            return Err(format!("a playbook has 1 to {MAX_STEPS} steps"));
        }
        for (at, step) in one.steps.iter().enumerate() {
            step.check()
                .map_err(|reason| format!("step {}: {reason}", at + 1))?;
        }
        if let Some(verify) = &one.verify {
            let quiet = duration(&verify.quiet_for);
            if !quiet.is_some_and(|quiet| (1..=MAX_QUIET).contains(&quiet)) {
                return Err("`quiet_for` must be a time such as 30m or 2h, up to 7d".to_owned());
            }
        }
        if let Some(limit) = one.automatic {
            if !(1..=MAX_PER_HOUR).contains(&limit.per_hour) {
                return Err(format!("`per_hour` must be 1 to {MAX_PER_HOUR}"));
            }
        }
        one.version = hash(text);
        Ok(one)
    }

    fn actions(&self) -> Vec<String> {
        let steps = self.steps.iter();
        steps.filter_map(|step| step.run.clone()).collect()
    }

    fn quiet_for(&self) -> Option<Millis> {
        duration(&self.verify.as_ref()?.quiet_for)
    }

    fn oddities(&self, rules: &BTreeSet<&str>, kinds: &BTreeSet<&str>) -> Vec<String> {
        let mut odd = Vec::new();
        if self.when.rules.is_none() && self.when.kinds.is_none() {
            odd.push("`when` is empty, so the playbook never fits".to_owned());
        }
        for rule in self
            .when
            .rules()
            .filter(|rule| !rules.contains(rule.as_str()))
        {
            odd.push(format!("there is no rule `{rule}`"));
        }
        for kind in self
            .when
            .kinds()
            .filter(|kind| !kinds.contains(kind.as_str()))
        {
            odd.push(format!("no event is a `{kind}`"));
        }
        odd
    }
}

impl When {
    fn rules(&self) -> impl Iterator<Item = &String> {
        self.rules.iter().flat_map(|rules| &rules.any)
    }

    fn kinds(&self) -> impl Iterator<Item = &String> {
        let kinds = self.kinds.iter();
        kinds.flat_map(|kinds| kinds.any.iter().chain(&kinds.all).flatten())
    }

    fn fits(&self, rules: &[String], kinds: &BTreeSet<String>) -> bool {
        let found = |wanted: &Rules| wanted.any.iter().any(|rule| rules.contains(rule));
        let rules = self.rules.as_ref().map(found);
        let has = |kind: &String| kinds.contains(kind);
        let kinds = self.kinds.as_ref().map(|kinds| {
            kinds.any.iter().flatten().any(has)
                || matches!(&kinds.all, Some(all) if !all.is_empty() && all.iter().all(has))
        });
        (rules.is_some() || kinds.is_some()) && rules.unwrap_or(true) && kinds.unwrap_or(true)
    }
}

impl Step {
    fn check(&self) -> Result<(), String> {
        match (&self.run, &self.manual) {
            (Some(_), None) => Ok(()),
            (None, Some(text)) => {
                if self.on_failure == OnFailure::Continue {
                    return Err("`on_failure` is for `run`".to_owned());
                }
                let length = text.chars().count();
                if text.trim() != text
                    || !(1..=MAX_TEXT).contains(&length)
                    || text.chars().any(char::is_control)
                {
                    return Err(format!(
                        "a text must be one line of 1 to {MAX_TEXT} characters"
                    ));
                }
                Ok(())
            }
            _ => Err("a step has either `run` or `manual`".to_owned()),
        }
    }
}

/// A whole number of seconds, minutes, hours or days, such as `30m`.
fn duration(text: &str) -> Option<Millis> {
    let (number, unit) = text.split_at_checked(text.len().checked_sub(1)?)?;
    let unit = match unit {
        "s" => 1000,
        "m" => 60 * 1000,
        "h" => 60 * 60 * 1000,
        "d" => 24 * 60 * 60 * 1000,
        _ => return None,
    };
    let number = number.parse::<u32>().ok()?;
    Millis::from(number).checked_mul(unit)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_time_is_a_number_with_a_unit() {
        assert_eq!(duration("30m"), Some(1_800_000));
        assert_eq!(duration("2h"), Some(7_200_000));
        for text in ["", "m", "30", "-1m", "1.5h", "30분"] {
            assert_eq!(duration(text), None, "{text}");
        }
    }

    #[test]
    fn a_playbook_that_cannot_work_is_refused() {
        let read = |rest: &str| Playbook::read("box", &format!("name: box-a\n{rest}"));
        assert!(read("when: {}\nsteps: [{manual: 확인}]").is_ok());
        for rest in [
            "when: {}\nsteps: []",
            "when: {}\nsteps: [{}]",
            "when: {}\nsteps: [{run: a.b, manual: 확인}]",
            "when: {}\nsteps: [{manual: 확인, on_failure: continue}]",
            "when: {}\nsteps: [{manual: ' '}]",
            "when: {}\nsteps: [{manual: 확인}]\nverify: {quiet_for: 8d}",
            "when: {kinds: {any: [a], all: [b]}}\nsteps: [{manual: 확인}]",
            "when: {}\nsteps: [{manual: 확인}]\nmode: auto",
            "when: {}\nsteps: [{manual: 확인}]\nautomatic: {}",
            "when: {}\nsteps: [{manual: 확인}]\nautomatic: {per_hour: 0}",
            "when: {}\nsteps: [{manual: 확인}]\nautomatic: {per_hour: 101}",
        ] {
            assert!(read(rest).is_err(), "{rest}");
        }
        assert!(Playbook::read("other", "name: box-a\nwhen: {}\nsteps: [{manual: 확인}]").is_err());
    }
}
