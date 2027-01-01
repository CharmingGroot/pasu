//! What the server answers, and how a screen asks for it. The window makes
//! the requests, so no address or token gets here.

use std::collections::BTreeMap;

use leptos::prelude::*;
use leptos::task::spawn_local;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use wasm_bindgen::prelude::*;

#[wasm_bindgen]
extern "C" {
    #[wasm_bindgen(catch, js_namespace = ["window", "__TAURI__", "core"], js_name = invoke)]
    async fn invoke(command: &str, arguments: JsValue) -> Result<JsValue, JsValue>;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Problem {
    NotConnected,
    Unreachable,
    Session,
    Token,
    Credentials,
    Password,
    Limits,
    Wait,
    NoAccount,
    UnknownName,
    NameTaken,
    Sample,
    OldServer,
    OldApp,
    Changed,
    Keychain,
    Failed,
}

impl Problem {
    pub fn text(self) -> &'static str {
        match self {
            Self::NotConnected => "연결된 서버 없음",
            Self::Unreachable => "서버 응답 없음",
            Self::Session => "다시 로그인 필요",
            Self::Token => "API 토큰이 맞지 않음",
            Self::Credentials => "이름이나 비밀번호가 맞지 않음",
            Self::Password => "현재 비밀번호가 맞지 않음",
            Self::Limits => "이름은 64자까지, 비밀번호는 12~128자",
            Self::Wait => "여러 번 틀림. 30초 뒤 다시 시도",
            Self::NoAccount => "서버에 계정이 없음",
            Self::UnknownName => "없는 이름",
            Self::NameTaken => "이미 있는 이름",
            Self::Sample => "JSON 객체, 한 줄에 객체 하나, 객체의 배열만 가능 (512KB까지)",
            Self::OldServer => "서버 업데이트 필요",
            Self::OldApp => "앱 업데이트 필요",
            Self::Changed => "이미 변경된 상태",
            Self::Keychain => "키체인에 저장하지 못함",
            Self::Failed => "서버 오류",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Period {
    Hour,
    Day,
    Week,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum State {
    Waiting,
    Running,
    Resolved,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    TruePositive,
    FalsePositive,
    Undecided,
}

#[derive(Clone, PartialEq, Serialize)]
#[serde(rename_all = "snake_case", tag = "of")]
pub enum Resource {
    Overview {
        period: Period,
    },
    Events {
        connector: Option<String>,
        /// Empty for events without a kind.
        kind: Option<String>,
        period: Period,
        /// Several with a comma between them.
        severity: Option<String>,
        /// Words to find.
        q: Option<String>,
        /// The number of the asset that they are about.
        asset: Option<String>,
        before: Option<i64>,
        limit: u32,
    },
    Incidents {
        state: Option<State>,
        /// Several with a comma between them, as in the next three.
        severity: Option<String>,
        kind: Option<String>,
        /// States of the last playbook, or `none`.
        run: Option<String>,
        verdict: Option<String>,
        /// Words to find.
        q: Option<String>,
        /// The rule that they go by.
        rule: Option<String>,
        /// Leaves out those that were resolved before.
        period: Option<Period>,
        /// Leaves out open ones without an event since then.
        active: Option<Period>,
        /// The number of the asset that an event of them is about.
        asset: Option<String>,
        /// The most severe first instead of the newest, without `before`.
        worst_first: bool,
        before: Option<i64>,
        limit: u32,
    },
    /// All incidents by state and rule, without those resolved before the period.
    Groups {
        /// As for a list of them.
        severity: Option<String>,
        kind: Option<String>,
        run: Option<String>,
        verdict: Option<String>,
        q: Option<String>,
        asset: Option<String>,
        period: Period,
        active: Option<Period>,
    },
    /// How many events of a period are found.
    Flows {
        period: Period,
        severity: Option<String>,
        q: Option<String>,
        asset: Option<String>,
    },
    Incident {
        number: i64,
    },
    Assets {
        /// Words to find.
        q: Option<String>,
    },
    Asset {
        number: i64,
    },
    /// What all bundles together are.
    Setup,
    Storage,
    /// The bundles that a connector can be added from.
    Templates,
    /// The bundle of a connector, with its texts.
    Bundle {
        connector: String,
    },
    /// The newest first.
    Revisions {
        connector: String,
    },
    Revision {
        connector: String,
        number: i64,
    },
}

impl Resource {
    /// The newest incidents, of one state or of all.
    pub fn incidents(state: Option<State>, limit: u32) -> Self {
        Self::Incidents {
            state,
            severity: None,
            kind: None,
            run: None,
            verdict: None,
            q: None,
            rule: None,
            period: None,
            active: None,
            asset: None,
            worst_first: false,
            before: None,
            limit,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AssetKind {
    Host,
    User,
    Agent,
}

/// Why a person should look at an asset.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Doubt {
    /// The connector should have it.
    Missing(String),
    NamesDiffer,
    SameName,
}

#[derive(Clone, PartialEq, Deserialize)]
pub struct Asset {
    pub number: i64,
    pub kind: AssetKind,
    pub name: String,
    pub team: Option<String>,
    pub sources: Vec<String>,
    pub doubts: Vec<Doubt>,
    pub seen_at: i64,
    /// Those that are open.
    pub incidents: Vec<i64>,
    pub severity: Option<String>,
    /// How many others fail with it, if many use it.
    #[serde(default)]
    pub affected: Option<usize>,
}

impl Asset {
    /// Its name in lists and in the picture.
    pub fn called(&self) -> &str {
        match self.kind {
            AssetKind::Host => crate::text::host(&self.name),
            _ => &self.name,
        }
    }
}

/// `from` uses `to`, or was only seen to reach it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
pub struct Link {
    pub from: i64,
    pub to: i64,
    pub observed: bool,
}

#[derive(Clone, PartialEq, Deserialize)]
pub struct AssetSource {
    pub connector: String,
    pub silent: bool,
    pub assets: usize,
}

#[derive(Clone, Default, PartialEq, Deserialize)]
pub struct Inventory {
    pub total: usize,
    pub sources: Vec<AssetSource>,
    pub assets: Vec<Asset>,
    pub links: Vec<Link>,
    /// Why the assets were not checked.
    pub incomplete: Option<String>,
}

/// One asset, and what each source says of it.
#[derive(Clone, PartialEq, Deserialize)]
pub struct AssetStory {
    pub asset: Asset,
    pub records: Vec<AssetRecord>,
    /// The assets that fail with it.
    pub affected: Vec<i64>,
    /// An older server does not say them.
    #[serde(default)]
    pub rules: Vec<Watched>,
}

/// A rule that waits with events about an asset.
#[derive(Clone, PartialEq, Deserialize)]
pub struct Watched {
    pub rule: String,
    /// The number of events of each kind.
    pub kinds: BTreeMap<String, i64>,
    pub until: i64,
}

#[derive(Clone, PartialEq, Deserialize)]
pub struct AssetRecord {
    /// Empty for what the events say.
    pub connector: String,
    pub name: String,
    pub macs: Vec<String>,
    pub ips: Vec<String>,
    pub team: Option<String>,
    pub last_at: i64,
}

#[derive(Clone, Default, PartialEq, Deserialize)]
pub struct Overview {
    pub since: i64,
    pub now: i64,
    pub bar_width: i64,
    pub connectors: Vec<Connector>,
    pub flows: Vec<Flow>,
    pub rules: Vec<Rule>,
    pub incidents: IncidentTotal,
    /// A server without them is shown with ids.
    #[serde(default)]
    pub names: Labels,
    #[serde(default)]
    pub automation: Automation,
    #[serde(default)]
    pub storage: Room,
    /// Kinds of work that stopped on the server.
    #[serde(default)]
    pub stalled: Vec<String>,
    /// The newest first.
    #[serde(default)]
    pub restorations: Vec<Restoration>,
}

/// The server was put back to a backup, which has nothing of this time.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
pub struct Restoration {
    pub backup_at: i64,
    pub restored_at: i64,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Level {
    #[default]
    Enough,
    Low,
    /// Old events are removed before their time.
    Clearing,
    /// The server takes no events.
    Refusing,
}

/// The disk of the server.
#[derive(Clone, Copy, Default, PartialEq, Deserialize)]
pub struct Room {
    pub level: Level,
    /// `None` where the system does not tell.
    pub free_bytes: Option<u64>,
    pub disk_bytes: Option<u64>,
}

#[derive(Clone, PartialEq, Deserialize)]
pub struct Storage {
    pub room: Room,
    pub database: Size,
    pub oldest_received_at: Option<i64>,
    pub losses: Vec<Loss>,
    /// `None` also for a server that makes no backups.
    #[serde(default)]
    pub backup: Option<Backup>,
    #[serde(default)]
    pub restorations: Vec<Restoration>,
}

/// The copies of the database.
#[derive(Clone, PartialEq, Deserialize)]
pub struct Backup {
    pub count: usize,
    pub last: Option<Copied>,
    pub failure: Option<Failure>,
}

#[derive(Clone, Copy, PartialEq, Deserialize)]
pub struct Copied {
    pub at: i64,
}

#[derive(Clone, PartialEq, Deserialize)]
pub struct Failure {
    pub reason: String,
}

#[derive(Clone, Copy, PartialEq, Deserialize)]
pub struct Size {
    pub bytes: u64,
    pub reusable_bytes: u64,
}

/// Events that were removed or not taken, of one connector.
#[derive(Clone, PartialEq, Deserialize)]
pub struct Loss {
    pub cause: String,
    pub records: i64,
}

/// Playbooks that start without a person, and whether all of them are stopped.
#[derive(Clone, Default, PartialEq, Deserialize)]
pub struct Automation {
    pub stopped: bool,
    /// Who used the switch last.
    #[serde(default)]
    pub name: Option<String>,
    pub playbooks: Vec<String>,
}

/// What waits and runs, however old, and what was resolved in the period.
#[derive(Clone, Default, PartialEq, Deserialize)]
pub struct IncidentTotal {
    pub waiting: i64,
    pub running: i64,
    pub resolved: i64,
    /// Those opened in the period.
    pub bars: Vec<i64>,
}

#[derive(Clone, Default, PartialEq, Deserialize)]
pub struct Labels {
    pub connectors: BTreeMap<String, Label>,
    pub kinds: BTreeMap<String, Label>,
    pub rules: BTreeMap<String, Label>,
    #[serde(default)]
    pub playbooks: BTreeMap<String, Label>,
    /// By `connector.action`.
    #[serde(default)]
    pub actions: BTreeMap<String, Label>,
}

#[derive(Clone, PartialEq, Deserialize)]
pub struct Label {
    pub name: String,
    pub icon: Option<String>,
}

#[derive(Clone, PartialEq, Deserialize)]
pub struct Connector {
    pub name: String,
    pub version: Option<String>,
    pub group: String,
    pub kinds: Vec<String>,
    pub quarantined: i64,
    pub last_received_at: Option<i64>,
    pub silent: bool,
    /// It takes no steps of playbooks. An older server does not say it.
    #[serde(default)]
    pub held: Option<Hold>,
}

#[derive(Clone, PartialEq, Deserialize)]
pub struct Hold {
    pub since: i64,
    pub reason: String,
}

#[derive(Clone, PartialEq, Deserialize)]
pub struct Flow {
    pub connector: String,
    pub kind: Option<String>,
    pub events: i64,
    pub bars: Vec<i64>,
}

#[derive(Clone, PartialEq, Deserialize)]
pub struct Rule {
    pub name: String,
    pub reads: Vec<String>,
    pub creates: String,
    pub findings: i64,
    pub bars: Vec<i64>,
    /// An older server does not count them.
    #[serde(default)]
    pub incidents: StateCount,
    pub waiting: i64,
    pub skipped: Option<String>,
}

/// Incidents that a rule is a part of.
#[derive(Clone, Copy, Default, PartialEq, Deserialize)]
pub struct StateCount {
    pub waiting: i64,
    pub running: i64,
    pub resolved: i64,
}

#[derive(Clone, PartialEq, Deserialize)]
pub struct Numbered {
    pub seq: i64,
    pub event: Event,
}

#[derive(Clone, PartialEq, Deserialize)]
pub struct Event {
    pub id: String,
    pub connector: String,
    pub occurred_at: i64,
    pub severity: String,
    pub class: Option<Class>,
    pub subject: BTreeMap<String, Option<String>>,
    pub values: BTreeMap<String, serde_json::Value>,
}

impl Event {
    /// The fields of the subject that the event has.
    pub fn subject(&self, field: &str) -> Option<&str> {
        self.subject.get(field)?.as_deref()
    }

    pub fn kind(&self) -> &str {
        self.class.as_ref().map_or("", |class| &class.kind)
    }
}

#[derive(Clone, PartialEq, Deserialize)]
pub struct Class {
    pub kind: String,
    pub techniques: Vec<String>,
}

#[derive(Clone, PartialEq, Eq, Hash, Deserialize)]
pub struct Incident {
    pub number: i64,
    pub entity: String,
    pub severity: String,
    pub state: State,
    pub state_since: i64,
    pub verdict: Option<Verdict>,
    pub first_at: i64,
    pub last_at: i64,
    pub previous: Option<i64>,
    pub rules: Vec<String>,
    pub event_count: i64,
    /// What its events are about, by the field that names it.
    #[serde(default)]
    pub targets: BTreeMap<String, Named>,
    /// How many events of each kind it has.
    #[serde(default)]
    pub kinds: BTreeMap<String, i64>,
    /// The last run of a playbook.
    #[serde(default)]
    pub run: Option<Progress>,
}

/// Incidents of one state that go by the same rule.
#[derive(Clone, PartialEq, Deserialize)]
pub struct Group {
    pub state: State,
    pub rule: String,
    pub count: i64,
    pub severities: BTreeMap<String, i64>,
    /// How many there are whose last playbook is in each state.
    pub runs: BTreeMap<RunState, i64>,
    pub last_at: i64,
    /// The highest number of them.
    pub newest: i64,
    /// What they are about. Empty when `incidents` says it.
    pub targets: BTreeMap<String, Named>,
    /// All of them if there are only a few, otherwise none.
    pub incidents: Vec<Incident>,
}

impl Group {
    /// The highest severity of them.
    pub fn worst(&self) -> Option<&str> {
        let all = self.severities.keys().map(String::as_str);
        all.max_by_key(|id| crate::names::severity(id).1)
    }
}

/// The first values of a field, and how many there are.
#[derive(Clone, PartialEq, Eq, Hash, Deserialize)]
pub struct Named {
    pub values: Vec<String>,
    pub count: i64,
}

impl Incident {
    /// The rule that found it last, which stands for the incident.
    pub fn rule(&self) -> &str {
        self.rules.last().map_or("", String::as_str)
    }
}

#[derive(Clone, PartialEq, Deserialize)]
pub struct Change {
    pub at: i64,
    pub actor: String,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub note: Option<String>,
    pub state: State,
    pub verdict: Option<Verdict>,
}

#[derive(Clone, PartialEq, Deserialize)]
pub struct IncidentStory {
    pub incident: Incident,
    pub events: Vec<Numbered>,
    pub changes: Vec<Change>,
    /// The playbooks that fit, unless one is at work.
    #[serde(default)]
    pub plans: Vec<Plan>,
    /// Oldest first.
    #[serde(default)]
    pub runs: Vec<Run>,
    #[serde(default)]
    pub held: Option<Held>,
    /// What earlier runs did and can be taken back now, the newest first.
    #[serde(default)]
    pub undos: Vec<Undo>,
}

#[derive(Clone, PartialEq, Deserialize)]
pub struct Undo {
    /// Another one when anything in it changes.
    pub id: String,
    pub run: i64,
    pub playbook: String,
    pub steps: Vec<Planned>,
    /// What cannot be taken back.
    pub kept: Vec<Task>,
}

/// An automatic playbook that was left to a person.
#[derive(Clone, PartialEq, Deserialize)]
pub struct Held {
    pub at: i64,
    pub reason: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RunState {
    Running,
    /// The steps are over, and nothing new may happen for a while.
    Watching,
    Stopped,
    Recurred,
    Finished,
}

#[derive(Clone, PartialEq, Eq, Hash, Deserialize)]
pub struct Progress {
    pub playbook: String,
    pub state: RunState,
    #[serde(default)]
    pub undo: bool,
    pub done: i64,
    pub steps: i64,
}

#[derive(Clone, PartialEq, Deserialize)]
pub struct Plan {
    /// Another one when anything in the plan changes.
    pub id: String,
    pub playbook: String,
    pub steps: Vec<Planned>,
    pub quiet_for: Option<i64>,
    /// How often in one hour it starts without a person, if it does.
    #[serde(default)]
    pub automatic: Option<i64>,
}

#[derive(Clone, PartialEq, Deserialize)]
pub struct Planned {
    #[serde(flatten)]
    pub task: Task,
    /// Why the step cannot be done.
    #[serde(default)]
    pub problem: Option<String>,
    /// Of a step that is taken back: other incidents that had the same done.
    #[serde(default)]
    pub also: Vec<i64>,
}

#[derive(Clone, PartialEq, Deserialize)]
#[serde(rename_all = "snake_case", tag = "do")]
pub enum Task {
    Action {
        /// `connector.action`
        action: String,
        target: String,
        values: Vec<String>,
    },
    Manual {
        text: String,
    },
}

#[derive(Clone, PartialEq, Deserialize)]
pub struct Run {
    pub number: i64,
    pub playbook: String,
    #[serde(default)]
    pub automatic: bool,
    /// Who approved it. An older server does not say.
    #[serde(default)]
    pub actor: Option<String>,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub note: Option<String>,
    /// The run that this one takes back.
    #[serde(default)]
    pub undoes: Option<i64>,
    pub state: RunState,
    pub quiet_for: Option<i64>,
    pub started_at: i64,
    pub watched_from: Option<i64>,
    #[serde(default)]
    pub ended_at: Option<i64>,
    pub steps: Vec<RunStep>,
    pub changes: Vec<StepChange>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum StepState {
    Pending,
    Sending,
    Done,
    Failed,
    /// Sent, but not known whether it was carried out.
    Unknown,
}

#[derive(Clone, PartialEq, Deserialize)]
pub struct RunStep {
    pub number: i64,
    #[serde(flatten)]
    pub task: Task,
    /// The run goes on when the step fails.
    pub keep_going: bool,
    pub state: StepState,
    pub reason: Option<String>,
    /// Until when it is tried again. An older server does not say it.
    #[serde(default)]
    pub give_up_at: Option<i64>,
}

impl Run {
    /// The step that the run is at.
    pub fn current(&self) -> Option<&RunStep> {
        self.steps.iter().find(|step| match step.state {
            StepState::Done => false,
            StepState::Failed => !step.keep_going,
            _ => true,
        })
    }

    pub fn at_work(&self) -> bool {
        matches!(self.state, RunState::Running | RunState::Watching)
    }

    /// How much of the watch was left when a person ended it with the incident.
    pub fn unwatched(&self) -> Option<i64> {
        let until = self.watched_from? + self.quiet_for?;
        let left = until - self.ended_at?;
        (self.state == RunState::Finished && left > 0).then_some(left)
    }
}

#[derive(Clone, PartialEq, Deserialize)]
pub struct StepChange {
    pub at: i64,
    pub actor: String,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub note: Option<String>,
    pub step: i64,
    pub state: StepState,
    pub reason: Option<String>,
}

/// What all bundles together are.
#[derive(Clone, Default, PartialEq, Deserialize)]
pub struct Setup {
    pub connectors: Vec<Connected>,
    pub rules: Vec<RuleOf>,
    pub playbooks: Vec<PlaybookOf>,
    pub names: Labels,
    pub warnings: Vec<Fault>,
}

#[derive(Clone, PartialEq, Deserialize)]
pub struct Connected {
    pub id: String,
    pub group: String,
    /// It describes assets instead of events.
    pub assets: bool,
    pub kinds: Vec<String>,
    pub revision: Option<Revision>,
    /// Its directory on the server has files that are not used.
    pub passed_over: bool,
    /// Added here, and not by the configuration file of the server.
    #[serde(default)]
    pub added: bool,
    /// Where a sender puts its records, below the address of the server.
    #[serde(default)]
    pub path: String,
}

/// A bundle that a connector can be added from.
#[derive(Clone, PartialEq, Deserialize)]
pub struct Template {
    pub id: String,
    pub group: String,
    /// It describes assets instead of events.
    pub assets: bool,
    pub kinds: Vec<String>,
    pub path: String,
    pub names: Called,
    pub files: Files,
}

/// What one bundle calls itself and its parts.
#[derive(Clone, Default, PartialEq, Deserialize)]
#[serde(default)]
pub struct Called {
    pub connector: Option<Label>,
    pub kinds: BTreeMap<String, Label>,
    pub rules: BTreeMap<String, Label>,
    pub playbooks: BTreeMap<String, Label>,
}

/// A new token of a connector. No other answer has it.
#[derive(Clone, PartialEq, Deserialize)]
pub struct Given {
    pub token: String,
}

/// Records that a connector is written from.
#[derive(Serialize)]
pub struct Sample {
    pub name: String,
    pub title: String,
    pub sample: String,
    /// For times that do not say theirs.
    pub offset: String,
    pub choices: Option<Choices>,
}

/// What a draft is written from. The server guesses what is missing.
#[derive(Clone, Default, PartialEq, Deserialize, Serialize)]
pub struct Choices {
    pub event_id: Option<String>,
    /// From a field to a path.
    pub fields: BTreeMap<String, String>,
    pub severities: BTreeMap<String, String>,
    /// The path that tells the kinds apart.
    pub kind: Option<String>,
    /// From a value there to the name of its kind.
    pub kinds: BTreeMap<String, String>,
}

#[derive(Clone, PartialEq, Deserialize)]
pub struct Draft {
    pub records: i64,
    pub paths: Vec<At>,
    pub choices: Choices,
    /// Whether the times say their offset.
    pub zoned: Option<bool>,
    pub severities: Vec<Counted>,
    pub kinds: Vec<Counted>,
    /// The names of the kinds of the events.
    pub called: BTreeMap<String, String>,
    pub files: Files,
    pub problem: Option<String>,
    pub events: Vec<Drafted>,
}

/// Where the records have a value.
#[derive(Clone, PartialEq, Deserialize)]
pub struct At {
    pub path: String,
    /// A name for a field with it.
    pub name: String,
    pub values: Vec<String>,
}

#[derive(Clone, PartialEq, Deserialize)]
pub struct Counted {
    pub value: String,
    pub records: i64,
}

#[derive(Clone, PartialEq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Drafted {
    Event(Event),
    Unread(String),
}

#[derive(Clone, Default, PartialEq, Deserialize)]
pub struct RuleOf {
    pub id: String,
    /// With the name of the connector in front.
    pub file: String,
    pub reads: Vec<String>,
    pub creates: Option<String>,
}

#[derive(Clone, Default, PartialEq, Deserialize)]
pub struct PlaybookOf {
    pub name: String,
    /// With the name of the connector in front.
    pub file: String,
    pub rules: Vec<String>,
    pub kinds: Vec<String>,
    /// How often in one hour it starts without a person, if it does.
    pub automatic: Option<i64>,
}

/// Something in a bundle that is wrong or odd.
#[derive(Clone, PartialEq, Deserialize)]
pub struct Fault {
    pub connector: Option<String>,
    pub file: Option<String>,
    /// Counted from 1.
    pub line: Option<usize>,
    pub reason: String,
}

#[derive(Clone, PartialEq, Deserialize)]
pub struct Revision {
    pub number: i64,
    pub at: i64,
    /// `files`, `person` or `program`.
    pub origin: String,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub note: Option<String>,
    pub changed: Vec<String>,
}

/// The texts of a bundle by their paths.
pub type Files = BTreeMap<String, String>;

#[derive(Clone, PartialEq, Deserialize)]
pub struct Bundle {
    pub revision: Revision,
    pub files: Files,
}

/// What a changed bundle would do.
#[derive(Clone, PartialEq, Deserialize)]
pub struct Check {
    /// Any of them keeps the bundle from being used.
    pub problems: Vec<Fault>,
    pub warnings: Vec<Fault>,
    /// Playbooks that would start without a person from now on.
    pub automatic: Vec<Automatic>,
    /// An older server does not say them.
    #[serde(default)]
    pub effects: Vec<Touched>,
    pub trial: Option<Trial>,
}

/// Something that a change makes another one, or that works with it.
#[derive(Clone, PartialEq, Deserialize)]
pub struct Touched {
    /// `kind`, `rule` or `playbook`.
    pub part: String,
    /// `added`, `changed`, `removed` or `reached`.
    pub how: String,
    pub id: String,
}

#[derive(Clone, PartialEq, Deserialize)]
pub struct Automatic {
    pub name: String,
    pub actions: Vec<String>,
}

/// The last records, read by the bundle in use and by the changed one.
#[derive(Clone, PartialEq, Deserialize)]
pub struct Trial {
    pub records: i64,
    pub kinds: Vec<Moved>,
    pub severities: i64,
    #[serde(default)]
    pub fields: i64,
    pub unread: Unread,
}

#[derive(Clone, PartialEq, Deserialize)]
pub struct Moved {
    pub from: Option<String>,
    pub to: Option<String>,
    pub records: i64,
}

#[derive(Clone, PartialEq, Deserialize)]
pub struct Unread {
    pub before: i64,
    pub after: i64,
    pub reason: Option<String>,
}

/// Who was or is signed in.
#[derive(Clone, Default, Deserialize)]
pub struct Known {
    pub name: Option<String>,
    pub connected: bool,
}

async fn call(command: &str, arguments: &impl Serialize) -> Result<JsValue, Problem> {
    let text = serde_json::to_string(arguments).map_err(|_| Problem::Failed)?;
    let arguments = js_sys::JSON::parse(&text).map_err(|_| Problem::Failed)?;
    invoke(command, arguments).await.map_err(|problem| {
        let name = problem.as_string().unwrap_or_default();
        serde_json::from_value(name.into()).unwrap_or(Problem::Failed)
    })
}

pub async fn read<T: DeserializeOwned>(resource: &Resource) -> Result<T, Problem> {
    #[derive(Serialize)]
    struct Read<'a> {
        resource: &'a Resource,
    }
    parsed(&call("read", &Read { resource }).await?)
}

/// What the server answered, as its text.
fn parsed<T: DeserializeOwned>(answer: &JsValue) -> Result<T, Problem> {
    let text = answer.as_string().ok_or(Problem::Failed)?;
    serde_json::from_str(&text).map_err(|_| Problem::Failed)
}

/// Says what is wrong with a changed bundle, or what it would do.
pub async fn check(connector: &str, files: &Files) -> Result<Check, Problem> {
    #[derive(Serialize)]
    struct Draft<'a> {
        connector: &'a str,
        files: &'a Files,
    }
    parsed(&call("check", &Draft { connector, files }).await?)
}

/// A reason as it is sent: `None` when nothing was typed.
fn said(note: &str) -> Option<&str> {
    Some(note.trim()).filter(|note| !note.is_empty())
}

/// Uses a changed bundle, if `base` is still the one in use. `automatic` are
/// the playbooks that were shown to start without a person.
pub async fn apply(
    connector: &str,
    base: i64,
    files: &Files,
    automatic: Vec<String>,
    note: &str,
) -> Result<(), Problem> {
    #[derive(Serialize)]
    struct New<'a> {
        base: i64,
        files: &'a Files,
        automatic: Vec<String>,
        note: Option<&'a str>,
    }
    #[derive(Serialize)]
    struct Apply<'a> {
        connector: &'a str,
        bundle: New<'a>,
    }
    let bundle = New {
        base,
        files,
        automatic,
        note: said(note),
    };
    call("apply", &Apply { connector, bundle })
        .await
        .map(|_| ())
}

/// The address of the server.
pub async fn address() -> Result<String, Problem> {
    let answer = call("address", &()).await?;
    answer.as_string().ok_or(Problem::Failed)
}

/// Adds a connector. `automatic` are the playbooks that were shown to start
/// without a person.
pub async fn add_connector(
    files: &Files,
    automatic: Vec<String>,
    note: &str,
) -> Result<Given, Problem> {
    #[derive(Serialize)]
    struct New<'a> {
        files: &'a Files,
        automatic: Vec<String>,
        note: Option<&'a str>,
    }
    #[derive(Serialize)]
    struct Add<'a> {
        added: New<'a>,
    }
    let added = New {
        files,
        automatic,
        note: said(note),
    };
    parsed(&call("add_connector", &Add { added }).await?)
}

/// Writes a connector from records. Nothing is added yet.
pub async fn draft(sample: &Sample) -> Result<Draft, Problem> {
    #[derive(Serialize)]
    struct Ask<'a> {
        sample: &'a Sample,
    }
    parsed(&call("draft", &Ask { sample }).await?)
}

#[derive(Serialize)]
struct Connection<'a> {
    connector: &'a str,
}

/// The token before is of no use any more.
pub async fn replace_token(connector: &str) -> Result<Given, Problem> {
    parsed(&call("replace_token", &Connection { connector }).await?)
}

pub async fn remove_connector(connector: &str) -> Result<(), Problem> {
    call("remove_connector", &Connection { connector })
        .await
        .map(|_| ())
}

pub async fn known() -> Result<Known, Problem> {
    session(&call("known", &()).await?)
}

fn session(answer: &JsValue) -> Result<Known, Problem> {
    let text = js_sys::JSON::stringify(answer).map_err(|_| Problem::Failed)?;
    serde_json::from_str(&String::from(text)).map_err(|_| Problem::Failed)
}

/// What the API token is given for.
#[derive(Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Purpose {
    /// The account is made first.
    Add,
    /// Its password is replaced first.
    Reset,
}

#[derive(Serialize)]
pub struct Permission {
    pub purpose: Purpose,
    pub token: String,
}

pub async fn sign_in(
    name: String,
    password: String,
    permission: Option<Permission>,
) -> Result<Known, Problem> {
    #[derive(Serialize)]
    struct Credentials {
        name: String,
        password: String,
    }
    #[derive(Serialize)]
    struct SignIn {
        credentials: Credentials,
        permission: Option<Permission>,
    }
    let one = SignIn {
        credentials: Credentials { name, password },
        permission,
    };
    session(&call("sign_in", &one).await?)
}

pub async fn sign_out() -> Result<(), Problem> {
    call("sign_out", &()).await.map(|_| ())
}

/// The version to download, when it is newer than this app.
pub async fn newer() -> Result<Option<String>, Problem> {
    Ok(call("newer", &()).await?.as_string())
}

/// Opens the page to download it in the browser.
pub async fn download() -> Result<(), Problem> {
    call("download", &()).await.map(|_| ())
}

/// What can be turned off on its own.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Topic {
    Approval,
    Incident,
    Step,
    Connector,
    Server,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Access {
    Allowed,
    Denied,
    Unasked,
    /// This system shows no notifications.
    None,
}

/// The notifications of this computer. The server knows nothing of them.
#[derive(Clone, PartialEq, Deserialize)]
pub struct Notices {
    pub permission: Access,
    pub off: Vec<Topic>,
}

/// What a pressed notification is about.
#[derive(Deserialize)]
#[serde(rename_all = "snake_case", tag = "of")]
pub enum Target {
    Incident { number: i64 },
    Connector { id: String },
    Waiting,
    Status,
}

fn object<T: DeserializeOwned>(answer: &JsValue) -> Result<T, Problem> {
    let text = js_sys::JSON::stringify(answer).map_err(|_| Problem::Failed)?;
    serde_json::from_str(&String::from(text)).map_err(|_| Problem::Failed)
}

pub async fn notices() -> Result<Notices, Problem> {
    object(&call("notices", &()).await?)
}

pub async fn mute(topic: Topic, off: bool) -> Result<(), Problem> {
    #[derive(Serialize)]
    struct Mute {
        topic: Topic,
        off: bool,
    }
    call("mute", &Mute { topic, off }).await.map(|_| ())
}

/// Lets a person allow notifications.
pub async fn permit() -> Result<(), Problem> {
    call("permit", &()).await.map(|_| ())
}

/// What was pressed and is not open yet.
pub async fn opened() -> Result<Option<Target>, Problem> {
    object(&call("opened", &()).await?)
}

pub async fn change_password(current: String, password: String) -> Result<(), Problem> {
    #[derive(Serialize)]
    struct New {
        current: String,
        password: String,
    }
    call("change_password", &New { current, password })
        .await
        .map(|_| ())
}

/// Changes the state of an incident that is in the state `from`.
pub async fn change(
    number: i64,
    from: State,
    state: State,
    verdict: Option<Verdict>,
    note: &str,
) -> Result<(), Problem> {
    #[derive(Serialize)]
    struct Step<'a> {
        from: State,
        state: State,
        verdict: Option<Verdict>,
        note: Option<&'a str>,
    }
    #[derive(Serialize)]
    struct Change<'a> {
        number: i64,
        step: Step<'a>,
    }
    let step = Step {
        from,
        state,
        verdict,
        note: said(note),
    };
    call("change", &Change { number, step }).await.map(|_| ())
}

/// Stops all automatic playbooks, or lets them start again.
pub async fn automate(stopped: bool) -> Result<(), Problem> {
    #[derive(Serialize)]
    struct Automate {
        stopped: bool,
    }
    call("automate", &Automate { stopped }).await.map(|_| ())
}

/// What a person approves to start.
#[derive(Clone, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Start {
    Playbook(String),
    /// Takes back a run.
    Undoes(i64),
}

/// Starts something as it was shown: `plan` is the id of that.
pub async fn start(number: i64, what: Start, plan: String, note: &str) -> Result<(), Problem> {
    #[derive(Serialize)]
    struct Approval<'a> {
        #[serde(flatten)]
        what: Start,
        plan: String,
        note: Option<&'a str>,
    }
    #[derive(Serialize)]
    struct Approved<'a> {
        number: i64,
        approval: Approval<'a>,
    }
    let note = said(note);
    let approval = Approval { what, plan, note };
    call("start", &Approved { number, approval })
        .await
        .map(|_| ())
}

/// Says what becomes of a step that is in the state `from`.
pub async fn decide(
    number: i64,
    run: i64,
    step: i64,
    from: StepState,
    state: StepState,
    note: &str,
) -> Result<(), Problem> {
    #[derive(Serialize)]
    struct Decision<'a> {
        from: StepState,
        state: StepState,
        note: Option<&'a str>,
    }
    #[derive(Serialize)]
    struct Decide<'a> {
        number: i64,
        run: i64,
        step: i64,
        decision: Decision<'a>,
    }
    let note = said(note);
    let decision = Decision { from, state, note };
    let decide = Decide {
        number,
        run,
        step,
        decision,
    };
    call("decide", &decide).await.map(|_| ())
}

/// Asks when the question changes and with every tick. An answer to an earlier
/// question is dropped, and a slow server gets one request at a time.
pub fn poll<T: DeserializeOwned + 'static>(
    ask: impl Fn() -> Option<Resource> + Send + Sync + 'static,
    apply: impl Fn(T) + Copy + 'static,
) {
    let shared = expect_context::<crate::view::Shared>();
    let ask = Memo::new(move |_| ask());
    let waiting = StoredValue::new(None::<Resource>);
    Effect::new(move |_| {
        shared.tick.track();
        let Some(resource) = ask.get() else { return };
        if waiting.with_value(|one| one.as_ref() == Some(&resource)) {
            return;
        }
        waiting.set_value(Some(resource.clone()));
        spawn_local(async move {
            let answer = read::<T>(&resource).await;
            // The screen can be closed, or show something else by now.
            if ask.try_get_untracked().flatten().as_ref() != Some(&resource) {
                return;
            }
            waiting.set_value(None);
            shared.problem.set(answer.as_ref().err().copied());
            if let Ok(answer) = answer {
                apply(answer);
            }
        });
    });
}
