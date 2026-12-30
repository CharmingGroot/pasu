//! Portable observations. Only trusted host data may supply scope and process
//! fields. Treat application trace and run identifiers as claims.
#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};

/// Maximum size of one JSON observation, in bytes.
pub const MAX_BYTES: usize = 64 * 1024;
/// The wire format new records use, unless they carry a field that needs a
/// later one.
pub const VERSION: u16 = 2;
/// The wire format of a decision that carries an [`Approval`]. Version 2
/// readers refuse unknown fields, so such a record cannot be version 2.
pub const APPROVAL_VERSION: u16 = 3;
/// The wire format of an authorization scope, of its withdrawal, and of a
/// host observation that carries [`EvidenceQuality`] or a [`View`].
pub const AUTHORIZATION_VERSION: u16 = 4;
/// The version of the policy reading a scope record may state. A record
/// that states another is refused: its conditions cannot be read.
pub const POLICY_SEMANTICS_VERSION: u16 = 1;
/// Most files in one [`Policy`].
pub const MAX_POLICY_FILES: usize = 64;
/// The newest wire format decoded.
pub const MAX_VERSION: u16 = 4;
/// The oldest wire format still decoded. Version 1 has no `parent`, `target`
/// or `cause`.
pub const MIN_VERSION: u16 = 1;
/// The [`Reference::source`] of a tool call identifier supplied by the model
/// or provider. A request and the decision about it carry the same reference.
pub const TOOL_CALL: &str = "gen_ai.tool.call";
/// Longest path in a [`Target`], in bytes.
pub const MAX_PATH_BYTES: usize = 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    TooLarge,
    Malformed,
    UnsupportedVersion(u16),
    InvalidFields,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Clock {
    Boot,
    Unix,
}

/// Time interval [ns, ns + precision_ns). Boot time is local to one boot.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Time {
    pub clock: Clock,
    pub ns: u64,
    pub precision_ns: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Scope {
    pub host: String,
    pub boot: String,
    pub cgroup: u64,
    pub generation: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Process {
    pub pid: u32,
    pub start_ns: u64,
}

/// What an action was aimed at. Names and addresses only: never arguments,
/// prompts, response bodies or the text of a reason.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Target {
    /// A tool, by the name the model asked for.
    Tool(String),
    /// A file or an executable, by path.
    Path(String),
    /// A network destination. `host` is an address literal or a name.
    Endpoint { host: String, port: u16 },
}

/// Another record, by its identity.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Reference {
    pub source: String,
    pub id: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    RunStart,
    RunEnd,
    ToolRequest,
    Decision,
    ProcessStart,
    FileAccess,
    ConnectAttempt,
    Transfer,
    Gap,
    /// What a guard allowed, for a run or for one call. Version 4.
    AuthorizationScope,
    /// The issuer of a scope withdrew it. Version 4.
    AuthorizationRevoked,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Quality {
    Observed,
    Partial,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    Allow,
    Ask,
    Deny,
}

/// How a request for approval ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResponseKind {
    Approved,
    Denied,
    Expired,
    Cancelled,
    Disconnected,
    Error,
    /// A refusal from an approver that cannot say how it came about.
    Unclassified,
}

/// Why an approval that was given did not lead to an allow.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Refusal {
    /// The guard required an identified approver and the response named none.
    ActorUnidentified,
}

/// The approval a decision belongs to. Version 3.
///
/// The `ask` decision and its answer carry the same `request_id`. It is the
/// guard's key for the request: not a provider call identifier, which stays
/// in `cause`, and not a credential.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Approval {
    pub request_id: String,
    /// How the request ended. Absent on the `ask` decision.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub response_kind: Option<ResponseKind>,
    /// The identifier of the credential that answered, as the approval
    /// server verified it. It names a credential, not a person.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actor_id: Option<String>,
    /// Set when the response approved and the decision denies all the same.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refusal: Option<Refusal>,
}

impl Approval {
    /// Whether the object is consistent with the verdict of its decision.
    fn valid(&self, verdict: Option<Verdict>) -> bool {
        if !valid_id(&self.request_id) || self.actor_id.as_ref().is_some_and(|a| !valid_id(a)) {
            return false;
        }
        let approved = self.response_kind == Some(ResponseKind::Approved);
        // "Nobody was identified" and a name cannot both be true.
        if self.refusal == Some(Refusal::ActorUnidentified) && self.actor_id.is_some() {
            return false;
        }
        match verdict {
            // The request: nothing has been answered yet.
            Some(Verdict::Ask) => {
                self.response_kind.is_none() && self.actor_id.is_none() && self.refusal.is_none()
            }
            Some(Verdict::Allow) => approved && self.refusal.is_none(),
            // A denial after an approval states why the approval did not count.
            Some(Verdict::Deny) => {
                self.response_kind.is_some() && approved == self.refusal.is_some()
            }
            None => false,
        }
    }
}

/// How well a host observation is known, in two parts. Version 4.
///
/// `run` is the scope the acting process was in, `target` is what the
/// action was aimed at. The overall `quality` of the record is never above
/// either.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvidenceQuality {
    pub run: Quality,
    pub target: Quality,
}

/// One lifetime of a mount namespace. An identifier alone is used again.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MountNamespace {
    pub id: u64,
    pub start_ns: u64,
}

/// Where a host observation resolved its path. The host and the boot are
/// those of the record's `scope`. Version 4.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct View {
    pub mount_namespace: MountNamespace,
    pub root: String,
}

/// The view a condition of a scope is stated for, whole.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StatedView {
    pub host: String,
    pub boot: String,
    pub mount_namespace: MountNamespace,
    pub root: String,
}

/// What a scope states for one dimension. Only what the policy states:
/// nothing is taken from a tool's name.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "StatedCondition", into = "StatedCondition")]
pub enum Condition {
    /// The policy says nothing of this dimension.
    NotSpecified,
    /// The policy says every value is allowed.
    Unrestricted,
    /// The policy says this is not allowed.
    Forbidden,
    /// The policy states a condition this version cannot compare.
    NotSupported,
    /// One value. A program path carries the view it is stated for.
    Exact {
        value: String,
        view: Option<StatedView>,
    },
    /// A host name and every name under it, written `.example.test`.
    Suffix { value: String },
    /// A path and everything under it, by whole components.
    Prefix {
        value: String,
        view: Option<StatedView>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum State {
    NotSpecified,
    Unrestricted,
    Forbidden,
    NotSupported,
    Exact,
    Suffix,
    Prefix,
}

/// A condition as it is written. Every state is read through this one
/// form, so a field a state does not have is refused for each of them: a
/// state with no value is `{"state": ...}` and nothing more.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StatedCondition {
    state: State,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    value: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    view: Option<StatedView>,
}

impl TryFrom<StatedCondition> for Condition {
    type Error = &'static str;

    fn try_from(stated: StatedCondition) -> Result<Self, Self::Error> {
        Ok(match (stated.state, stated.value, stated.view) {
            (State::NotSpecified, None, None) => Self::NotSpecified,
            (State::Unrestricted, None, None) => Self::Unrestricted,
            (State::Forbidden, None, None) => Self::Forbidden,
            (State::NotSupported, None, None) => Self::NotSupported,
            (State::Exact, Some(value), view) => Self::Exact { value, view },
            (State::Suffix, Some(value), None) => Self::Suffix { value },
            (State::Prefix, Some(value), view) => Self::Prefix { value, view },
            _ => return Err("a condition with a field its state does not have"),
        })
    }
}

impl From<Condition> for StatedCondition {
    fn from(condition: Condition) -> Self {
        let (state, value, view) = match condition {
            Condition::NotSpecified => (State::NotSpecified, None, None),
            Condition::Unrestricted => (State::Unrestricted, None, None),
            Condition::Forbidden => (State::Forbidden, None, None),
            Condition::NotSupported => (State::NotSupported, None, None),
            Condition::Exact { value, view } => (State::Exact, Some(value), view),
            Condition::Suffix { value } => (State::Suffix, Some(value), None),
            Condition::Prefix { value, view } => (State::Prefix, Some(value), view),
        };
        Self { state, value, view }
    }
}

/// Every dimension, each with a state of its own.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Conditions {
    pub tool: Condition,
    pub host: Condition,
    pub path: Condition,
    pub period: Condition,
    pub program: Condition,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Layer {
    Default,
    User,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyFile {
    pub layer: Layer,
    /// The digest of the bytes as loaded. The text is never copied.
    pub digest: String,
}

/// The rule that judged, by its file and its place. A name does not say
/// which rule: two rules may share one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleRef {
    /// Index into [`Policy::files`].
    pub file: u16,
    pub index: u32,
    pub name: String,
}

/// The policy a scope was given under: every file the guard loaded, in the
/// order it applied them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    pub semantics_version: u16,
    pub files: Vec<PolicyFile>,
    /// Absent when the fallback judged.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule: Option<RuleRef>,
}

/// The period `[from_ns, until_ns)` a scope holds for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Period {
    pub clock: Clock,
    pub from_ns: u64,
    pub until_ns: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScopeLevel {
    /// Everything a run does.
    Run,
    /// One tool request.
    Call,
}

/// What was allowed, as its issuer recorded it. Version 4.
///
/// The issuer is the source of the record, and the record's `(source, id)`
/// is the reference a decision and a withdrawal name. It holds names,
/// references and times: no prompt, no argument, no credential and no
/// response body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Authorization {
    pub level: ScopeLevel,
    /// The run and generation the scope was given for. A call scope may
    /// leave it out, and is then compared with nothing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub run: Option<Scope>,
    /// The decision record of a call scope.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decision: Option<Reference>,
    /// Whether an approval was asked for.
    pub asked: bool,
    /// The approval request key, where one was asked for.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_id: Option<String>,
    /// The target of the request an approval was asked for, apart from the
    /// conditions of the policy.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub requested: Option<Target>,
    pub policy: Policy,
    pub conditions: Conditions,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub valid: Option<Period>,
}

/// Decode through [Event::decode]. The producer must validate constructed values
/// before persistence. Evidence is an opaque reference into a separate store.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Event {
    pub version: u16,
    pub source: String,
    pub id: String,
    pub evidence: String,
    pub occurred: Time,
    pub collected: Time,
    pub quality: Quality,
    pub kind: Kind,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scope: Option<Scope>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub process: Option<Process>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub claimed_run: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub verdict: Option<Verdict>,
    /// The process that started this one. Version 2.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent: Option<Process>,
    /// What the action was aimed at. Version 2.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<Target>,
    /// The record this one answers, such as the request a decision judged.
    /// A claim by the producer, not proof of causation. Version 2.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cause: Option<Reference>,
    /// The approval this decision belongs to. Version 3, decisions only.
    /// Absent on a decision the rules made on their own.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approval: Option<Approval>,
    /// Run and target evidence of a host observation. Version 4.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evidence_quality: Option<EvidenceQuality>,
    /// Where a host observation resolved its path. Version 4.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub view: Option<View>,
    /// The body of an `authorization_scope`. Version 4.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authorization: Option<Authorization>,
    /// The scope an `authorization_revoked` withdraws. Version 4.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revokes: Option<Reference>,
}

fn valid_text(s: &str, limit: usize) -> bool {
    !s.trim().is_empty() && s.len() <= limit && !s.chars().any(char::is_control)
}

fn valid_id(s: &str) -> bool {
    valid_text(s, 256)
}

impl Target {
    fn valid(&self) -> bool {
        match self {
            Self::Tool(name) => valid_id(name),
            Self::Path(path) => valid_text(path, MAX_PATH_BYTES),
            Self::Endpoint { host, .. } => valid_id(host),
        }
    }
}

/// The components of an absolute path with no `.` and no `..`, or nothing.
#[must_use]
pub fn components(path: &str) -> Option<Vec<&str>> {
    if !path.starts_with('/') {
        return None;
    }
    let parts: Vec<&str> = path.split('/').filter(|part| !part.is_empty()).collect();
    (!parts.iter().any(|part| matches!(*part, "." | ".."))).then_some(parts)
}

fn valid_root(root: &str) -> bool {
    valid_text(root, MAX_PATH_BYTES) && components(root).is_some()
}

impl StatedView {
    fn valid(&self) -> bool {
        valid_id(&self.host) && valid_id(&self.boot) && valid_root(&self.root)
    }
}

impl Reference {
    fn valid(&self) -> bool {
        valid_id(&self.source) && valid_id(&self.id)
    }
}

fn quality_rank(quality: Quality) -> u8 {
    match quality {
        Quality::Unknown => 0,
        Quality::Partial => 1,
        Quality::Observed => 2,
    }
}

impl EvidenceQuality {
    /// The weaker of the two axes.
    #[must_use]
    pub fn weaker(&self) -> Quality {
        if quality_rank(self.run) <= quality_rank(self.target) {
            self.run
        } else {
            self.target
        }
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Dimension {
    Tool,
    Host,
    Path,
    Period,
    Program,
}

impl Condition {
    fn valid(&self, dimension: Dimension) -> bool {
        let located = |value: &str, view: &Option<StatedView>| {
            valid_text(value, MAX_PATH_BYTES)
                && components(value).is_some()
                && view.as_ref().is_none_or(StatedView::valid)
        };
        match (self, dimension) {
            (Self::NotSpecified | Self::NotSupported, _) => true,
            (Self::Unrestricted | Self::Forbidden, dimension) => dimension != Dimension::Period,
            (Self::Exact { value, view: None }, Dimension::Tool | Dimension::Host) => {
                valid_id(value) && !value.starts_with('.')
            }
            (Self::Suffix { value }, Dimension::Host) => {
                valid_id(value) && value.len() > 1 && value.starts_with('.')
            }
            (Self::Prefix { value, view }, Dimension::Path) => located(value, view),
            (Self::Exact { value, view }, Dimension::Program) => located(value, view),
            _ => false,
        }
    }
}

impl Authorization {
    fn valid(&self) -> bool {
        let policy = &self.policy;
        let conditions = &self.conditions;
        policy.semantics_version == POLICY_SEMANTICS_VERSION
            && (1..=MAX_POLICY_FILES).contains(&policy.files.len())
            && policy.files.iter().all(|file| valid_id(&file.digest))
            && policy.rule.as_ref().is_none_or(|rule| {
                usize::from(rule.file) < policy.files.len() && valid_id(&rule.name)
            })
            && conditions.tool.valid(Dimension::Tool)
            && conditions.host.valid(Dimension::Host)
            && conditions.path.valid(Dimension::Path)
            && conditions.period.valid(Dimension::Period)
            && conditions.program.valid(Dimension::Program)
            && self.valid.is_none_or(|period| period.from_ns < period.until_ns)
            && self
                .run
                .as_ref()
                .is_none_or(|run| valid_id(&run.host) && valid_id(&run.boot))
            && self.decision.as_ref().is_none_or(Reference::valid)
            && self.request_id.as_ref().is_none_or(|key| valid_id(key))
            && self.requested.as_ref().is_none_or(Target::valid)
            // A key and a requested target are an asked scope's.
            && (self.asked || (self.request_id.is_none() && self.requested.is_none()))
            && match self.level {
                ScopeLevel::Call => self.decision.is_some(),
                // A run scope is the policy of a run: it names the run, no
                // decision, and nobody was asked.
                ScopeLevel::Run => self.run.is_some() && self.decision.is_none() && !self.asked,
            }
    }
}

impl Event {
    fn is_host_observation(&self) -> bool {
        matches!(
            self.kind,
            Kind::ProcessStart | Kind::FileAccess | Kind::ConnectAttempt | Kind::Transfer
        ) && self.scope.is_some()
    }

    /// The fields of version 4: each on its kind, whole, and on no record
    /// of an earlier version.
    fn valid_authorization(&self) -> bool {
        let fields = self.evidence_quality.is_some()
            || self.view.is_some()
            || self.authorization.is_some()
            || self.revokes.is_some();
        let kinds = matches!(
            self.kind,
            Kind::AuthorizationScope | Kind::AuthorizationRevoked
        );
        if self.version < AUTHORIZATION_VERSION {
            return !fields && !kinds;
        }
        if (self.evidence_quality.is_some() || self.view.is_some()) && !self.is_host_observation() {
            return false;
        }
        if self
            .evidence_quality
            .is_some_and(|axes| quality_rank(self.quality) > quality_rank(axes.weaker()))
            || self
                .view
                .as_ref()
                .is_some_and(|view| !valid_root(&view.root))
        {
            return false;
        }
        // A scope and its withdrawal are statements of their issuer: whole
        // records, with no host identity, no verdict and no claim of a run.
        let statement = self.quality == Quality::Observed
            && self.scope.is_none()
            && self.process.is_none()
            && self.claimed_run.is_none()
            && self.target.is_none()
            && self.cause.is_none();
        match self.kind {
            Kind::AuthorizationScope => {
                statement
                    && self.revokes.is_none()
                    && self
                        .authorization
                        .as_ref()
                        .is_some_and(Authorization::valid)
            }
            Kind::AuthorizationRevoked => {
                statement
                    && self.authorization.is_none()
                    && self.revokes.as_ref().is_some_and(Reference::valid)
            }
            _ => self.authorization.is_none() && self.revokes.is_none(),
        }
    }

    pub fn decode(line: &str) -> Result<Self, Error> {
        if line.len() > MAX_BYTES {
            return Err(Error::TooLarge);
        }
        let event: Self = serde_json::from_str(line).map_err(|_| Error::Malformed)?;
        event.validate()?;
        Ok(event)
    }

    pub fn validate(&self) -> Result<(), Error> {
        if !(MIN_VERSION..=MAX_VERSION).contains(&self.version) {
            return Err(Error::UnsupportedVersion(self.version));
        }
        if self.approval.as_ref().is_some_and(|approval| {
            self.version < APPROVAL_VERSION || !approval.valid(self.verdict)
        }) {
            return Err(Error::InvalidFields);
        }
        if !self.valid_authorization() {
            return Err(Error::InvalidFields);
        }
        if self.version == 1
            && (self.parent.is_some() || self.target.is_some() || self.cause.is_some())
        {
            return Err(Error::InvalidFields);
        }
        if self.target.as_ref().is_some_and(|t| !t.valid())
            || self
                .cause
                .as_ref()
                .is_some_and(|c| !valid_id(&c.source) || !valid_id(&c.id))
            || self.parent.is_some_and(|parent| {
                self.process
                    .is_none_or(|child| parent.pid == 0 || parent.start_ns > child.start_ns)
            })
        {
            return Err(Error::InvalidFields);
        }
        for time in [self.occurred, self.collected] {
            if time.precision_ns == 0 || time.ns.checked_add(time.precision_ns).is_none() {
                return Err(Error::InvalidFields);
            }
        }
        if ![&self.source, &self.id, &self.evidence]
            .iter()
            .all(|s| valid_id(s))
            || self.claimed_run.as_ref().is_some_and(|s| !valid_id(s))
            || self
                .scope
                .as_ref()
                .is_some_and(|s| !valid_id(&s.host) || !valid_id(&s.boot))
            || self.process.is_some_and(|p| {
                self.scope.is_none()
                    || p.pid == 0
                    || (self.occurred.clock == Clock::Boot && p.start_ns > self.occurred.ns)
            })
            || (self.kind == Kind::Decision) != self.verdict.is_some()
            || (self.kind == Kind::Gap && self.quality == Quality::Observed)
            || (matches!(self.kind, Kind::RunStart | Kind::RunEnd)
                && (self.scope.is_none()
                    || self.claimed_run.is_none()
                    || self.occurred.clock != Clock::Boot))
        {
            return Err(Error::InvalidFields);
        }
        Ok(())
    }

    /// Host PID alone is insufficient because the kernel reuses PIDs.
    pub fn process_key(&self) -> Option<(&str, &str, u32, u64)> {
        let s = self.scope.as_ref()?;
        let p = self.process?;
        Some((&s.host, &s.boot, p.pid, p.start_ns))
    }
}

/// Launcher evidence supplied by the host through a trusted channel.
#[derive(Debug, Clone)]
pub struct Run {
    pub id: String,
    pub scope: Scope,
    pub start_ns: u64,
    pub end_ns: Option<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Attribution<'a> {
    Unknown,
    Candidate(&'a str),
    Confirmed(&'a str),
}

/// Match a trusted host observation against launcher lifetimes. Never supply
/// scope values copied from untrusted app input. Collection time is independent.
pub fn attribute<'a>(event: &Event, runs: &'a [Run]) -> Attribution<'a> {
    use Attribution::*;
    if event.validate().is_err()
        || event.occurred.clock != Clock::Boot
        || event.quality == Quality::Unknown
        || !matches!(
            event.kind,
            Kind::ProcessStart | Kind::FileAccess | Kind::ConnectAttempt | Kind::Transfer
        )
    {
        return Unknown;
    }
    let Some(scope) = event.scope.as_ref() else {
        return Unknown;
    };
    let start = event.occurred.ns;
    let end = start + event.occurred.precision_ns;
    let mut matches = runs.iter().filter(|r| {
        r.scope == *scope && r.start_ns < end && r.end_ns.is_none_or(|stop| start < stop)
    });
    let Some(run) = matches.next() else {
        return Unknown;
    };
    if matches.next().is_some()
        || !valid_id(&run.id)
        || run.end_ns.is_some_and(|stop| stop <= run.start_ns)
        || event.claimed_run.as_ref().is_some_and(|id| *id != run.id)
        || runs.iter().filter(|r| r.id == run.id).count() != 1
    {
        return Unknown;
    }
    if event.quality == Quality::Observed
        && run.start_ns <= start
        && run.end_ns.is_some_and(|stop| end <= stop)
    {
        return Confirmed(&run.id);
    }
    Candidate(&run.id)
}

impl Event {
    /// Strip untrusted scope assertions before consuming application data.
    /// The adapter supplies the authoritative source namespace separately.
    pub fn from_application(line: &str) -> Result<Self, Error> {
        let mut event = Self::decode(line)?;
        event.scope = None;
        event.process = None;
        event.parent = None;
        // Who answered an approval is the approval server's statement.
        event.approval = None;
        // What was allowed, and how well the host saw something, are not an
        // application's to state.
        if matches!(
            event.kind,
            Kind::AuthorizationScope | Kind::AuthorizationRevoked
        ) {
            return Err(Error::InvalidFields);
        }
        event.evidence_quality = None;
        event.view = None;
        event.validate()?;
        Ok(event)
    }
}

impl Run {
    /// Only call on records from an authenticated launcher. Bound the interval
    /// conservatively if timestamps are coarse.
    pub fn from_launcher(start: &Event, end: Option<&Event>) -> Result<Self, Error> {
        start.validate()?;
        if start.kind != Kind::RunStart || start.quality != Quality::Observed {
            return Err(Error::InvalidFields);
        }
        let start_ns = start.occurred.ns + start.occurred.precision_ns - 1;
        let end_ns = if let Some(stop) = end {
            stop.validate()?;
            if stop.kind != Kind::RunEnd
                || stop.quality != Quality::Observed
                || stop.source != start.source
                || stop.id == start.id
                || stop.scope != start.scope
                || stop.claimed_run != start.claimed_run
                || stop.occurred.ns <= start_ns
            {
                return Err(Error::InvalidFields);
            }
            Some(stop.occurred.ns)
        } else {
            None
        };
        Ok(Self {
            id: start.claimed_run.clone().ok_or(Error::InvalidFields)?,
            scope: start.scope.clone().ok_or(Error::InvalidFields)?,
            start_ns,
            end_ns,
        })
    }
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Malformed => f.write_str("malformed event"),
            Self::TooLarge => f.write_str("event exceeds size limit"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported event version {v}"),
            Self::InvalidFields => f.write_str("invalid event fields"),
        }
    }
}
impl std::error::Error for Error {}
