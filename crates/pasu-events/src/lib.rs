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
/// The newest wire format decoded.
pub const MAX_VERSION: u16 = 3;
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

impl Event {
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
