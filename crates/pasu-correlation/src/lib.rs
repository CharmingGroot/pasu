//! Relations between `pasu-events` records, one run at a time.
//!
//! [`analyze`] reads records and returns, for every run a trusted launcher
//! recorded, what was observed ([`topology`]) and what can be said about it
//! ([`incident`]). It follows the evidence levels of the specification:
//!
//! - Run membership comes from the launcher's cgroup lifetime and nothing else.
//! - A shared call identifier is a reference between records.
//! - The cause of an action is a candidate. It is confirmed only for a
//!   process inside a worker lifetime that a trusted broker recorded for one
//!   call, and then means that the worker of that call acted.
//! - Time and order are never consulted to pick a cause.
//! - A request for approval and its answer are joined by the guard's request
//!   key only ([`approval`]).
//!
//! The result depends on the set of records only: not on their order, on
//! duplicates or on how they were paged.

pub mod approval;
pub mod authorization;
pub mod incident;
pub mod topology;

use std::collections::BTreeMap;

use pasu_events::{Event, Kind, Quality, Target, Time};

pub use approval::{Approval, Disagreement, Outcome};
pub use authorization::{Authorized, ScopeResult};
pub use incident::{Call, Cause, CauseLevel, Excluded, Incident, Membership, Reason, Reference};
pub use topology::{Edge, Graph, ProcessId};

/// Version of the rules [`analyze`] applies to records of contract versions
/// 1 to 3 alone. Stored with every result, so a relation can be traced to
/// the rules that produced it.
pub const LEGACY_RULES: &str = "pasu-correlation/2";
/// Version of the rules [`analyze`] applies when a record of contract
/// version 4 is among the input. A record of an earlier version is read as
/// it was under [`LEGACY_RULES`]: nothing it says is raised.
pub const RULES: &str = "pasu-correlation/3";

/// A record, by the identity the event contract gives it.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Key {
    pub source: String,
    pub id: String,
}

impl Key {
    #[must_use]
    pub fn of(event: &Event) -> Self {
        Self {
            source: event.source.clone(),
            id: event.id.clone(),
        }
    }
}

impl std::fmt::Display for Key {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", self.source, self.id)
    }
}

/// How far the records support a relation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level {
    Unknown,
    Candidate,
    Confirmed,
}

/// Which sources the host authenticated, and as what. A source that is not
/// listed is trusted for nothing: its run and call identifiers are claims.
#[derive(Debug, Clone, Copy, Default)]
pub struct Trust<'a> {
    /// Sources whose run start and end records define run lifetimes.
    pub launchers: &'a [&'a str],
    /// Sources whose start and end records define the lifetime of a worker
    /// started for one tool call.
    pub brokers: &'a [&'a str],
    /// Host collectors whose run and target evidence are read apart. Empty
    /// unless the one who runs the analysis names them: a source string
    /// alone gives a record no trust.
    pub hosts: &'a [&'a str],
    /// Sources whose authorization scopes, answers and withdrawals are
    /// compared. A scope from any other source is listed and compared with
    /// nothing.
    pub authorizers: &'a [&'a str],
}

/// Bounds on one analysis.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    /// The most records read. The rest are left out and reported.
    pub records: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self { records: 100_000 }
    }
}

/// Why a result is not the whole picture.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum Note {
    /// More records were supplied than the limit. Every incident is
    /// incomplete: the records left out could belong to any run.
    Truncated { read: usize, left_out: usize },
    /// Two different records share one identity. Neither is used.
    Conflict(Key),
    /// A record the contract refuses. It is not used.
    Invalid(Key),
    /// A launcher record that defines no usable lifetime.
    UnusableLifetime(Key),
    /// A run identifier recorded for more than one lifetime. Nothing is
    /// attributed to it.
    AmbiguousRun(String),
    /// Records were lost in an interval. Relations over it are candidates.
    Gap(Key),
    /// A run with no end record.
    OpenRun(String),
    /// A call identifier claimed for more than one run. Decisions that carry
    /// it are attached to no run.
    AmbiguousCall(String),
    /// An application named a run that no launcher recorded.
    UnrecordedRun(String),
    /// The records of one request key disagree. The request is left out of
    /// [`Analysis::approvals`]: whatever was decided, these records do not
    /// establish what was approved.
    ApprovalConflict {
        source: String,
        request: String,
        why: approval::Disagreement,
        /// Every record that carries the key, ordered.
        records: Vec<Key>,
    },
    /// A decision whose record says part of it is missing, such as one
    /// stored without its approval. What it leaves out is not known.
    PartialDecision(Key),
}

/// The relations found in one set of records.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Analysis {
    /// [`RULES`] when a record of version 4 was read, and [`LEGACY_RULES`]
    /// otherwise.
    pub rules: &'static str,
    /// One incident per run, ordered by run identifier.
    pub incidents: Vec<Incident>,
    /// Host records that belong to no recorded run, ordered by key.
    pub unattributed: Vec<Key>,
    /// Every request for approval, ordered by source and request key. A
    /// decision names no run, so these stand beside the incidents.
    pub approvals: Vec<Approval>,
    /// Every call scope, ordered by its record, with what the records say
    /// of the request it was given for.
    pub authorizations: Vec<Authorized>,
    /// Tool requests that name no call, ordered by key. Each is listed once
    /// and linked to nothing.
    pub unlinked: Vec<Unlinked>,
    /// The collection gaps the notes name, ordered by key, with the time
    /// their records hold.
    pub gaps: Vec<Gap>,
    /// What limits the result as a whole, ordered.
    pub notes: Vec<Note>,
}

/// Why a tool request is linked to nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unreferenced {
    /// The record names no call. Nothing was lost: the application did not
    /// say which call it executed.
    MissingCallId,
}

/// A tool request that names no call. The run it claims, its tool and its
/// time attach it to no decision and to no action: they are what the
/// application said, and another request may share every one of them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unlinked {
    pub record: Key,
    pub evidence: String,
    pub tool: Option<String>,
    pub occurred: Time,
    pub quality: Quality,
    /// A claim, as on every application record.
    pub claimed_run: Option<String>,
    pub why: Unreferenced,
}

/// A gap of collection, with the interval its record holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Gap {
    pub record: Key,
    pub evidence: String,
    pub occurred: Time,
}

impl Analysis {
    /// The same analysis for input that was not read whole: a line was
    /// refused or a row was evicted before it was read. What was not read
    /// may be a withdrawal, a change of policy or the run itself, so no
    /// scope is then reported as kept and no request as one that never ran.
    /// Every other result stands: it rests on records that were read.
    #[must_use]
    pub fn with_unread_input(mut self) -> Self {
        for found in &mut self.authorizations {
            if matches!(found.result, ScopeResult::Inside | ScopeResult::NotExecuted) {
                found.result = ScopeResult::NotComparable;
                found.reason = authorization::INPUT_INCOMPLETE;
            }
        }
        self
    }

    /// Whether nothing was left out, lost or refused.
    #[must_use]
    pub fn complete(&self) -> bool {
        self.notes.is_empty() && self.incidents.iter().all(|i| i.complete)
    }
}

/// Analyze `records`. See the crate documentation for the rules.
///
/// A failure here has no path to a guard: the function reads records and
/// returns values.
#[must_use]
pub fn analyze(records: &[Event], trust: Trust<'_>, limits: Limits) -> Analysis {
    let mut notes = Vec::new();
    // One record per identity, in key order, whatever order they arrived in.
    let mut unique: BTreeMap<Key, Option<&Event>> = BTreeMap::new();
    for event in records {
        let key = Key::of(event);
        match unique.get(&key) {
            None => {
                unique.insert(key, Some(event));
            }
            Some(Some(seen)) if *seen == event => {}
            Some(_) => {
                unique.insert(key, None);
            }
        }
    }
    // Every reading of an identity that two different records share. None
    // of them is used, and what any of them says may still matter.
    let conflicted: Vec<&Event> = records
        .iter()
        .filter(|event| unique.get(&Key::of(event)) == Some(&None))
        .collect();
    let mut usable = Vec::new();
    for (key, event) in unique {
        match event {
            None => notes.push(Note::Conflict(key)),
            Some(event) if event.validate().is_err() => notes.push(Note::Invalid(key)),
            Some(event) => usable.push(event),
        }
    }
    let truncated = usable.len() > limits.records;
    if truncated {
        notes.push(Note::Truncated {
            read: limits.records,
            left_out: usable.len() - limits.records,
        });
        usable.truncate(limits.records);
    }
    let (mut incidents, unattributed, more, seen) = incident::build(&usable, trust);
    notes.extend(more);
    let (approvals, more) = approval::build(&usable);
    notes.extend(more);
    let authorizations =
        authorization::build(&usable, &conflicted, trust, &seen, &approvals, truncated);
    drop(seen);
    let rules = if usable
        .iter()
        .any(|event| event.version >= pasu_events::AUTHORIZATION_VERSION)
    {
        RULES
    } else {
        LEGACY_RULES
    };
    if truncated {
        for incident in &mut incidents {
            incident.complete = false;
        }
    }
    notes.sort();
    notes.dedup();
    // From the records the analysis used: one of each identity, none in
    // conflict, none refused, none past the limit.
    let unlinked = usable
        .iter()
        .filter(|event| event.kind == Kind::ToolRequest && event.cause.is_none())
        .map(|event| Unlinked {
            record: Key::of(event),
            evidence: event.evidence.clone(),
            tool: match &event.target {
                Some(Target::Tool(name)) => Some(name.clone()),
                _ => None,
            },
            occurred: event.occurred,
            quality: event.quality,
            claimed_run: event.claimed_run.clone(),
            why: Unreferenced::MissingCallId,
        })
        .collect();
    let gaps = usable
        .iter()
        .filter(|event| notes.contains(&Note::Gap(Key::of(event))))
        .map(|event| Gap {
            record: Key::of(event),
            evidence: event.evidence.clone(),
            occurred: event.occurred,
        })
        .collect();
    Analysis {
        rules,
        incidents,
        unattributed,
        approvals,
        authorizations,
        unlinked,
        gaps,
        notes,
    }
}
