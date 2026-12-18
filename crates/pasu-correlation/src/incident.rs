//! What can be said about the records of one run, and on what evidence.
//!
//! Everything here is inferred from records. Each relation names the records
//! it rests on, the reason for its level and the calls it ruled out.

use std::collections::{BTreeMap, BTreeSet};

use pasu_events::{
    attribute, Attribution, Clock, Event, EvidenceQuality, Kind, Quality, Run, Scope, TOOL_CALL,
};

use crate::topology::Graph;
use crate::{Key, Level, Note, Trust};

/// A tool call. A call identifier is unique within one run at most, so the
/// run the application claimed is part of the name.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Call {
    pub run: String,
    pub id: String,
}

impl std::fmt::Display for Call {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", self.run, self.id)
    }
}

/// Why a relation has its level.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Reason {
    /// One observed record, fully inside one launcher lifetime.
    Contained,
    /// Inside one lifetime, but the record is partial, the lifetime has no
    /// end, or the two touch at a boundary.
    NotFullyBounded,
    /// Records were lost in an interval that contains this one.
    Gap(Key),
    /// No single launcher lifetime matches.
    NoLifetime,
    /// Inside the lifetime of a worker a broker recorded. The key is the
    /// broker's start record.
    Worker(Key),
    /// The application claimed these calls for the run. The records do not
    /// say which of them, if any, acted.
    ClaimedForRun,
    /// No call was claimed for the run.
    NoCall,
}

/// Whether a host record belongs to the run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Membership {
    pub record: Key,
    pub level: Level,
    pub reason: Reason,
    /// The run and target evidence, when they were read apart: a record of
    /// version 4 from a named host collector. None for every other record,
    /// whose one quality decided as it always did.
    pub axes: Option<EvidenceQuality>,
}

/// A worker a broker recorded for one call, with what was seen inside it.
pub(crate) struct Tied<'a> {
    pub call: Call,
    /// The broker's start record.
    pub start: &'a Event,
    /// The scope of the run the worker belongs to.
    pub run: Scope,
    /// Host records confirmed inside the worker, with whether their axes
    /// were read apart.
    pub inside: Vec<(&'a Event, Option<EvidenceQuality>)>,
    /// The worker's lifetime on the boot clock. No end is a worker that
    /// was not known to have ended.
    pub began: u64,
    pub ended: Option<u64>,
}

/// What the launcher and broker records tie together.
pub(crate) struct Seen<'a> {
    pub workers: Vec<Tied<'a>>,
    /// The scope of every recorded run.
    pub runs: Vec<(String, Scope)>,
    /// Runs that hold a host record inside no worker.
    pub loose: BTreeSet<String>,
    /// Runs a broker named in a record that makes no usable worker: a start
    /// with no end where one is needed, an end with no start, a lifetime
    /// that contradicts the launcher.
    pub broken: BTreeSet<String>,
    /// Runs that are not complete: no end record, or records lost inside.
    pub incomplete: BTreeSet<String>,
    /// Every record of a loss.
    pub gaps: Vec<&'a Event>,
}

/// Whether a record of version 4 comes from a source that was not named as
/// a host collector. Such a record confirms nothing, whatever quality it
/// states: the name of a source in a record is no proof of who wrote it.
fn unnamed(event: &Event, hosts: &[&str]) -> bool {
    event.version >= pasu_events::AUTHORIZATION_VERSION && !hosts.contains(&event.source.as_str())
}

/// The axes of a record, when they are read apart: version 4, a named host
/// collector, and an overall quality that is the weaker axis. A record
/// whose overall quality says less than its axes is read by that quality.
pub(crate) fn axes(event: &Event, hosts: &[&str]) -> Option<EvidenceQuality> {
    event
        .evidence_quality
        .filter(|axes| hosts.contains(&event.source.as_str()) && axes.weaker() == event.quality)
}

/// Records that carry the same call identifier. A reference, never a cause.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reference {
    pub call: Call,
    /// Application requests that claim the call for this run.
    pub requests: Vec<Key>,
    /// Guard decisions that carry the identifier. Empty when the identifier
    /// is claimed for more than one run: a decision names no run.
    pub decisions: Vec<Key>,
}

/// How far the records support naming a call as the cause of an action.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CauseLevel {
    /// The run of the action is unknown.
    Unknown,
    /// The run is known and no call was claimed for it.
    None,
    /// Each listed call may have caused the action. So may none of them.
    Candidate,
    /// The acting process was inside the worker of this one call.
    Confirmed,
}

/// A call that is not a candidate, and why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Excluded {
    pub call: Call,
    pub why: Exclusion,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Exclusion {
    /// The application claimed the call for another recorded run.
    OtherRun,
    /// The application claimed the call for a run no launcher recorded.
    UnrecordedRun,
    /// A broker recorded a worker for the call, and the action was outside it.
    OutsideWorker,
}

/// Which call, if any, caused one file open or connection attempt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cause {
    pub action: Key,
    pub level: CauseLevel,
    /// Ordered. One call when confirmed.
    pub calls: Vec<Call>,
    pub reason: Reason,
    /// The records the calls come from: requests, or a broker's start record.
    pub evidence: Vec<Key>,
    /// Ordered. Calls seen in the input that are not candidates.
    pub excluded: Vec<Excluded>,
}

/// The records and relations of one run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Incident {
    pub run: String,
    /// False when the run has no end record, records were lost during it, or
    /// the input was cut at a limit.
    pub complete: bool,
    pub graph: Graph,
    /// Ordered by record.
    pub memberships: Vec<Membership>,
    /// Ordered by call.
    pub references: Vec<Reference>,
    /// Ordered by action.
    pub causes: Vec<Cause>,
}

fn is_host_record(event: &Event) -> bool {
    matches!(
        event.kind,
        Kind::ProcessStart | Kind::FileAccess | Kind::ConnectAttempt | Kind::Transfer
    ) && event.scope.is_some()
}

fn is_action(event: &Event) -> bool {
    matches!(event.kind, Kind::FileAccess | Kind::ConnectAttempt)
}

fn call_id(event: &Event) -> Option<&str> {
    event
        .cause
        .as_ref()
        .filter(|c| c.source == TOOL_CALL)
        .map(|c| c.id.as_str())
}

/// Lifetimes that the listed sources recorded, each with its start record.
fn lifetimes<'a>(
    records: &[&'a Event],
    sources: &[&str],
    notes: &mut Vec<Note>,
) -> Vec<(Run, &'a Event)> {
    let from = |event: &Event, kind| event.kind == kind && sources.contains(&event.source.as_str());
    let mut found = Vec::new();
    for start in records.iter().filter(|e| from(e, Kind::RunStart)) {
        let mut ends = records.iter().filter(|e| {
            from(e, Kind::RunEnd) && e.source == start.source && e.scope == start.scope
        });
        let end = ends.next();
        let lifetime = match (end, ends.next()) {
            // Two ends for one scope: the lifetime is not known.
            (_, Some(_)) => None,
            (end, None) => Run::from_launcher(start, end.copied()).ok(),
        };
        match lifetime {
            Some(run) => found.push((run, *start)),
            None => notes.push(Note::UnusableLifetime(Key::of(start))),
        }
    }
    found
}

fn lowered(attribution: Attribution<'_>, gap: Option<&Key>) -> (Level, Reason, Option<String>) {
    match (attribution, gap) {
        (Attribution::Unknown, _) => (Level::Unknown, Reason::NoLifetime, None),
        (Attribution::Confirmed(run) | Attribution::Candidate(run), Some(gap)) => {
            (Level::Candidate, Reason::Gap(gap.clone()), Some(run.into()))
        }
        (Attribution::Confirmed(run), None) => {
            (Level::Confirmed, Reason::Contained, Some(run.into()))
        }
        (Attribution::Candidate(run), None) => {
            (Level::Candidate, Reason::NotFullyBounded, Some(run.into()))
        }
    }
}

pub(crate) fn build<'a>(
    records: &[&'a Event],
    trust: Trust<'_>,
) -> (Vec<Incident>, Vec<Key>, Vec<Note>, Seen<'a>) {
    let mut notes = Vec::new();
    let mut runs: Vec<Run> = lifetimes(records, trust.launchers, &mut notes)
        .into_iter()
        .map(|(run, _)| run)
        .collect();
    // An identifier recorded for two lifetimes names neither.
    let mut seen = BTreeMap::<String, u32>::new();
    for run in &runs {
        *seen.entry(run.id.clone()).or_default() += 1;
    }
    for (id, _) in seen.iter().filter(|(_, n)| **n > 1) {
        notes.push(Note::AmbiguousRun(id.clone()));
    }
    runs.retain(|run| seen[&run.id] == 1);
    runs.sort_by(|a, b| a.id.cmp(&b.id));

    // Workers: a broker lifetime that names a recorded run and one call, and
    // that the launcher's record of that run does not contradict.
    struct Worker<'a> {
        lifetime: Run,
        call: Call,
        start: Key,
        start_event: &'a Event,
        run: Scope,
        /// False when the run has no end record: the worker is then inside
        /// nothing that is known to have ended, and confirms nothing.
        bounded: bool,
    }
    let mut workers = Vec::new();
    for (mut lifetime, start) in lifetimes(records, trust.brokers, &mut notes) {
        let parent = runs.iter().find(|run| run.id == lifetime.id);
        let (Some(id), Some(parent)) = (call_id(start), parent) else {
            notes.push(Note::UnusableLifetime(Key::of(start)));
            continue;
        };
        // The same machine and the same boot, so the two boot clocks are
        // one clock. The cgroup is the worker's own, beside the run's.
        let same_clock =
            parent.scope.host == lifetime.scope.host && parent.scope.boot == lifetime.scope.boot;
        // A worker runs inside its run. One that starts earlier or ends
        // later contradicts the launcher, and neither record is believed.
        let inside = parent.start_ns <= lifetime.start_ns
            && match (lifetime.end_ns, parent.end_ns) {
                (Some(worker_end), Some(run_end)) => worker_end <= run_end,
                // The run ended and the worker is not known to have.
                (None, Some(_)) => false,
                (_, None) => true,
            };
        if !same_clock || !inside {
            notes.push(Note::UnusableLifetime(Key::of(start)));
            continue;
        }
        let bounded = parent.end_ns.is_some();
        let call = Call {
            run: lifetime.id.clone(),
            id: id.to_string(),
        };
        // `attribute` needs one lifetime per identifier.
        lifetime.id = Key::of(start).to_string();
        workers.push(Worker {
            lifetime,
            call,
            start: Key::of(start),
            start_event: start,
            run: parent.scope.clone(),
            bounded,
        });
    }
    let worker_lifetimes: Vec<Run> = workers.iter().map(|w| w.lifetime.clone()).collect();

    let gaps: Vec<&'a Event> = records
        .iter()
        .copied()
        .filter(|e| e.kind == Kind::Gap)
        .collect();
    for gap in &gaps {
        notes.push(Note::Gap(Key::of(gap)));
    }
    // A gap lowers every observation it shares an instant with. Both are
    // half-open intervals, so two that only meet at a boundary share none.
    // Validation rules out an interval whose end overflows.
    let gap_over = |event: &Event| {
        let end = |time: &pasu_events::Time| time.ns + time.precision_ns;
        gaps.iter()
            .find(|gap| {
                gap.source == event.source
                    && gap.occurred.clock == Clock::Boot
                    && event.occurred.clock == Clock::Boot
                    && gap.occurred.ns < end(&event.occurred)
                    && event.occurred.ns < end(&gap.occurred)
            })
            .map(|gap| Key::of(gap))
    };

    // Calls, by the run the application claimed.
    let mut claimed: BTreeMap<Call, Vec<Key>> = BTreeMap::new();
    for request in records.iter().filter(|e| e.kind == Kind::ToolRequest) {
        if let (Some(id), Some(run)) = (call_id(request), request.claimed_run.as_ref()) {
            let call = Call {
                run: run.clone(),
                id: id.to_string(),
            };
            claimed.entry(call).or_default().push(Key::of(request));
        }
    }
    let recorded = |run: &str| runs.iter().any(|r| r.id == run);
    for call in claimed.keys().filter(|call| !recorded(&call.run)) {
        notes.push(Note::UnrecordedRun(call.run.clone()));
    }
    let mut runs_of_id: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    for call in claimed.keys() {
        runs_of_id.entry(&call.id).or_default().insert(&call.run);
    }
    for (id, _) in runs_of_id.iter().filter(|(_, runs)| runs.len() > 1) {
        notes.push(Note::AmbiguousCall((*id).to_string()));
    }

    struct Found<'a> {
        event: &'a Event,
        membership: Membership,
        cause: Option<Cause>,
    }
    let mut per_run: BTreeMap<String, Vec<Found<'_>>> = BTreeMap::new();
    let mut unattributed = Vec::new();
    let mut inside: BTreeMap<Key, Vec<(&'a Event, Option<EvidenceQuality>)>> = BTreeMap::new();
    let mut loose = BTreeSet::new();
    for event in records.iter().copied().filter(|e| is_host_record(e)) {
        let record = Key::of(event);
        let gap = gap_over(event);
        // Which run a process was in rests on the run evidence. What it
        // aimed at is another matter and lowers nothing here.
        let apart = axes(event, trust.hosts);
        let read_as = match apart {
            Some(axes) => Some(axes.run),
            None if unnamed(event, trust.hosts) && event.quality == Quality::Observed => {
                Some(Quality::Partial)
            }
            None => None,
        }
        .map(|quality| Event {
            quality,
            evidence_quality: None,
            ..event.clone()
        });
        let original = event;
        let event = read_as.as_ref().unwrap_or(event);
        let worker = match attribute(event, &worker_lifetimes) {
            Attribution::Confirmed(id) => workers.iter().find(|w| w.lifetime.id == id),
            _ => None,
        };
        let unbounded = worker.filter(|worker| !worker.bounded && gap.is_none());
        let (level, reason, run, cause) = if let Some(worker) = unbounded {
            // Inside a worker whose run has no end record.
            let cause = Cause {
                action: record.clone(),
                level: CauseLevel::Candidate,
                calls: vec![worker.call.clone()],
                reason: Reason::NotFullyBounded,
                evidence: vec![worker.start.clone()],
                excluded: Vec::new(),
            };
            (
                Level::Candidate,
                Reason::NotFullyBounded,
                Some(worker.call.run.clone()),
                Some(cause),
            )
        } else if let (Some(worker), None) = (worker, &gap) {
            let cause = Cause {
                action: record.clone(),
                level: CauseLevel::Confirmed,
                calls: vec![worker.call.clone()],
                reason: Reason::Worker(worker.start.clone()),
                evidence: vec![worker.start.clone()],
                excluded: Vec::new(),
            };
            (
                Level::Confirmed,
                Reason::Worker(worker.start.clone()),
                Some(worker.call.run.clone()),
                Some(cause),
            )
        } else if let Some(worker) = worker {
            // Inside a worker, with records lost around it: the worker is a
            // candidate and so is its run.
            let gap = gap.clone().expect("a gap lowered this branch");
            let cause = Cause {
                action: record.clone(),
                level: CauseLevel::Candidate,
                calls: vec![worker.call.clone()],
                reason: Reason::Gap(gap.clone()),
                evidence: vec![worker.start.clone()],
                excluded: Vec::new(),
            };
            (
                Level::Candidate,
                Reason::Gap(gap),
                Some(worker.call.run.clone()),
                Some(cause),
            )
        } else {
            let (level, reason, run) = lowered(attribute(event, &runs), gap.as_ref());
            (level, reason, run, None)
        };
        let event = original;
        let Some(run) = run else {
            unattributed.push(record);
            continue;
        };
        match (&reason, worker) {
            (Reason::Worker(start), Some(_)) => {
                inside
                    .entry(start.clone())
                    .or_default()
                    .push((event, apart));
            }
            _ => {
                loose.insert(run.clone());
            }
        }
        let cause = match cause {
            // A cause is stated for what a process did, not for its start.
            _ if !is_action(event) => None,
            Some(cause) => Some(cause),
            None => {
                let calls: Vec<&Call> = claimed.keys().filter(|call| call.run == run).collect();
                let has_worker = |call: &Call| workers.iter().any(|w| w.call == *call);
                let candidates: Vec<Call> = calls
                    .iter()
                    .filter(|call| !has_worker(call))
                    .map(|call| (*call).clone())
                    .collect();
                let excluded = claimed
                    .keys()
                    .filter(|call| !candidates.contains(call))
                    .map(|call| Excluded {
                        call: call.clone(),
                        why: if call.run == run {
                            Exclusion::OutsideWorker
                        } else if recorded(&call.run) {
                            Exclusion::OtherRun
                        } else {
                            Exclusion::UnrecordedRun
                        },
                    })
                    .collect();
                let evidence = candidates
                    .iter()
                    .flat_map(|call| claimed[call].iter().cloned())
                    .collect();
                Some(Cause {
                    action: record.clone(),
                    level: if candidates.is_empty() {
                        CauseLevel::None
                    } else {
                        CauseLevel::Candidate
                    },
                    reason: if candidates.is_empty() {
                        Reason::NoCall
                    } else {
                        Reason::ClaimedForRun
                    },
                    calls: candidates,
                    evidence,
                    excluded,
                })
            }
        };
        per_run.entry(run).or_default().push(Found {
            event,
            membership: Membership {
                record,
                level,
                reason,
                axes: apart,
            },
            cause,
        });
    }

    let decisions: Vec<&Event> = records
        .iter()
        .copied()
        .filter(|e| e.kind == Kind::Decision)
        .collect();
    let incidents: Vec<Incident> = runs
        .iter()
        .map(|run| {
            let found = per_run.remove(&run.id).unwrap_or_default();
            let host: Vec<&Event> = found.iter().map(|f| f.event).collect();
            let open = run.end_ns.is_none();
            if open {
                notes.push(Note::OpenRun(run.id.clone()));
            }
            let lost = found
                .iter()
                .any(|f| matches!(f.membership.reason, Reason::Gap(_)));
            let references = claimed
                .iter()
                .filter(|(call, _)| call.run == run.id)
                .map(|(call, requests)| Reference {
                    call: call.clone(),
                    requests: requests.clone(),
                    decisions: if runs_of_id[call.id.as_str()].len() == 1 {
                        decisions
                            .iter()
                            .filter(|d| call_id(d) == Some(call.id.as_str()))
                            .map(|d| Key::of(d))
                            .collect()
                    } else {
                        Vec::new()
                    },
                })
                .collect();
            Incident {
                run: run.id.clone(),
                complete: !open && !lost,
                graph: Graph::of(&host),
                memberships: found.iter().map(|f| f.membership.clone()).collect(),
                references,
                causes: found.into_iter().filter_map(|f| f.cause).collect(),
            }
        })
        .collect();
    unattributed.sort();
    // Broker records that are part of no worker, by the run they name.
    let broker = |event: &Event| {
        trust.brokers.contains(&event.source.as_str())
            && matches!(event.kind, Kind::RunStart | Kind::RunEnd)
    };
    let part_of_a_worker = |event: &Event| {
        workers.iter().any(|worker| {
            worker.start_event.source == event.source
                && Some(&worker.lifetime.scope) == event.scope.as_ref()
        })
    };
    let broken = records
        .iter()
        .filter(|event| broker(event) && !part_of_a_worker(event))
        .filter_map(|event| event.claimed_run.clone())
        .collect();
    let incomplete = incidents
        .iter()
        .filter(|incident: &&Incident| !incident.complete)
        .map(|incident| incident.run.clone())
        .collect();
    let seen = Seen {
        broken,
        incomplete,
        gaps,
        runs: runs
            .iter()
            .map(|run| (run.id.clone(), run.scope.clone()))
            .collect(),
        workers: workers
            .into_iter()
            .map(|worker| Tied {
                inside: inside.remove(&worker.start).unwrap_or_default(),
                began: worker.lifetime.start_ns,
                ended: worker.lifetime.end_ns,
                call: worker.call,
                start: worker.start_event,
                run: worker.run,
            })
            .collect(),
        loose,
    };
    (incidents, unattributed, notes, seen)
}
