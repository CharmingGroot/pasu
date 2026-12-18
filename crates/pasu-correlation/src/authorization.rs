//! What the records say of each call scope: whether the request it was
//! given for ran, and whether that run was inside it.
//!
//! A scope is compared only with a run that trusted records tie to it. The
//! issuer's decision names a call, a broker's worker record names the same
//! call in the run the scope was given for, and nothing else stands in for
//! that tie: not a tool name and not a near time. Where an approval was
//! asked for, the request, its answer and the tool that ran are compared
//! with each other apart from what the policy allows.
//!
//! The result is inside only when every condition the scope states was
//! compared and held. What cannot be compared is reported as such and is
//! never passed over. Nothing here reaches a guard.

use std::collections::BTreeSet;
use std::net::IpAddr;

/// The reason of a result that is not reported because some input was not
/// read, or was left out at a limit.
pub const INPUT_INCOMPLETE: &str = "input_incomplete";

use pasu_events::{
    components, Authorization, Condition, Conditions, Event, EvidenceQuality, Kind, Period,
    Quality, ResponseKind, ScopeLevel, StatedView, Target, Time, Verdict, TOOL_CALL,
};

use crate::approval::{Approval, Outcome};
use crate::incident::{Seen, Tied};
use crate::{Key, Trust};

/// How a request stands against the scope it was given.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ScopeResult {
    /// Every stated condition was compared and held.
    Inside,
    /// A stated condition was compared and did not hold, or the approver
    /// refused.
    Outside,
    /// The scope cannot be tied to the request, or a condition cannot be
    /// compared with what was observed.
    NotComparable,
    /// An interval lies across the start or the end of the period, across
    /// the answer or across a withdrawal.
    OnBoundary,
    /// The clocks cannot be compared.
    Unknown,
    /// The request ran when the period had ended.
    Expired,
    /// The request ran before the answer or before the period, or the
    /// answer was given outside the period.
    NotInForce,
    /// The issuer withdrew the scope before the request ran.
    Withdrawn,
    /// The request ran under another policy than the decision.
    PolicyChanged,
    /// No request reached a tool.
    NotExecuted,
}

/// One call scope and what the records say of it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Authorized {
    /// The scope record.
    pub scope: Key,
    /// The decision the scope names.
    pub decision: Option<Key>,
    pub result: ScopeResult,
    /// Why, in one word of the specification.
    pub reason: &'static str,
    /// The broker's record of the worker the request ran in.
    pub execution: Option<Key>,
    /// The answer, where an approval was asked for and one was read.
    pub answer: Option<Key>,
    /// The withdrawals of this scope by its issuer, ordered.
    pub withdrawals: Vec<Key>,
}

#[derive(Clone, Copy, PartialEq)]
enum Order {
    Before,
    After,
    Overlap,
    Unknown,
}

fn interval(time: &Time) -> (u64, u64) {
    (time.ns, time.ns + time.precision_ns)
}

/// Whether `first` ended at or before `then` began, by their whole
/// intervals. Validation rules out an interval whose end overflows.
fn order(first: &Time, then: &Time) -> Order {
    if first.clock != then.clock {
        return Order::Unknown;
    }
    let ((began, ended), (next_began, next_ended)) = (interval(first), interval(then));
    if ended <= next_began {
        Order::Before
    } else if next_ended <= began {
        Order::After
    } else {
        Order::Overlap
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Place {
    Inside,
    Early,
    Late,
    Across,
    Unknown,
}

fn within(time: &Time, valid: &Period) -> Place {
    if time.clock != valid.clock {
        return Place::Unknown;
    }
    let (began, ended) = interval(time);
    if ended <= valid.from_ns {
        Place::Early
    } else if began >= valid.until_ns {
        Place::Late
    } else if began < valid.from_ns || ended > valid.until_ns {
        Place::Across
    } else {
        Place::Inside
    }
}

fn same_view(stated: Option<&StatedView>, seen: &Event) -> bool {
    let (Some(stated), Some(view), Some(scope)) = (stated, seen.view.as_ref(), seen.scope.as_ref())
    else {
        return false;
    };
    stated.host == scope.host
        && stated.boot == scope.boot
        && stated.mount_namespace == view.mount_namespace
        && stated.root == view.root
}

/// The target of an observation, when the kernel resolved it: a record
/// whose axes are read apart and whose target evidence is observed.
fn resolved(axes: Option<EvidenceQuality>) -> bool {
    axes.is_some_and(|axes| axes.target == Quality::Observed)
}

/// One stated path against one observed path: both resolved, in one view.
fn located(
    value: &str,
    view: Option<&StatedView>,
    seen: &Event,
    axes: Option<EvidenceQuality>,
    whole: bool,
) -> Option<bool> {
    let Some(Target::Path(path)) = &seen.target else {
        return None;
    };
    if !resolved(axes) || !same_view(view, seen) {
        return None;
    }
    let (want, have) = (components(value)?, components(path)?);
    Some(if whole {
        have == want
    } else {
        have.len() >= want.len() && have[..want.len()] == want[..]
    })
}

/// A name a host collector recorded for a connection. An address alone is
/// no name.
fn named(seen: &Event, axes: Option<EvidenceQuality>) -> Option<&str> {
    let Some(Target::Endpoint { host, .. }) = &seen.target else {
        return None;
    };
    (resolved(axes) && host.parse::<IpAddr>().is_err()).then_some(host.as_str())
}

/// Every observation of one kind against one condition. One that does not
/// hold decides. Otherwise one that cannot be compared does.
fn all(answers: impl Iterator<Item = Option<bool>>) -> Option<bool> {
    let answers: Vec<Option<bool>> = answers.collect();
    if answers.contains(&Some(false)) {
        Some(false)
    } else if answers.is_empty() || answers.contains(&None) {
        None
    } else {
        Some(true)
    }
}

/// One stated condition against what was observed inside the worker: it
/// held, it did not, or the two cannot be compared.
fn holds(condition: &Condition, kind: Kind, worker: &Tied<'_>) -> Option<bool> {
    let seen = || {
        worker
            .inside
            .iter()
            .filter(move |(event, _)| event.kind == kind)
    };
    match condition {
        Condition::NotSupported | Condition::NotSpecified => None,
        // Nothing observed shows neither that it was done nor that it was not.
        Condition::Unrestricted => seen().next().map(|_| true),
        Condition::Forbidden => seen().next().map(|_| false),
        Condition::Exact { value, view } if kind == Kind::ProcessStart => {
            all(seen().map(|(event, axes)| located(value, view.as_ref(), event, *axes, true)))
        }
        Condition::Prefix { value, view } => {
            all(seen().map(|(event, axes)| located(value, view.as_ref(), event, *axes, false)))
        }
        Condition::Exact { value, .. } => {
            all(seen().map(|(event, axes)| named(event, *axes).map(|name| name == value)))
        }
        Condition::Suffix { value } => all(seen().map(|(event, axes)| {
            named(event, *axes).map(|name| name == &value[1..] || name.ends_with(value.as_str()))
        })),
    }
}

fn tool_holds(condition: &Condition, ran: Option<&str>) -> Option<bool> {
    match condition {
        Condition::Unrestricted => ran.map(|_| true),
        Condition::Forbidden => ran.map(|_| false),
        Condition::Exact { value, .. } => ran.map(|ran| ran == value),
        _ => None,
    }
}

struct Found {
    result: ScopeResult,
    reason: &'static str,
    execution: Option<Key>,
    answer: Option<Key>,
    withdrawals: Vec<Key>,
}

fn not_comparable(reason: &'static str) -> Found {
    Found {
        result: ScopeResult::NotComparable,
        reason,
        execution: None,
        answer: None,
        withdrawals: Vec::new(),
    }
}

fn call_of(event: &Event) -> Option<&str> {
    event
        .cause
        .as_ref()
        .filter(|cause| cause.source == TOOL_CALL)
        .map(|cause| cause.id.as_str())
}

/// The conditions of one scope against what ran: every stated one, each
/// held, did not hold, or could not be compared.
fn conditions(stated: &Conditions, ran: Option<&str>, worker: &Tied<'_>) -> Vec<Option<bool>> {
    let is_stated = |condition: &Condition| *condition != Condition::NotSpecified;
    [
        is_stated(&stated.tool).then(|| tool_holds(&stated.tool, ran)),
        is_stated(&stated.host).then(|| holds(&stated.host, Kind::ConnectAttempt, worker)),
        is_stated(&stated.path).then(|| holds(&stated.path, Kind::FileAccess, worker)),
        is_stated(&stated.program).then(|| holds(&stated.program, Kind::ProcessStart, worker)),
        // A period is compared as `valid`. One stated here as a condition
        // is one this version cannot compare.
        is_stated(&stated.period).then_some(None),
    ]
    .into_iter()
    .flatten()
    .collect()
}

/// Everything one comparison reads.
struct Input<'a, 'e> {
    records: &'a [&'e Event],
    /// Every reading of an identity that two different records share.
    conflicted: &'a [&'e Event],
    trust: Trust<'a>,
    seen: &'a Seen<'e>,
    approvals: &'a [Approval],
    truncated: bool,
}

fn compare(record: &Event, scope: &Authorization, input: &Input<'_, '_>) -> Found {
    use ScopeResult::*;
    let Input {
        records,
        trust,
        seen,
        approvals,
        ..
    } = *input;
    if !trust.authorizers.contains(&record.source.as_str()) {
        return not_comparable("issuer_not_named");
    }
    // Which scope it is, and whose: no trusted tie, no comparison.
    let (Some(run), Some(decision)) = (&scope.run, &scope.decision) else {
        return not_comparable("no_run");
    };
    let Some(run_id) = seen.runs.iter().find(|(_, scope)| scope == run) else {
        return not_comparable("run_not_recorded");
    };
    let run_id = run_id.0.as_str();
    let is_decision = |event: &Event, id: &str| {
        event.kind == Kind::Decision && event.source == record.source && event.id == id
    };
    let judged = records
        .iter()
        .copied()
        .find(|event| event.source == decision.source && is_decision(event, &decision.id));
    let Some((judged, call)) = judged.and_then(|event| Some((event, call_of(event)?))) else {
        return not_comparable("decision_names_no_call");
    };
    // The decision and the scope say the same of whether anyone was asked.
    let asks = judged.verdict == Some(Verdict::Ask) && judged.approval.is_some();
    let alone = judged.approval.is_none() && judged.verdict != Some(Verdict::Ask);
    if scope.asked != asks || (!scope.asked && !alone) {
        return not_comparable("decision_and_scope_disagree");
    }

    // What casts doubt on a result that rests on nothing having been
    // recorded: that the scope was kept, or that the request never ran.
    let touches = |event: &Event| {
        let lifetime = matches!(event.kind, Kind::RunStart | Kind::RunEnd)
            && (trust.launchers.contains(&event.source.as_str())
                || trust.brokers.contains(&event.source.as_str()));
        let issuers = event.source == record.source
            && (event.kind == Kind::AuthorizationRevoked
                || event.authorization.is_some()
                || (event.kind == Kind::Decision && call_of(event).is_none_or(|id| id == call)));
        lifetime || issuers
    };
    let doubt = |worker: Option<&Tied<'_>>| -> Option<&'static str> {
        let lost = |worker: &Tied<'_>| {
            seen.gaps.iter().any(|gap| {
                let (began, ended) = interval(&gap.occurred);
                gap.occurred.clock == pasu_events::Clock::Boot
                    && began < worker.ended.unwrap_or(u64::MAX)
                    && worker.began < ended
            })
        };
        if input.truncated {
            Some(INPUT_INCOMPLETE)
        } else if input.conflicted.iter().any(|event| touches(event)) {
            Some("record_in_conflict")
        } else if seen.incomplete.contains(run_id) {
            Some("run_incomplete")
        } else if worker.is_some_and(lost) {
            Some("records_lost")
        } else {
            None
        }
    };

    // The request that ran is the one that was judged: a broker's worker
    // for the same call, in the run the scope was given for.
    let mut tied = seen
        .workers
        .iter()
        .filter(|worker| worker.call.id == call && worker.run == *run);
    let (worker, more) = (tied.next(), tied.next());
    if more.is_some() {
        return not_comparable("more_than_one_execution");
    }
    let Some(worker) = worker else {
        // That a request never ran is said only of a closed run that a
        // named broker recorded whole. Something that ran and is tied to
        // nothing, the call in another run, a broker's record with a part
        // missing and a run with no end each leave it not shown.
        if trust.brokers.is_empty() {
            return not_comparable("no_broker_named");
        }
        if seen.broken.contains(run_id) {
            return not_comparable("broker_record_incomplete");
        }
        let elsewhere = seen.workers.iter().any(|worker| worker.call.id == call);
        let untied = seen.loose.contains(run_id)
            || seen.workers.iter().any(|worker| worker.call.run == run_id);
        if elsewhere || untied {
            return not_comparable("execution_not_tied");
        }
        return match doubt(None) {
            Some(reason) => not_comparable(reason),
            None => Found {
                result: NotExecuted,
                reason: "no_execution",
                ..not_comparable("")
            },
        };
    };
    let execution = Some(Key::of(worker.start));
    let stop = |result, reason| Found {
        result,
        reason,
        execution: execution.clone(),
        answer: None,
        withdrawals: Vec::new(),
    };
    let ran = match &worker.start.target {
        Some(Target::Tool(name)) => Some(name.as_str()),
        _ => None,
    };

    let mut answer = None;
    if scope.asked {
        // A person answers one request, whatever else the policy allows:
        // the request asked for, the one answered and the one that ran.
        let (Some(key), Some(requested)) = (&scope.request_id, &scope.requested) else {
            return stop(NotComparable, "request_not_recorded");
        };
        let Some(approval) = approvals
            .iter()
            .find(|a| a.source == record.source && a.request == *key)
        else {
            return stop(NotComparable, "no_answer");
        };
        let asked_here = approval
            .ask
            .as_ref()
            .is_some_and(|ask| ask.source == decision.source && ask.id == decision.id);
        let answered = approval
            .answer
            .as_ref()
            .filter(|_| asked_here)
            .and_then(|key| records.iter().copied().find(|event| Key::of(event) == *key));
        let Some(answered) = answered else {
            return stop(NotComparable, "no_answer");
        };
        // Each of the three states the target itself. A target only one
        // of the request and the answer names is not one both agreed on.
        let same_request = judged.target.as_ref() == Some(requested)
            && answered.target.as_ref() == Some(requested)
            && matches!(requested, Target::Tool(name) if Some(name.as_str()) == ran);
        if !same_request {
            return stop(NotComparable, "another_request");
        }
        if approval.outcome != Outcome::Allowed || approval.response != Some(ResponseKind::Approved)
        {
            return stop(Outside, "refused");
        }
        answer = Some(answered);
    }
    let answered = answer.map(Key::of);
    let stop = |result, reason| Found {
        answer: answered.clone(),
        ..stop(result, reason)
    };
    // One worker is the run of one decision. Another decision of the
    // issuer for the same call, or another scope for the same decision, is
    // tied to the worker by the identifier alone, and so is this one.
    let exchange =
        |event: &Event| event.id == judged.id || answer.is_some_and(|answer| answer.id == event.id);
    if records.iter().any(|event| {
        event.kind == Kind::Decision
            && event.source == record.source
            && call_of(event) == Some(call)
            && !exchange(event)
    }) {
        return stop(NotComparable, "call_judged_more_than_once");
    }
    if records.iter().any(|event| {
        event.source == record.source
            && event.id != record.id
            && event
                .authorization
                .as_ref()
                .is_some_and(|other| other.decision.as_ref() == Some(decision))
    }) {
        return stop(NotComparable, "decision_scoped_more_than_once");
    }
    // A decision that denies allows nothing, whatever the scope states.
    if !scope.asked && judged.verdict != Some(Verdict::Allow) {
        return stop(Outside, "decision_denied");
    }

    // The policy in force at the run, by the issuer's records of the run:
    // the one statement known to be the latest before the request ran.
    let when = &worker.start.occurred;
    let stated: Vec<(&Event, &Authorization)> = records
        .iter()
        .filter(|event| event.source == record.source)
        .filter_map(|event| Some((*event, event.authorization.as_ref()?)))
        .filter(|(_, other)| other.level == ScopeLevel::Run && other.run.as_ref() == Some(run))
        .collect();
    let before = |event: &Event| order(&event.occurred, when) == Order::Before;
    let held = stated
        .iter()
        .filter(|(event, _)| before(event))
        .max_by_key(|(event, _)| (interval(&event.occurred).1, &event.id));
    let Some(&(held, held_scope)) = held else {
        return stop(NotComparable, "policy_not_verified");
    };
    // Another statement that says something else, and that is not known to
    // have come before the one taken or after the run, leaves the policy in
    // force unknown. Which of two sorts first decides nothing.
    let settled = |other: &Event, said: &Authorization| {
        said == held_scope
            || order(&other.occurred, &held.occurred) == Order::Before
            || order(when, &other.occurred) == Order::Before
    };
    if !stated.iter().all(|(other, said)| settled(other, said)) {
        return stop(NotComparable, "policy_not_verified");
    }
    let same_policy = held_scope.policy.files == scope.policy.files
        && held_scope.policy.semantics_version == scope.policy.semantics_version;
    if !same_policy {
        return stop(PolicyChanged, "policy_changed");
    }

    // Order in time, for the call scope and for the scope of its run. What
    // is known to end a scope is reported before what is not known.
    let mut found = BTreeSet::new();
    if let Some(answer) = answer {
        found.insert(match order(&answer.occurred, when) {
            Order::Before => Inside,
            Order::After => NotInForce,
            Order::Overlap => OnBoundary,
            Order::Unknown => Unknown,
        });
        if let Some(valid) = &scope.valid {
            found.insert(match within(&answer.occurred, valid) {
                Place::Inside => Inside,
                Place::Across => OnBoundary,
                Place::Unknown => Unknown,
                Place::Early | Place::Late => NotInForce,
            });
        }
    }
    for valid in [&scope.valid, &held_scope.valid].into_iter().flatten() {
        found.insert(match within(when, valid) {
            Place::Inside => Inside,
            Place::Early => NotInForce,
            Place::Late => Expired,
            Place::Across => OnBoundary,
            Place::Unknown => Unknown,
        });
    }
    // Only the issuer of a scope withdraws it, and by naming it.
    let mut withdrawals = Vec::new();
    for withdrawal in records.iter().filter(|event| {
        event.kind == Kind::AuthorizationRevoked
            && event.source == record.source
            && event.revokes.as_ref().is_some_and(|named| {
                named.source == record.source && (named.id == record.id || named.id == held.id)
            })
    }) {
        withdrawals.push(Key::of(withdrawal));
        found.insert(match order(&withdrawal.occurred, when) {
            Order::Before => Withdrawn,
            Order::After => Inside,
            Order::Overlap => OnBoundary,
            Order::Unknown => Unknown,
        });
    }
    withdrawals.sort();
    let stop = |result, reason| Found {
        withdrawals: withdrawals.clone(),
        ..stop(result, reason)
    };
    for (result, reason) in [
        (NotInForce, "not_in_force"),
        (Expired, "expired"),
        (Withdrawn, "withdrawn"),
        (Unknown, "clock_not_comparable"),
        (OnBoundary, "on_boundary"),
    ] {
        if found.contains(&result) {
            return stop(result, reason);
        }
    }

    // Inside only when every condition the call scope and the scope of its
    // run state was compared and held. A call scope never widens its run's.
    let mut answers = conditions(&scope.conditions, ran, worker);
    answers.extend(conditions(&held_scope.conditions, ran, worker));
    if answers.contains(&Some(false)) {
        return stop(Outside, "condition_not_met");
    }
    if answers.contains(&None) {
        return stop(NotComparable, "condition_not_compared");
    }
    match doubt(Some(worker)) {
        Some(reason) => stop(NotComparable, reason),
        None => stop(Inside, "every_condition_held"),
    }
}

/// Every call scope among `records`, ordered by its record.
pub(crate) fn build(
    records: &[&Event],
    conflicted: &[&Event],
    trust: Trust<'_>,
    seen: &Seen<'_>,
    approvals: &[Approval],
    truncated: bool,
) -> Vec<Authorized> {
    let input = Input {
        records,
        conflicted,
        trust,
        seen,
        approvals,
        truncated,
    };
    let mut out: Vec<Authorized> = records
        .iter()
        .filter_map(|record| {
            let scope = record.authorization.as_ref()?;
            (scope.level == ScopeLevel::Call).then_some((record, scope))
        })
        .map(|(record, scope)| {
            let found = compare(record, scope, &input);
            Authorized {
                scope: Key::of(record),
                decision: scope.decision.as_ref().map(|decision| Key {
                    source: decision.source.clone(),
                    id: decision.id.clone(),
                }),
                result: found.result,
                reason: found.reason,
                execution: found.execution,
                answer: found.answer,
                withdrawals: found.withdrawals,
            }
        })
        .collect();
    out.sort_by(|a, b| a.scope.cmp(&b.scope));
    out
}
