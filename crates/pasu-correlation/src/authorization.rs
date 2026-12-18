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

use pasu_events::{
    components, Authorization, Condition, Event, EvidenceQuality, Kind, Period, Quality,
    ResponseKind, ScopeLevel, StatedView, Target, Time, TOOL_CALL,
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

fn compare(
    record: &Event,
    scope: &Authorization,
    records: &[&Event],
    trust: Trust<'_>,
    seen: &Seen<'_>,
    approvals: &[Approval],
) -> Found {
    use ScopeResult::*;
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
    let judged = records.iter().find(|event| {
        event.kind == Kind::Decision
            && event.source == record.source
            && event.source == decision.source
            && event.id == decision.id
    });
    let Some(call) = judged
        .and_then(|event| event.cause.as_ref())
        .filter(|cause| cause.source == TOOL_CALL)
        .map(|cause| cause.id.as_str())
    else {
        return not_comparable("decision_names_no_call");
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
        // Something ran that is tied to nothing, or the call ran in another
        // run: that the request did not run is then not shown.
        let elsewhere = seen.workers.iter().any(|worker| worker.call.id == call);
        let untied = seen.loose.contains(run_id)
            || seen.workers.iter().any(|worker| worker.call.run == run_id);
        return if elsewhere || untied {
            not_comparable("execution_not_tied")
        } else {
            Found {
                result: NotExecuted,
                reason: "no_execution",
                ..not_comparable("")
            }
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
        let Some(answered) = approval.answer.as_ref().filter(|_| asked_here) else {
            return stop(NotComparable, "no_answer");
        };
        let same_request = approval.target.as_ref() == Some(requested)
            && matches!(requested, Target::Tool(name) if Some(name.as_str()) == ran);
        if !same_request {
            return stop(NotComparable, "another_request");
        }
        if approval.outcome != Outcome::Allowed || approval.response != Some(ResponseKind::Approved)
        {
            return stop(Outside, "refused");
        }
        answer = records
            .iter()
            .find(|event| Key::of(event) == *answered)
            .copied();
    }
    let answered = answer.map(Key::of);
    let stop = |result, reason| Found {
        answer: answered.clone(),
        ..stop(result, reason)
    };

    // The policy in force at the run, by the issuer's records of the run.
    let when = &worker.start.occurred;
    let mut in_force: Option<&Event> = None;
    let mut unplaced = Vec::new();
    for other in records.iter().filter(|event| {
        event.source == record.source
            && event.authorization.as_ref().is_some_and(|other| {
                other.level == ScopeLevel::Run && other.run.as_ref() == Some(run)
            })
    }) {
        match order(&other.occurred, when) {
            Order::Before if in_force.is_none_or(|held| held.occurred.ns < other.occurred.ns) => {
                in_force = Some(other);
            }
            Order::Before | Order::After => {}
            Order::Overlap | Order::Unknown => unplaced.push(*other),
        }
    }
    let policy_of = |event: &Event| event.authorization.as_ref().map(|a| a.policy.files.clone());
    let Some(held) = in_force else {
        return stop(NotComparable, "policy_not_verified");
    };
    if unplaced
        .iter()
        .any(|event| policy_of(event) != policy_of(held))
    {
        return stop(NotComparable, "policy_not_verified");
    }
    if policy_of(held) != Some(scope.policy.files.clone()) {
        return stop(PolicyChanged, "policy_changed");
    }

    // Order in time. What is known to end the scope is reported before
    // what is not known.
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
    if let Some(valid) = &scope.valid {
        found.insert(match within(when, valid) {
            Place::Inside => Inside,
            Place::Early => NotInForce,
            Place::Late => Expired,
            Place::Across => OnBoundary,
            Place::Unknown => Unknown,
        });
    }
    // Only the issuer of the scope withdraws it, and by naming it.
    let mut withdrawals = Vec::new();
    for withdrawal in records.iter().filter(|event| {
        event.kind == Kind::AuthorizationRevoked
            && event.source == record.source
            && event
                .revokes
                .as_ref()
                .is_some_and(|scope| scope.source == record.source && scope.id == record.id)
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

    // Inside only when every stated condition was compared and held.
    let conditions = &scope.conditions;
    let stated = |condition: &Condition| *condition != Condition::NotSpecified;
    let answers = [
        stated(&conditions.tool).then(|| tool_holds(&conditions.tool, ran)),
        stated(&conditions.host).then(|| holds(&conditions.host, Kind::ConnectAttempt, worker)),
        stated(&conditions.path).then(|| holds(&conditions.path, Kind::FileAccess, worker)),
        stated(&conditions.program).then(|| holds(&conditions.program, Kind::ProcessStart, worker)),
    ];
    if answers.contains(&Some(Some(false))) {
        return stop(Outside, "condition_not_met");
    }
    if answers.contains(&Some(None)) || stated(&conditions.period) {
        return stop(NotComparable, "condition_not_compared");
    }
    stop(Inside, "every_condition_held")
}

/// Every call scope among `records`, ordered by its record.
pub(crate) fn build(
    records: &[&Event],
    trust: Trust<'_>,
    seen: &Seen<'_>,
    approvals: &[Approval],
    truncated: bool,
) -> Vec<Authorized> {
    let mut out: Vec<Authorized> = records
        .iter()
        .filter_map(|record| {
            let scope = record.authorization.as_ref()?;
            (scope.level == ScopeLevel::Call).then_some((record, scope))
        })
        .map(|(record, scope)| {
            let mut found = compare(record, scope, records, trust, seen, approvals);
            // Records were left out: one of them may end the scope, or be
            // the run that is missing.
            if truncated && matches!(found.result, ScopeResult::Inside | ScopeResult::NotExecuted) {
                found.result = ScopeResult::NotComparable;
                found.reason = "input_incomplete";
            }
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
