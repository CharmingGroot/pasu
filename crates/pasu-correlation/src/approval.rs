//! What the records say about each request for approval.
//!
//! A guard writes two decisions for a request: the `ask`, and the answer.
//! Both carry the request key the guard issued. This module joins them by
//! that key and by nothing else: not by time, not by the provider's call
//! identifier and not by the target.
//!
//! Three things are reported apart, because one does not follow from
//! another: how the request ended, whether a verified approver was named,
//! and what the guard decided. A request with no answer in the records is
//! reported as such. It was cancelled, the guard stopped while it waited, or
//! the answer was lost or is yet to be written: the records do not say which.
//!
//! The approver identifier names a credential the approval server verified.
//! It is as trustworthy as the source that stored the record.

use std::collections::BTreeMap;

use pasu_events::{Event, Kind, Refusal, ResponseKind, Target, Verdict};

use crate::{Key, Note};

/// How a request stands in the records.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// An answer was recorded and the guard allowed the action.
    Allowed,
    /// An answer was recorded and the guard denied the action.
    Denied,
    /// The request was recorded and no answer was.
    Unanswered,
}

/// How the records of one request key disagree.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Disagreement {
    /// More than one request, or more than one answer.
    Repeated,
    /// The request and the answer name different targets.
    Target,
    /// The request and the answer carry different call references.
    Call,
}

/// One request for approval.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Approval {
    /// The source whose guard issued the key.
    pub source: String,
    /// The request key.
    pub request: String,
    /// The `ask` decision. None when only the answer is in the records.
    pub ask: Option<Key>,
    /// The answering decision.
    pub answer: Option<Key>,
    /// What the guard recorded as its decision. Whether the approval behind
    /// it was sound is a separate matter: see `actor` and `refusal`.
    pub outcome: Outcome,
    /// How the request ended. None while unanswered.
    pub response: Option<ResponseKind>,
    /// The verified approver. None when nobody answered or the response
    /// named nobody. An allow with no approver here was recorded by a guard
    /// that did not require one, and is not an identified approval.
    pub actor: Option<String>,
    /// Why an approval that was given did not count.
    pub refusal: Option<Refusal>,
    /// What was judged. When the request and the answer both name a target
    /// they agree, or the request is not listed at all.
    pub target: Option<Target>,
    /// The record `target` was read from: the request when it has one.
    pub target_from: Option<Key>,
    /// The provider's call identifier on the records. A reference: the same
    /// identifier on two requests does not make them one request.
    pub call: Option<String>,
    /// The record `call` was read from: the request when it has one.
    pub call_from: Option<Key>,
}

#[derive(Default)]
struct Records<'a> {
    asks: Vec<&'a Event>,
    answers: Vec<&'a Event>,
}

/// The value both records agree on and the record it is read from, or the
/// fact that they differ. A value only one of them has is kept: absence is
/// not disagreement.
fn agreed<'a, T: PartialEq>(
    ask: Option<&'a Event>,
    answer: Option<&'a Event>,
    field: impl Fn(&'a Event) -> Option<&'a T>,
) -> Result<Option<(&'a T, Key)>, ()> {
    let from = |event: Option<&'a Event>| {
        event.and_then(|event| field(event).map(|value| (value, Key::of(event))))
    };
    match (from(ask), from(answer)) {
        (Some((asked, _)), Some((answered, _))) if asked != answered => Err(()),
        (Some(found), _) | (None, Some(found)) => Ok(Some(found)),
        (None, None) => Ok(None),
    }
}

/// Join the approval decisions among `records`, ordered by source and key.
pub(crate) fn build(records: &[&Event]) -> (Vec<Approval>, Vec<Note>) {
    let mut notes = Vec::new();
    // Per (source, key): the ask records and the answer records.
    let mut groups: BTreeMap<(&str, &str), Records<'_>> = BTreeMap::new();
    for event in records {
        if event.kind != Kind::Decision {
            continue;
        }
        let Some(approval) = &event.approval else {
            // Stored without what it belongs to: the writer said so.
            if event.quality != pasu_events::Quality::Observed {
                notes.push(Note::PartialDecision(Key::of(event)));
            }
            continue;
        };
        let group = groups
            .entry((&event.source, &approval.request_id))
            .or_default();
        if event.verdict == Some(Verdict::Ask) {
            group.asks.push(event);
        } else {
            group.answers.push(event);
        }
    }
    let mut approvals = Vec::new();
    for ((source, request), Records { asks, answers }) in groups {
        let conflict = |why| {
            let mut records: Vec<Key> = asks.iter().chain(&answers).map(|e| Key::of(e)).collect();
            records.sort();
            Note::ApprovalConflict {
                source: source.to_string(),
                request: request.to_string(),
                why,
                records,
            }
        };
        // A key is issued once and answered once. More of either means the
        // records disagree, and none of them is taken as the answer.
        if asks.len() > 1 || answers.len() > 1 {
            notes.push(conflict(Disagreement::Repeated));
            continue;
        }
        let (ask, answer) = (asks.first().copied(), answers.first().copied());
        // The key joins the two records. What they say is then compared
        // whole: an answer about another tool or another call is not the
        // answer to this request.
        let Ok(target) = agreed(ask, answer, |event| event.target.as_ref()) else {
            notes.push(conflict(Disagreement::Target));
            continue;
        };
        let Ok(call) = agreed(ask, answer, |event| event.cause.as_ref()) else {
            notes.push(conflict(Disagreement::Call));
            continue;
        };
        let detail = answer.and_then(|event| event.approval.as_ref());
        approvals.push(Approval {
            source: source.to_string(),
            request: request.to_string(),
            ask: ask.map(Key::of),
            answer: answer.map(Key::of),
            outcome: match answer.and_then(|event| event.verdict) {
                Some(Verdict::Allow) => Outcome::Allowed,
                Some(_) => Outcome::Denied,
                None => Outcome::Unanswered,
            },
            response: detail.and_then(|a| a.response_kind),
            actor: detail.and_then(|a| a.actor_id.clone()),
            refusal: detail.and_then(|a| a.refusal),
            target: target.as_ref().map(|(value, _)| (*value).clone()),
            target_from: target.map(|(_, key)| key),
            call: call.as_ref().map(|(reference, _)| reference.id.clone()),
            call_from: call.map(|(_, key)| key),
        });
    }
    (approvals, notes)
}
