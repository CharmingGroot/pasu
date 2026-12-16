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
    pub outcome: Outcome,
    /// How the request ended. None while unanswered.
    pub response: Option<ResponseKind>,
    /// The verified approver. None when nobody answered or the response
    /// named nobody.
    pub actor: Option<String>,
    /// Why an approval that was given did not count.
    pub refusal: Option<Refusal>,
    /// What was judged, from the records.
    pub target: Option<Target>,
    /// The provider's call identifier on the records. A reference: the same
    /// identifier on two requests does not make them one request.
    pub call: Option<String>,
}

#[derive(Default)]
struct Records<'a> {
    asks: Vec<&'a Event>,
    answers: Vec<&'a Event>,
}

/// Join the approval decisions among `records`, ordered by source and key.
pub(crate) fn build(records: &[&Event]) -> (Vec<Approval>, Vec<Note>) {
    // Per (source, key): the ask records and the answer records.
    let mut groups: BTreeMap<(&str, &str), Records<'_>> = BTreeMap::new();
    for event in records {
        let Some(approval) = &event.approval else {
            continue;
        };
        if event.kind != Kind::Decision {
            continue;
        }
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
    let mut notes = Vec::new();
    for ((source, request), Records { asks, answers }) in groups {
        // A key is issued once and answered once. More of either means the
        // records disagree, and none of them is taken as the answer.
        if asks.len() > 1 || answers.len() > 1 {
            notes.push(Note::ApprovalConflict {
                source: source.to_string(),
                request: request.to_string(),
            });
            continue;
        }
        let (ask, answer) = (asks.first().copied(), answers.first().copied());
        let detail = answer.and_then(|event| event.approval.as_ref());
        let either = answer.or(ask);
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
            target: either.and_then(|event| event.target.clone()),
            call: either
                .and_then(|event| event.cause.as_ref())
                .map(|cause| cause.id.clone()),
        });
    }
    (approvals, notes)
}
