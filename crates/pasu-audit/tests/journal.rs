//! Guard decisions reach the journal, and a storage fault never reaches the guard.
#![cfg(feature = "journal")]

use std::future::Future;
use std::pin::pin;
use std::sync::Arc;
use std::task::{Context, Poll, Waker};

use pasu_audit::JournalSink;
use pasu_core::{Approver, AuditRecord, AuditSink, Event, EventKind, Guard, RuleEngine, Verdict};
use pasu_events::{Kind, Quality, Target};
use pasu_journal::{Journal, Record};
use sha2::{Digest, Sha256};

struct Policy;

impl RuleEngine for Policy {
    fn evaluate(&self, event: &Event) -> Verdict {
        match &event.kind {
            EventKind::ToolCall { name, .. } if name == "read" => Verdict::Allow,
            EventKind::ToolCall { name, .. } if name == "pay" => Verdict::Ask("moves money".into()),
            _ => Verdict::Deny("policy".into()),
        }
    }
}

struct Yes;

impl Approver for Yes {
    fn approve(&self, _reason: &str) -> impl Future<Output = bool> + Send {
        std::future::ready(true)
    }

    fn respond(
        &self,
        _request: &pasu_core::ApprovalRequest<'_>,
    ) -> impl Future<Output = pasu_core::ApprovalResponse> + Send {
        std::future::ready(
            pasu_core::ApprovalResponse::new(pasu_core::ResponseKind::Approved).by("operator-1"),
        )
    }
}

fn tool(name: &str) -> Event {
    Event {
        kind: EventKind::ToolCall {
            name: name.into(),
            input: r#"{"token":"synthetic-secret"}"#.into(),
        },
    }
}

fn decide<E: RuleEngine, A: Approver>(guard: &Guard<E, A>, event: &Event) -> Verdict {
    match pin!(guard.decide(event)).poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(verdict) => verdict,
        Poll::Pending => panic!("the decision must be ready"),
    }
}

fn observations(path: &std::path::Path) -> Vec<pasu_events::Event> {
    let mut journal = Journal::open(path, 10_000).unwrap();
    let page = journal.replay(256).unwrap();
    assert_eq!(page.missing, 0);
    page.records
        .into_iter()
        .map(|(_, record)| match record {
            Record::Observation(event) => *event,
            Record::Legacy(_) => panic!("unexpected legacy record"),
        })
        .collect()
}

#[test]
fn decisions_are_replayed_in_order_after_a_restart() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("journal.db");
    let sink = Arc::new(JournalSink::open(&path, 100, "pasu-test").unwrap());
    let guard = Guard::with_approver(Policy, Yes, "app").with_sink(sink.clone());

    assert_eq!(decide(&guard, &tool("read")), Verdict::Allow);
    assert!(matches!(decide(&guard, &tool("rm")), Verdict::Deny(_)));
    assert_eq!(decide(&guard, &tool("pay")), Verdict::Allow);
    let stats = sink.finish().unwrap();
    assert_eq!((stats.stored, stats.failed, stats.dropped), (4, 0, 0));
    assert!(sink.finish().is_none());

    use pasu_events::Verdict::{Allow, Ask, Deny};
    let stored = observations(&path);
    let verdicts: Vec<_> = stored.iter().map(|e| e.verdict).collect();
    assert_eq!(verdicts, [Some(Allow), Some(Deny), Some(Ask), Some(Allow)]);
    for event in &stored {
        assert_eq!(event.kind, Kind::Decision);
        assert_eq!(event.source, "pasu-test");
        assert!(event.occurred.ns > 1_700_000_000_000_000_000);
        assert!(!format!("{event:?}").contains("synthetic-secret"));
        assert!(!format!("{event:?}").contains("moves money"));
    }
    let targets: Vec<_> = stored.iter().map(|e| e.target.clone()).collect();
    let named = |name: &str| Some(Target::Tool(name.into()));
    assert_eq!(
        targets,
        [named("read"), named("rm"), named("pay"), named("pay")]
    );
    let line = serde_json::to_string(&AuditRecord::new(
        "app",
        &tool("rm"),
        &Verdict::Deny("policy".into()),
    ))
    .unwrap();
    assert_eq!(
        stored[1].evidence,
        format!("sha256:{:x}", Sha256::digest(line.as_bytes()))
    );
}

#[test]
fn a_second_run_adds_to_the_same_journal_without_colliding() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("journal.db");
    for _ in 0..2 {
        let sink = Arc::new(JournalSink::open(&path, 100, "pasu-test").unwrap());
        let guard = Guard::new(Policy, "app").with_sink(sink.clone());
        decide(&guard, &tool("read"));
        let stats = sink.finish().unwrap();
        assert_eq!((stats.stored, stats.duplicates, stats.failed), (1, 0, 0));
    }
    assert_eq!(observations(&path).len(), 2);
}

/// The writer is stopped by holding the database, so the queue overflows on
/// any disk, and started again by letting go.
#[test]
fn lost_records_never_change_a_verdict_and_are_reported_as_a_gap() {
    let started = std::time::Instant::now();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("journal.db");
    let sink = Arc::new(JournalSink::open(&path, 10_000, "pasu-test").unwrap());
    let guard = Guard::new(Policy, "app").with_sink(sink.clone());

    let holder = sqlite::open(&path).unwrap();
    holder.execute("BEGIN IMMEDIATE").unwrap();
    // More decisions than the queue holds while nothing can be written.
    let mut decisions = 0u64;
    for _ in 0..1_500 {
        assert!(matches!(decide(&guard, &tool("rm")), Verdict::Deny(_)));
        assert_eq!(decide(&guard, &tool("read")), Verdict::Allow);
        decisions += 2;
    }
    holder.execute("COMMIT").unwrap();
    drop(holder);

    // Decide until the queue takes a record again: the gap before that
    // record reports everything lost so far.
    let deadline = started + std::time::Duration::from_secs(30);
    loop {
        let before = sink.stats().unwrap().dropped;
        assert!(matches!(decide(&guard, &tool("rm")), Verdict::Deny(_)));
        decisions += 1;
        if sink.stats().unwrap().dropped == before {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "the queue never drained"
        );
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    let stats = sink.finish().unwrap();
    let lost = stats.failed + stats.dropped;
    assert!(
        stats.dropped > 0,
        "the queue was expected to overflow: {stats:?}"
    );

    let mut journal = Journal::open(&path, 10_000).unwrap();
    let (mut stored_decisions, mut reported, mut gaps) = (0u64, 0u64, 0u64);
    let mut last = None;
    loop {
        let page = journal.replay(256).unwrap();
        let Some((seq, _)) = page.records.last() else {
            break;
        };
        let seq = *seq;
        for (_, record) in page.records {
            let Record::Observation(event) = record else {
                panic!("unexpected legacy record")
            };
            if event.kind == Kind::Gap {
                assert_eq!(event.quality, Quality::Unknown);
                gaps += 1;
                reported += event
                    .evidence
                    .strip_prefix("lost:")
                    .unwrap()
                    .parse::<u64>()
                    .unwrap();
            } else {
                stored_decisions += 1;
            }
            last = Some(*event);
        }
        journal.ack(seq).unwrap();
    }
    // A gap mark is a stored row and not a decision. The totals keep them apart.
    assert_eq!(stats.gaps, gaps);
    assert_eq!(stats.stored, stored_decisions + gaps);
    assert_eq!(reported, lost, "every lost record is accounted for once");
    // Every decision was either stored or lost. Losses also count gap marks
    // that could not be written, so they are at least the missing decisions.
    let missing = decisions - stored_decisions;
    assert!(missing > 0 && missing <= lost, "{missing} of {lost}");
    let last = last.unwrap();
    assert_eq!(last.kind, Kind::Decision);
    assert_eq!(last.verdict, Some(pasu_events::Verdict::Deny));
    assert!(started.elapsed() < std::time::Duration::from_secs(60));
}

#[test]
fn an_egress_decision_names_the_endpoint_and_a_bad_subject_is_kept_without_one() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("journal.db");
    let sink = JournalSink::open(&path, 100, "pasu-test").unwrap();
    let egress = |host: &str| Event {
        kind: EventKind::Egress {
            host: host.into(),
            port: 443,
        },
    };
    let record = |layer: &str, event: &Event| AuditRecord::new(layer, event, &Verdict::Allow);
    sink.record(&record("egress", &egress("api.example.com")));
    sink.record(&record("egress", &egress("2001:db8::1")));
    sink.record(&record("app", &tool("bad\u{7}name")));
    sink.record(&record("app", &tool("read")).with_call(Some("call_9")));
    sink.record(&record("app", &tool("read")).with_call(Some("bad\u{7}id")));
    sink.record(&record("app", &tool("bad\nname")).with_call(Some("good_id")));
    sink.finish().unwrap();

    let stored = observations(&path);
    let endpoint = |host: &str| {
        Some(Target::Endpoint {
            host: host.into(),
            port: 443,
        })
    };
    assert_eq!(stored[0].target, endpoint("api.example.com"));
    assert_eq!(stored[1].target, endpoint("2001:db8::1"));
    assert_eq!(stored[2].target, None);
    assert_eq!(stored[2].kind, Kind::Decision);
    // A decision carries the reference the tool request has, so they join.
    assert_eq!(
        stored[3].cause,
        Some(pasu_events::Reference {
            source: pasu_events::TOOL_CALL.into(),
            id: "call_9".into()
        })
    );
    assert_eq!(stored[3].target, Some(Target::Tool("read".into())));
    // Each field stands on its own: a refused one does not take the other.
    assert_eq!(stored[4].cause, None);
    assert_eq!(stored[4].target, Some(Target::Tool("read".into())));
    assert_eq!(stored[5].target, None);
    assert_eq!(
        stored[5].cause.as_ref().map(|c| c.id.as_str()),
        Some("good_id")
    );
}

#[test]
fn an_unusable_path_fails_at_startup() {
    let dir = tempfile::tempdir().unwrap();
    assert!(JournalSink::open(dir.path(), 100, "pasu-test").is_err());
    assert!(JournalSink::open(dir.path().join("journal.db"), 0, "pasu-test").is_err());
}

/// Answers with a fixed response, as an approval server would.
struct Answers(pasu_core::ApprovalResponse);

impl Approver for Answers {
    fn approve(&self, _reason: &str) -> impl Future<Output = bool> + Send {
        std::future::ready(false)
    }

    fn respond(
        &self,
        _request: &pasu_core::ApprovalRequest<'_>,
    ) -> impl Future<Output = pasu_core::ApprovalResponse> + Send {
        std::future::ready(self.0.clone())
    }
}

fn journal_of(response: pasu_core::ApprovalResponse) -> Vec<pasu_events::Event> {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("journal.db");
    // Through a tee, as the binaries wire it: the context must survive it.
    let (sink, journal) = pasu_audit::add_journal(
        Some(Arc::new(pasu_audit::MemorySink::default())),
        &path,
        100,
        "pasu-test",
    )
    .unwrap();
    let guard = Guard::with_approver(Policy, Answers(response), "app").with_sink(sink);
    decide(&guard, &tool("read"));
    let _ = match pin!(guard.decide_call(&tool("pay"), Some("call_1")))
        .poll(&mut Context::from_waker(Waker::noop()))
    {
        Poll::Ready(verdict) => verdict,
        Poll::Pending => panic!("the decision must be ready"),
    };
    journal.finish().unwrap();
    observations(&path)
}

#[test]
fn an_approval_is_stored_as_version_three_with_its_key_and_approver() {
    use pasu_core::{ApprovalResponse, ResponseKind as Core};
    use pasu_events::{Refusal, ResponseKind, Verdict as Wire};

    let stored = journal_of(ApprovalResponse::new(Core::Approved).by("alice"));
    // A decision the rules made alone is the version 2 record it was.
    assert_eq!((stored[0].version, stored[0].approval.clone()), (2, None));
    let (ask, answer) = (&stored[1], &stored[2]);
    assert_eq!((ask.version, answer.version), (3, 3));
    let (asked, answered) = (
        ask.approval.clone().unwrap(),
        answer.approval.clone().unwrap(),
    );
    assert_eq!(asked.request_id, answered.request_id);
    assert_eq!((asked.response_kind, asked.actor_id), (None, None));
    assert_eq!(answer.verdict, Some(Wire::Allow));
    assert_eq!(answered.response_kind, Some(ResponseKind::Approved));
    assert_eq!(answered.actor_id.as_deref(), Some("alice"));
    // The provider's call reference is kept beside the request key.
    for event in [ask, answer] {
        assert_eq!(event.cause.as_ref().unwrap().id, "call_1");
        assert_ne!(event.approval.as_ref().unwrap().request_id, "call_1");
        assert!(event.validate().is_ok());
    }

    let stored = journal_of(ApprovalResponse::new(Core::Expired));
    let answered = stored[2].approval.clone().unwrap();
    assert_eq!(stored[2].verdict, Some(Wire::Deny));
    assert_eq!(answered.response_kind, Some(ResponseKind::Expired));
    assert_eq!((answered.actor_id, answered.refusal), (None, None));

    // Approved by nobody: the answer and why it did not count are both kept.
    let stored = journal_of(ApprovalResponse::new(Core::Approved));
    let answered = stored[2].approval.clone().unwrap();
    assert_eq!(stored[2].verdict, Some(Wire::Deny));
    assert_eq!(answered.response_kind, Some(ResponseKind::Approved));
    assert_eq!(answered.refusal, Some(Refusal::ActorUnidentified));
}

/// A name that cannot be an identifier never reaches the journal: the guard
/// has already taken it as nobody, so the stored answer is whole and says
/// what was decided.
#[test]
fn an_unusable_approver_name_is_stored_as_a_refused_approval() {
    use pasu_core::{ApprovalResponse, ResponseKind as Core};
    use pasu_events::{Refusal, ResponseKind, Verdict as Wire};
    for actor in ["", "  ", "line\nbreak", &"a".repeat(257)] {
        let stored = journal_of(ApprovalResponse::new(Core::Approved).by(actor));
        let (ask, answer) = (&stored[1], &stored[2]);
        assert_eq!(answer.verdict, Some(Wire::Deny), "{actor:?}");
        assert_eq!((answer.version, answer.quality), (3, Quality::Observed));
        let approval = answer.approval.clone().unwrap();
        assert_eq!(approval.response_kind, Some(ResponseKind::Approved));
        assert_eq!(approval.actor_id, None);
        assert_eq!(approval.refusal, Some(Refusal::ActorUnidentified));
        assert_eq!(
            approval.request_id,
            ask.approval.as_ref().unwrap().request_id
        );
        assert!(answer.validate().is_ok());
    }
    // The usable name beside them is stored as an identified approval.
    let stored = journal_of(ApprovalResponse::new(Core::Approved).by("operator"));
    assert_eq!(stored[2].verdict, Some(Wire::Allow));
    assert_eq!(
        stored[2].approval.as_ref().unwrap().actor_id.as_deref(),
        Some("operator")
    );
}

#[test]
fn the_four_field_line_is_unchanged_by_an_approval() {
    use pasu_core::{ApprovalResponse, ResponseKind as Core};
    let lines = Arc::new(pasu_audit::MemorySink::default());
    let guard = Guard::with_approver(
        Policy,
        Answers(ApprovalResponse::new(Core::Approved).by("alice")),
        "app",
    )
    .with_sink(lines.clone());
    decide(&guard, &tool("pay"));
    let written: Vec<_> = lines
        .records()
        .iter()
        .map(|record| serde_json::to_string(record).unwrap())
        .collect();
    assert_eq!(
        written,
        [
            r#"{"layer":"app","subject":"pay","verdict":"ask","reason":"moves money"}"#,
            r#"{"layer":"app","subject":"pay","verdict":"allow","reason":"approved by approver (HITL): moves money"}"#,
        ]
    );
}
