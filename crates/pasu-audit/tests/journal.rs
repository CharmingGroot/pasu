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

#[test]
fn lost_records_never_change_a_verdict_and_are_reported_as_a_gap() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("journal.db");
    let sink = Arc::new(JournalSink::open(&path, 10_000, "pasu-test").unwrap());
    let guard = Guard::new(Policy, "app").with_sink(sink.clone());

    // Far more decisions than the queue holds, faster than a disk commits.
    let total = 5_000;
    for _ in 0..total {
        assert!(matches!(decide(&guard, &tool("rm")), Verdict::Deny(_)));
        assert_eq!(decide(&guard, &tool("read")), Verdict::Allow);
    }
    let settled = loop {
        let stats = sink.stats().unwrap();
        if stats.stored + stats.failed + stats.dropped >= 2 * total {
            break stats;
        }
        std::thread::sleep(std::time::Duration::from_millis(5));
    };
    let lost = settled.failed + settled.dropped;
    assert!(lost > 0, "the queue was expected to overflow: {settled:?}");

    assert!(matches!(decide(&guard, &tool("rm")), Verdict::Deny(_)));
    sink.finish().unwrap();

    let mut journal = Journal::open(&path, 10_000).unwrap();
    let mut gaps = Vec::new();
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
                gaps.push(*event.clone());
            }
            last = Some(*event);
        }
        journal.ack(seq).unwrap();
    }
    let reported: u64 = gaps
        .iter()
        .map(|gap| {
            assert_eq!(gap.quality, Quality::Unknown);
            gap.evidence
                .strip_prefix("lost:")
                .unwrap()
                .parse::<u64>()
                .unwrap()
        })
        .sum();
    assert_eq!(reported, lost, "every lost record is accounted for once");
    let last = last.unwrap();
    assert_eq!(last.kind, Kind::Decision);
    assert_eq!(last.verdict, Some(pasu_events::Verdict::Deny));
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
