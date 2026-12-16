//! A downstream application embeds the guard through the public API only.

use std::future::Future;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::pin::pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};

use pasu_core::{
    ApprovalRequest, ApprovalResponse, Approver, AuditRecord, AuditSink, Event, EventKind, Guard,
    ResponseKind, RuleEngine, Verdict, VerdictKind,
};

struct Allowlist;

impl RuleEngine for Allowlist {
    fn evaluate(&self, event: &Event) -> Verdict {
        match &event.kind {
            EventKind::ToolCall { name, .. } if name == "read_file" => Verdict::Allow,
            EventKind::ToolCall { name, .. } if name == "send_mail" => {
                Verdict::Ask("outbound message".into())
            }
            EventKind::Egress { host, port: 443 } if host == "api.example.com" => Verdict::Allow,
            _ => Verdict::Deny("not on the allowlist".into()),
        }
    }
}

struct Answer(bool);

impl Approver for Answer {
    fn approve(&self, _reason: &str) -> impl Future<Output = bool> + Send {
        std::future::ready(self.0)
    }

    fn respond(
        &self,
        _request: &ApprovalRequest<'_>,
    ) -> impl Future<Output = ApprovalResponse> + Send {
        let kind = if self.0 {
            ResponseKind::Approved
        } else {
            ResponseKind::Denied
        };
        std::future::ready(ApprovalResponse::new(kind).by("operator-1"))
    }
}

/// Every write fails, as with a full disk. The sink counts what it lost.
#[derive(Default)]
struct FullDisk {
    lost: AtomicUsize,
}

impl AuditSink for FullDisk {
    fn record(&self, _record: &AuditRecord) {
        self.lost.fetch_add(1, Ordering::Relaxed);
    }
}

struct Panicking;

impl AuditSink for Panicking {
    fn record(&self, _record: &AuditRecord) {
        panic!("sink is broken");
    }
}

/// Stores the request, then breaks when the answer arrives.
struct PanicOnAnswer;

impl AuditSink for PanicOnAnswer {
    fn record(&self, record: &AuditRecord) {
        assert_eq!(record.verdict, VerdictKind::Ask, "sink is broken");
    }
}

struct NeverAnswers;

impl Approver for NeverAnswers {
    fn approve(&self, _reason: &str) -> impl Future<Output = bool> + Send {
        std::future::pending()
    }
}

#[derive(Default)]
struct Memory(Mutex<Vec<AuditRecord>>);

impl AuditSink for Memory {
    fn record(&self, record: &AuditRecord) {
        self.0.lock().unwrap().push(record.clone());
    }
}

impl Memory {
    fn rows(&self) -> Vec<(VerdictKind, Option<String>)> {
        let records = self.0.lock().unwrap();
        records
            .iter()
            .map(|r| (r.verdict, r.reason.clone()))
            .collect()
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

fn egress(host: &str, port: u16) -> Event {
    Event {
        kind: EventKind::Egress {
            host: host.into(),
            port,
        },
    }
}

/// These approvers answer immediately, so one poll completes the decision.
fn decide<E: RuleEngine, A: Approver>(guard: &Guard<E, A>, event: &Event) -> Verdict {
    match pin!(guard.decide(event)).poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(verdict) => verdict,
        Poll::Pending => panic!("the decision must be ready"),
    }
}

#[test]
fn a_custom_engine_allows_listed_actions_and_denies_the_rest() {
    let guard = Guard::new(Allowlist, "app");

    assert_eq!(decide(&guard, &tool("read_file")), Verdict::Allow);
    assert_eq!(
        decide(&guard, &egress("api.example.com", 443)),
        Verdict::Allow
    );
    for event in [tool("delete_all"), egress("api.example.com", 80)] {
        assert_eq!(
            decide(&guard, &event),
            Verdict::Deny("not on the allowlist".into())
        );
    }
}

#[test]
fn ask_is_denied_unless_a_human_approves() {
    let unattended = Guard::new(Allowlist, "app");
    let rejected = Guard::with_approver(Allowlist, Answer(false), "app");
    let approved = Guard::with_approver(Allowlist, Answer(true), "app");

    assert!(matches!(
        decide(&unattended, &tool("send_mail")),
        Verdict::Deny(_)
    ));
    assert!(matches!(
        decide(&rejected, &tool("send_mail")),
        Verdict::Deny(_)
    ));
    assert_eq!(decide(&approved, &tool("send_mail")), Verdict::Allow);
    assert!(matches!(
        decide(&approved, &tool("delete_all")),
        Verdict::Deny(_)
    ));
}

#[test]
fn a_failing_sink_does_not_change_the_verdict() {
    let sink = Arc::new(FullDisk::default());
    let guard = Guard::new(Allowlist, "app").with_sink(sink.clone());

    assert!(matches!(
        decide(&guard, &tool("delete_all")),
        Verdict::Deny(_)
    ));
    assert!(matches!(
        decide(&guard, &tool("send_mail")),
        Verdict::Deny(_)
    ));
    assert_eq!(decide(&guard, &tool("read_file")), Verdict::Allow);
    assert_eq!(sink.lost.load(Ordering::Relaxed), 4);
}

#[test]
fn a_panicking_sink_never_yields_a_verdict() {
    let guard = Guard::new(Allowlist, "app").with_sink(Arc::new(Panicking));

    for name in ["delete_all", "read_file"] {
        assert!(catch_unwind(AssertUnwindSafe(|| decide(&guard, &tool(name)))).is_err());
    }
}

#[test]
fn an_approval_that_cannot_be_recorded_never_yields_a_verdict() {
    let guard =
        Guard::with_approver(Allowlist, Answer(true), "app").with_sink(Arc::new(PanicOnAnswer));

    assert!(catch_unwind(AssertUnwindSafe(|| decide(&guard, &tool("send_mail")))).is_err());
}

#[test]
fn the_answer_to_an_ask_is_recorded_after_the_request() {
    let ask = (VerdictKind::Ask, Some("outbound message".to_string()));
    for (approved, kind, reason) in [
        (
            true,
            VerdictKind::Allow,
            "approved by approver (HITL): outbound message",
        ),
        (
            false,
            VerdictKind::Deny,
            "denied by approver (HITL): outbound message",
        ),
    ] {
        let sink = Arc::new(Memory::default());
        let guard =
            Guard::with_approver(Allowlist, Answer(approved), "app").with_sink(sink.clone());

        decide(&guard, &tool("send_mail"));

        assert_eq!(sink.rows(), [ask.clone(), (kind, Some(reason.into()))]);
    }
}

#[test]
fn a_verdict_without_an_ask_is_recorded_once() {
    let sink = Arc::new(Memory::default());
    let guard = Guard::with_approver(Allowlist, Answer(true), "app").with_sink(sink.clone());

    decide(&guard, &tool("read_file"));
    decide(&guard, &tool("delete_all"));

    assert_eq!(
        sink.rows(),
        [
            (VerdictKind::Allow, None),
            (VerdictKind::Deny, Some("not on the allowlist".into())),
        ]
    );
}

#[test]
fn a_cancelled_ask_keeps_the_request_without_an_answer() {
    let sink = Arc::new(Memory::default());
    let guard = Guard::with_approver(Allowlist, NeverAnswers, "app").with_sink(sink.clone());
    let event = tool("send_mail");

    {
        let mut waiting = pin!(guard.decide(&event));
        let poll = waiting
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()));
        assert!(poll.is_pending());
    }

    assert_eq!(
        sink.rows(),
        [(VerdictKind::Ask, Some("outbound message".into()))]
    );
}

#[test]
fn the_audit_record_excludes_tool_arguments() {
    let sink = Arc::new(Memory::default());
    let guard = Guard::with_approver(Allowlist, Answer(true), "app").with_sink(sink.clone());

    decide(&guard, &tool("send_mail"));

    let records = sink.0.lock().unwrap();
    assert_eq!(records.len(), 2);
    for record in records.iter() {
        assert_eq!(record.layer, "app");
        assert_eq!(record.subject, "send_mail");
        assert!(!format!("{record:?}").contains("synthetic-secret"));
    }
}

#[test]
fn a_call_identifier_labels_every_record_and_stays_out_of_the_json() {
    let sink = Arc::new(Memory::default());
    let guard = Guard::with_approver(Allowlist, Answer(true), "app").with_sink(sink.clone());
    let event = tool("send_mail");

    let labelled = match pin!(guard.decide_call(&event, Some("call_1")))
        .poll(&mut Context::from_waker(Waker::noop()))
    {
        Poll::Ready(verdict) => verdict,
        Poll::Pending => panic!("the decision must be ready"),
    };
    assert_eq!(
        labelled,
        decide(&guard, &event),
        "the identifier changes no verdict"
    );

    let records = sink.0.lock().unwrap();
    let calls: Vec<_> = records.iter().map(|r| r.call.as_deref()).collect();
    assert_eq!(calls, [Some("call_1"), Some("call_1"), None, None]);
}
