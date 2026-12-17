//! Approval requests: the key, how a request ended, and who answered.

use std::future::Future;
use std::pin::pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};

use pasu_core::{
    ApprovalRequest, ApprovalResponse, Approver, AuditContext, AuditRecord, AuditSink, Event,
    EventKind, Guard, Refusal, ResponseKind, RuleEngine, Verdict, VerdictKind,
};

struct AskEverything;

impl RuleEngine for AskEverything {
    fn evaluate(&self, event: &Event) -> Verdict {
        match &event.kind {
            EventKind::ToolCall { name, .. } if name == "read" => Verdict::Allow,
            _ => Verdict::Ask("moves money".into()),
        }
    }
}

fn tool(name: &str) -> Event {
    Event {
        kind: EventKind::ToolCall {
            name: name.into(),
            input: "{}".into(),
        },
    }
}

fn now<F: Future>(future: F) -> F::Output {
    match pin!(future).poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(output) => output,
        Poll::Pending => panic!("the decision must be ready"),
    }
}

/// An approver as an embedder wrote it before `respond` existed. It must
/// keep compiling, unchanged.
struct Old(bool);

impl Approver for Old {
    fn approve(&self, _reason: &str) -> impl Future<Output = bool> + Send {
        std::future::ready(self.0)
    }
}

/// The key, reason, subject and call identifier of one request.
type Seen = (String, String, String, Option<String>);

/// An approver that answers with a kind and, sometimes, a verified actor.
struct Structured {
    answer: ApprovalResponse,
    seen: Mutex<Vec<Seen>>,
}

impl Structured {
    fn new(answer: ApprovalResponse) -> Self {
        Self {
            answer,
            seen: Mutex::default(),
        }
    }
}

impl Approver for Structured {
    fn approve(&self, _reason: &str) -> impl Future<Output = bool> + Send {
        // Never reached through the guard: `respond` is overridden.
        std::future::ready(true)
    }

    fn respond(
        &self,
        request: &ApprovalRequest<'_>,
    ) -> impl Future<Output = ApprovalResponse> + Send {
        self.seen.lock().unwrap().push((
            request.id.to_string(),
            request.reason.to_string(),
            request.subject.to_string(),
            request.call.map(str::to_string),
        ));
        std::future::ready(self.answer.clone())
    }
}

/// A sink written before the context existed: it implements `record` only.
#[derive(Default)]
struct OldSink(Mutex<Vec<AuditRecord>>);

impl AuditSink for OldSink {
    fn record(&self, record: &AuditRecord) {
        self.0.lock().unwrap().push(record.clone());
    }
}

/// A sink that takes the context.
#[derive(Default)]
struct NewSink(Mutex<Vec<(AuditRecord, AuditContext)>>);

impl AuditSink for NewSink {
    fn record(&self, _record: &AuditRecord) {
        panic!("the guard calls record_with only");
    }

    fn record_with(&self, record: &AuditRecord, context: &AuditContext) {
        self.0
            .lock()
            .unwrap()
            .push((record.clone(), context.clone()));
    }
}

#[test]
fn an_approver_and_a_sink_written_before_this_contract_behave_as_before_once_opted_out() {
    for (answer, expected) in [
        (true, Verdict::Allow),
        (false, VerdictKind::Deny.into_verdict()),
    ] {
        let sink = Arc::new(OldSink::default());
        let guard = Guard::with_approver(AskEverything, Old(answer), "app")
            .with_sink(sink.clone())
            .require_identified_approver(false);
        let verdict = now(guard.decide(&tool("pay")));
        assert_eq!(
            matches!(verdict, Verdict::Allow),
            matches!(expected, Verdict::Allow)
        );
        let records = sink.0.lock().unwrap();
        // Two records for an ask, as before: no extra delivery.
        assert_eq!(records.len(), 2);
        assert_eq!(records[0].verdict, VerdictKind::Ask);
        let reason = records[1].reason.as_deref().unwrap();
        if answer {
            assert_eq!(reason, "approved by approver (HITL): moves money");
        } else {
            assert_eq!(reason, "denied by approver (HITL): moves money");
        }
        // The four audit fields are what they were.
        assert_eq!(
            (records[0].layer.as_str(), records[0].subject.as_str()),
            ("app", "pay")
        );
        assert_eq!(records[0].reason.as_deref(), Some("moves money"));
    }
}

trait IntoVerdict {
    fn into_verdict(self) -> Verdict;
}

impl IntoVerdict for VerdictKind {
    fn into_verdict(self) -> Verdict {
        match self {
            VerdictKind::Allow => Verdict::Allow,
            _ => Verdict::Deny(String::new()),
        }
    }
}

#[test]
fn the_ask_and_its_answer_carry_one_key_and_the_approver_sees_the_request() {
    let sink = Arc::new(NewSink::default());
    let approver = Structured::new(ApprovalResponse::new(ResponseKind::Approved).by("alice-7"));
    let guard = Guard::with_approver(AskEverything, approver, "app").with_sink(sink.clone());
    assert_eq!(
        now(guard.decide_call(&tool("pay"), Some("call_1"))),
        Verdict::Allow
    );
    assert_eq!(now(guard.decide(&tool("pay"))), Verdict::Allow);
    assert_eq!(now(guard.decide(&tool("read"))), Verdict::Allow);

    let records = sink.0.lock().unwrap();
    assert_eq!(records.len(), 5);
    let key = |index: usize| {
        records[index]
            .1
            .approval
            .as_ref()
            .unwrap()
            .request_id
            .clone()
    };
    assert_eq!(key(0), key(1), "ask and answer");
    assert_eq!(key(2), key(3));
    assert_ne!(key(0), key(2), "two requests for one tool");
    // The rule engine's own decision belongs to no approval.
    assert_eq!(records[4].1, AuditContext::default());

    let ask = records[0].1.approval.as_ref().unwrap();
    assert_eq!((ask.response, &ask.actor, ask.refusal), (None, &None, None));
    let answer = records[1].1.approval.as_ref().unwrap();
    assert_eq!(answer.response, Some(ResponseKind::Approved));
    assert_eq!(answer.actor.as_deref(), Some("alice-7"));
    assert_eq!(records[1].0.verdict, VerdictKind::Allow);
}

#[test]
fn the_approver_is_given_the_key_the_guard_recorded() {
    let sink = Arc::new(NewSink::default());
    let approver = Arc::new(Structured::new(ApprovalResponse::new(ResponseKind::Denied)));
    struct Shared(Arc<Structured>);
    impl Approver for Shared {
        fn approve(&self, reason: &str) -> impl Future<Output = bool> + Send {
            self.0.approve(reason)
        }
        fn respond(
            &self,
            request: &ApprovalRequest<'_>,
        ) -> impl Future<Output = ApprovalResponse> + Send {
            self.0.respond(request)
        }
    }
    let guard = Guard::with_approver(AskEverything, Shared(approver.clone()), "app")
        .with_sink(sink.clone());
    assert!(matches!(
        now(guard.decide_call(&tool("pay"), Some("call_9"))),
        Verdict::Deny(_)
    ));
    let seen = approver.seen.lock().unwrap();
    let records = sink.0.lock().unwrap();
    let recorded = &records[0].1.approval.as_ref().unwrap().request_id;
    assert_eq!(
        seen[0],
        (
            recorded.clone(),
            "moves money".to_string(),
            "pay".to_string(),
            Some("call_9".to_string())
        )
    );
    // The key is none of the other identifiers.
    assert_ne!(recorded, "call_9");
}

#[test]
fn only_an_approval_allows_and_every_other_ending_denies() {
    let endings = [
        (
            ResponseKind::Denied,
            "denied by approver (HITL): moves money",
        ),
        (
            ResponseKind::Expired,
            "approval expired (HITL): moves money",
        ),
        (
            ResponseKind::Cancelled,
            "approval cancelled (HITL): moves money",
        ),
        (
            ResponseKind::Disconnected,
            "approver disconnected (HITL): moves money",
        ),
        (ResponseKind::Error, "approval failed (HITL): moves money"),
        (
            ResponseKind::Unclassified,
            "denied by approver (HITL): moves money",
        ),
    ];
    for (kind, reason) in endings {
        // An actor on a refusal changes nothing.
        for answer in [
            ApprovalResponse::new(kind),
            ApprovalResponse::new(kind).by("alice-7"),
        ] {
            let sink = Arc::new(NewSink::default());
            let guard = Guard::with_approver(AskEverything, Structured::new(answer), "app")
                .with_sink(sink.clone());
            assert_eq!(
                now(guard.decide(&tool("pay"))),
                Verdict::Deny(reason.into()),
                "{kind:?}"
            );
            let records = sink.0.lock().unwrap();
            let approval = records[1].1.approval.as_ref().unwrap();
            assert_eq!(approval.response, Some(kind));
            assert_eq!(approval.refusal, None);
        }
    }
}

#[test]
fn an_approval_by_nobody_is_refused_unless_the_guard_opts_out() {
    let unidentified: [Box<dyn Fn() -> Verdict>; 2] = [
        // An approver written against `approve` alone says yes.
        Box::new(|| {
            let guard = Guard::with_approver(AskEverything, Old(true), "app");
            now(guard.decide(&tool("pay")))
        }),
        // A structured approver approves and names nobody.
        Box::new(|| {
            let approver = Structured::new(ApprovalResponse::new(ResponseKind::Approved));
            let guard = Guard::with_approver(AskEverything, approver, "app");
            now(guard.decide(&tool("pay")))
        }),
    ];
    for decide in unidentified {
        assert_eq!(
            decide(),
            Verdict::Deny(
                "approval not accepted, approver not identified (HITL): moves money".into()
            )
        );
    }

    let sink = Arc::new(NewSink::default());
    let guard = Guard::with_approver(AskEverything, Old(true), "app").with_sink(sink.clone());
    let _ = now(guard.decide(&tool("pay")));
    let records = sink.0.lock().unwrap();
    let approval = records[1].1.approval.as_ref().unwrap();
    // What was answered and why it did not count are kept apart.
    assert_eq!(approval.response, Some(ResponseKind::Approved));
    assert_eq!(approval.refusal, Some(Refusal::ActorUnidentified));
    assert_eq!(records[1].0.verdict, VerdictKind::Deny);
    drop(records);

    // The requirement touches approvals only: what the rules allow or deny
    // on their own is decided as before.
    assert_eq!(now(guard.decide(&tool("read"))), Verdict::Allow);
}

#[test]
fn keys_differ_between_guards() {
    let key = || {
        let sink = Arc::new(NewSink::default());
        let guard = Guard::with_approver(AskEverything, Old(false), "app").with_sink(sink.clone());
        let _ = now(guard.decide(&tool("pay")));
        let records = sink.0.lock().unwrap();
        records[0].1.approval.as_ref().unwrap().request_id.clone()
    };
    let (first, second) = (key(), key());
    assert_ne!(first, second);
    assert!(first.len() <= 256 && !first.contains(char::is_whitespace));
}

/// What a guard accepts as the name of an approver: the same rule the event
/// contract applies to an identifier.
fn unusable_actors() -> Vec<String> {
    vec![
        String::new(),
        "   ".into(),
        "\t".into(),
        "line\nbreak".into(),
        "nul\0".into(),
        "a".repeat(257),
    ]
}

#[test]
fn an_approval_that_names_an_unusable_approver_is_an_approval_by_nobody() {
    for actor in unusable_actors() {
        let sink = Arc::new(NewSink::default());
        let approver = Structured::new(ApprovalResponse::new(ResponseKind::Approved).by(&actor));
        let guard = Guard::with_approver(AskEverything, approver, "app").with_sink(sink.clone());
        assert_eq!(
            now(guard.decide(&tool("pay"))),
            Verdict::Deny(
                "approval not accepted, approver not identified (HITL): moves money".into()
            ),
            "{actor:?}"
        );
        let records = sink.0.lock().unwrap();
        let approval = records[1].1.approval.as_ref().unwrap();
        // The record agrees with the verdict: approved, by nobody, refused.
        assert_eq!(records[1].0.verdict, VerdictKind::Deny);
        assert_eq!(approval.response, Some(ResponseKind::Approved));
        assert_eq!(approval.actor, None, "{actor:?}");
        assert_eq!(approval.refusal, Some(Refusal::ActorUnidentified));
    }
}

#[test]
fn the_longest_usable_name_and_an_ordinary_one_still_approve() {
    for actor in [
        "a".repeat(256),
        "operator-1".to_string(),
        "운영자 1".to_string(),
    ] {
        let sink = Arc::new(NewSink::default());
        let approver = Structured::new(ApprovalResponse::new(ResponseKind::Approved).by(&actor));
        let guard = Guard::with_approver(AskEverything, approver, "app").with_sink(sink.clone());
        assert_eq!(now(guard.decide(&tool("pay"))), Verdict::Allow, "{actor:?}");
        let records = sink.0.lock().unwrap();
        let approval = records[1].1.approval.as_ref().unwrap();
        assert_eq!(approval.actor.as_deref(), Some(actor.as_str()));
        assert_eq!(approval.refusal, None);
    }
}

#[test]
fn an_unusable_name_is_never_recorded_whatever_the_answer_or_the_setting() {
    for actor in unusable_actors() {
        // A refusal keeps its kind and loses the name.
        let sink = Arc::new(NewSink::default());
        let approver = Structured::new(ApprovalResponse::new(ResponseKind::Denied).by(&actor));
        let guard = Guard::with_approver(AskEverything, approver, "app").with_sink(sink.clone());
        assert_eq!(
            now(guard.decide(&tool("pay"))),
            Verdict::Deny("denied by approver (HITL): moves money".into())
        );
        let approval = sink.0.lock().unwrap()[1].1.approval.clone().unwrap();
        assert_eq!((approval.actor, approval.refusal), (None, None));

        // Opted out, the approval is accepted as one by nobody. It is not
        // recorded as an identified one.
        let sink = Arc::new(NewSink::default());
        let approver = Structured::new(ApprovalResponse::new(ResponseKind::Approved).by(&actor));
        let guard = Guard::with_approver(AskEverything, approver, "app")
            .with_sink(sink.clone())
            .require_identified_approver(false);
        assert_eq!(now(guard.decide(&tool("pay"))), Verdict::Allow);
        let approval = sink.0.lock().unwrap()[1].1.approval.clone().unwrap();
        assert_eq!((approval.actor, approval.refusal), (None, None));
    }
}
