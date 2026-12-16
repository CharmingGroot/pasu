//! Code written before the approval contract: what it decides and records.

use std::sync::Arc;

use approval_compat_check::legacy::{Lines, Scripted};
use pasu_core::{Event, EventKind, Guard, RuleEngine, Verdict};

struct Policy;

impl RuleEngine for Policy {
    fn evaluate(&self, event: &Event) -> Verdict {
        match &event.kind {
            EventKind::ToolCall { name, .. } if name == "read" => Verdict::Allow,
            EventKind::ToolCall { name, .. } if name == "rm" => Verdict::Deny("policy".into()),
            _ => Verdict::Ask("moves money".into()),
        }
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

async fn lines(guard: Guard<Policy, Scripted>, sink: &Lines) -> (Vec<Verdict>, Vec<String>) {
    let mut verdicts = Vec::new();
    for name in ["read", "rm", "pay"] {
        verdicts.push(guard.decide(&tool(name)).await);
    }
    (verdicts, sink.0.lock().unwrap().clone())
}

const AUTOMATIC: [&str; 2] = [
    r#"{"layer":"app","subject":"read","verdict":"allow","reason":null}"#,
    r#"{"layer":"app","subject":"rm","verdict":"deny","reason":"policy"}"#,
];
const ASK: &str = r#"{"layer":"app","subject":"pay","verdict":"ask","reason":"moves money"}"#;

/// The behaviour change: a yes that names nobody no longer allows. Nothing
/// else about the old code's results moves.
#[tokio::test]
async fn an_approver_without_identity_is_denied_and_everything_else_is_as_before() {
    let sink = Arc::new(Lines::default());
    let guard = Guard::with_approver(Policy, Scripted(true), "app").with_sink(sink.clone());
    let (verdicts, written) = lines(guard, &sink).await;
    assert_eq!(verdicts[0], Verdict::Allow);
    assert_eq!(verdicts[1], Verdict::Deny("policy".into()));
    assert_eq!(
        verdicts[2],
        Verdict::Deny("approval not accepted, approver not identified (HITL): moves money".into())
    );
    assert_eq!(written[..2], AUTOMATIC);
    assert_eq!(written[2], ASK);
    // Still two lines for an ask, with the same four fields.
    assert_eq!(written.len(), 4);
    assert_eq!(
        written[3],
        r#"{"layer":"app","subject":"pay","verdict":"deny","reason":"approval not accepted, approver not identified (HITL): moves money"}"#
    );
}

/// Opting out gives the lines version 0.3 wrote, byte for byte.
#[tokio::test]
async fn opting_out_restores_the_earlier_verdicts_and_lines() {
    for (answer, last) in [
        (
            true,
            r#"{"layer":"app","subject":"pay","verdict":"allow","reason":"approved by approver (HITL): moves money"}"#,
        ),
        (
            false,
            r#"{"layer":"app","subject":"pay","verdict":"deny","reason":"denied by approver (HITL): moves money"}"#,
        ),
    ] {
        let sink = Arc::new(Lines::default());
        let guard = Guard::with_approver(Policy, Scripted(answer), "app")
            .with_sink(sink.clone())
            .require_identified_approver(false);
        let (verdicts, written) = lines(guard, &sink).await;
        assert_eq!(matches!(verdicts[2], Verdict::Allow), answer);
        assert_eq!(written, [AUTOMATIC[0], AUTOMATIC[1], ASK, last]);
        assert!(!written.concat().contains("synthetic-secret"));
    }
}

/// A refusal from the old approver is not presented as a person's decision
/// in what a newer sink learns, although the line keeps its wording.
#[tokio::test]
async fn an_old_refusal_is_unclassified() {
    use pasu_core::{AuditContext, AuditRecord, AuditSink, ResponseKind};
    #[derive(Default)]
    struct Kinds(std::sync::Mutex<Vec<Option<ResponseKind>>>);
    impl AuditSink for Kinds {
        fn record(&self, _record: &AuditRecord) {}
        fn record_with(&self, _record: &AuditRecord, context: &AuditContext) {
            let kind = context.approval.as_ref().and_then(|a| a.response);
            self.0.lock().unwrap().push(kind);
        }
    }
    let sink = Arc::new(Kinds::default());
    let guard = Guard::with_approver(Policy, Scripted(false), "app").with_sink(sink.clone());
    let _ = guard.decide(&tool("pay")).await;
    assert_eq!(
        *sink.0.lock().unwrap(),
        [None, Some(ResponseKind::Unclassified)]
    );
}
