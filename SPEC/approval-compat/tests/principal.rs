//! An approver outside this repository that answers with a structure. What a
//! guard accepts as the name of who answered, and what is written for it.

use std::future::Future;
use std::sync::Arc;

use approval_compat_check::legacy::Lines;
use pasu_core::{
    ApprovalRequest, ApprovalResponse, Approver, Event, EventKind, Guard, ResponseKind, RuleEngine,
    Verdict,
};

struct AskEverything;

impl RuleEngine for AskEverything {
    fn evaluate(&self, _event: &Event) -> Verdict {
        Verdict::Ask("moves money".into())
    }
}

/// Approves and reports whatever name it was built with.
struct Named(&'static str);

impl Approver for Named {
    fn approve(&self, _reason: &str) -> impl Future<Output = bool> + Send {
        std::future::ready(false)
    }

    fn respond(
        &self,
        _request: &ApprovalRequest<'_>,
    ) -> impl Future<Output = ApprovalResponse> + Send {
        std::future::ready(ApprovalResponse::new(ResponseKind::Approved).by(self.0))
    }
}

fn pay() -> Event {
    Event {
        kind: EventKind::ToolCall {
            name: "pay".into(),
            input: "{}".into(),
        },
    }
}

const REFUSED: &str = "approval not accepted, approver not identified (HITL): moves money";

#[tokio::test]
async fn a_name_that_is_no_identifier_approves_nothing() {
    for name in ["", " ", "\t\n", "a\u{0}b"] {
        let sink = Arc::new(Lines::default());
        let guard = Guard::with_approver(AskEverything, Named(name), "app").with_sink(sink.clone());
        assert_eq!(
            guard.decide(&pay()).await,
            Verdict::Deny(REFUSED.into()),
            "{name:?}"
        );
        // The line a JSONL sink writes agrees with the verdict.
        let lines = sink.0.lock().unwrap();
        assert_eq!(lines.len(), 2);
        assert!(lines[1].contains(r#""verdict":"deny""#) && lines[1].contains(REFUSED));
    }
}

#[tokio::test]
async fn a_usable_name_approves_and_the_rules_alone_are_unchanged() {
    let guard = Guard::with_approver(AskEverything, Named("operator-1"), "app");
    assert_eq!(guard.decide(&pay()).await, Verdict::Allow);

    struct AllowAll;
    impl RuleEngine for AllowAll {
        fn evaluate(&self, _event: &Event) -> Verdict {
            Verdict::Allow
        }
    }
    // No approver is consulted for a verdict the rules reach on their own.
    let guard = Guard::with_approver(AllowAll, Named(""), "app");
    assert_eq!(guard.decide(&pay()).await, Verdict::Allow);
}
