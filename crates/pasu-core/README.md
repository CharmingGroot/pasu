# pasu-core

Shared types and traits for guarding the actions of an AI agent. Supply a rule
engine, and `Guard` evaluates each action, records the decision and resolves
approval requests. Requires Rust 1.86. The only direct dependency is serde.

This crate contains no rule engine, network proxy or kernel code. It cannot
stop an action on its own. The caller must act on the returned verdict.

```rust
use pasu_core::{Event, EventKind, Guard, RuleEngine, Verdict};

struct Engine;

impl RuleEngine for Engine {
    fn evaluate(&self, event: &Event) -> Verdict {
        match &event.kind {
            EventKind::ToolCall { name, .. } if name == "read_file" => Verdict::Allow,
            EventKind::ToolCall { name, .. } if name == "send_mail" => {
                Verdict::Ask("outbound message".into())
            }
            _ => Verdict::Deny("not on the allowlist".into()),
        }
    }
}

async fn may_run(tool: &str, arguments: &str) -> bool {
    let guard = Guard::new(Engine, "my-agent");
    let event = Event {
        kind: EventKind::ToolCall {
            name: tool.into(),
            input: arguments.into(),
        },
    };
    matches!(guard.decide(&event).await, Verdict::Allow)
}
```

## Contracts

| Trait | Implement it to | Requirement |
| --- | --- | --- |
| `RuleEngine` | Judge one event | Return `Deny` when the engine cannot decide, including for an unknown `EventKind`. |
| `Approver` | Resolve `Ask` with a human | Return `false` on a timeout, closed channel or error. |
| `AuditSink` | Store decisions | Never block. Handle write failures inside the sink. |
| `Inspector` | Find sensitive text | Return spans and rule names, never the matched value. |
| `Layer` | Expose a guard that can be switched off | A disabled layer allows everything. |

- `Guard::decide` returns `Allow` or `Deny`. Without an approver, `Ask` becomes
  `Deny`.
- A sink cannot change the verdict. `record` returns nothing, so a sink must
  report its own write failures.
- An `Ask` produces two audit records: `ask` before the approver is consulted,
  then `allow` or `deny` with the answer. An `ask` without an answer was
  cancelled or interrupted. Exclude `ask` when counting final verdicts.
- The audit subject is the tool name or `host:port`. Tool arguments are excluded.
- An `Ask` gets a request key before anything is recorded. The approver
  receives it through `Approver::respond` and answers with how the request
  ended and, where it verified one, who answered. Only an approval that
  names a verified approver allows. An approver written against `approve`
  alone names nobody, so its `true` is denied until it implements `respond`;
  `require_identified_approver(false)` accepts it meanwhile and records it
  as an approval by nobody. A name that is blank, longer than 256 bytes or
  holds a control character is taken as no name. The guard checks the
  string only: verifying the credential is the approver's job. The key and the answer reach a sink through
  `AuditSink::record_with` and are never part of the serialized record.
- `decide_call` labels the records with the provider's tool call identifier.
  The label is not serialized and never changes a verdict.
- `set_enabled(false)` allows every action without evaluation or an audit record.
- `EventKind` is non-exhaustive. Give every `match` a wildcard arm that denies.
- The `redact` module replaces findings with a fixed placeholder such as
  `[REDACTED:card]`. Every rule is blocked unless the policy selects redaction.

## License

Apache-2.0
