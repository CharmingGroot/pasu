# pasu-rules

A YAML rule engine for [`pasu-core`](https://crates.io/crates/pasu-core). Rules
are evaluated in order and the first match wins. An event that matches no rule
gets the default action, which is `deny` unless the policy says otherwise.
Requires Rust 1.86.

```rust
use pasu_core::{Event, EventKind, RuleEngine, Verdict};
use pasu_rules::RulesetEngine;

let engine = RulesetEngine::from_yaml(
    r#"
rules:
  - name: allow-model
    match: { host: api.example.com }
    action: allow
  - name: review-transfer
    match: { tool: transfer_funds }
    action: ask
    reason: Review the transfer before sending
default: deny
"#,
)?;

let transfer = Event {
    kind: EventKind::ToolCall {
        name: "transfer_funds".into(),
        input: "{}".into(),
    },
};
assert_eq!(
    engine.evaluate(&transfer),
    Verdict::Ask("Review the transfer before sending".into())
);
# Ok::<(), Box<dyn std::error::Error>>(())
```

## Policy

| Key | Meaning |
| --- | --- |
| `match.tool` | Exact tool name. Arguments are not evaluated. |
| `match.host` | Exact host, or `.example.com` for a domain and its subdomains. |
| `action` | `allow`, `deny` or `ask`. |
| `reason` | Text for the block message, the approval request and the audit record. |
| `default` | Action when no rule matches. `deny` if omitted. |

- `Ruleset::from_dir` loads the YAML files of one directory in name order.
  `Ruleset::layered` puts user rules ahead of project rules and keeps the
  stricter default.
- `Ruleset::egress_allowlist` extracts the addresses and exact domains a
  default-deny network filter can enforce. It lists the rules it had to skip.
- An `EventKind` this version does not support is denied, even under
  `default: allow`.
- Parse errors are returned as `yaml_serde::Error`.

[Falco](https://github.com/falcosecurity/falco) inspired the syntax. This crate
does not run Falco rules.

## License

Apache-2.0
