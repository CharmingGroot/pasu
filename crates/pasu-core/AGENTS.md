# pasu-core

Apply the [workspace rules](../../AGENTS.md) and [SPEC](../../SPEC/README.md) first.

## Guard contracts

Keep verdict composition deterministic. A missing approver must deny an Ask. Preserve the four-field audit format and keep raw tool input out of the subject.

## Verification

Run `cargo test -p pasu-core` for escalation, approval fallback and serialized decision semantics. Check the audit and proxy consumers after contract changes.
