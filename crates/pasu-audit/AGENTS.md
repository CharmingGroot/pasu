# pasu-audit

Apply the [workspace rules](../../AGENTS.md) and [SPEC](../../SPEC/README.md) first.

## Decision export

Keep JSONL compatible. Make new exports optional and isolate delivery failures from the guard. Bound remote queues and keep tool arguments and matched values out of records. Read the [sink recipe](../../.github/skills/add-audit-sink.md) for new backends.

## Verification

Run `cargo test -p pasu-audit` with and without `--features otel`. Test a failing writer and confirm a denial survives delivery failure.
