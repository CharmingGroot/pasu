# pasu-inspect-presidio

Apply the [workspace rules](../../AGENTS.md) and [SPEC](../../SPEC/README.md) first.

## Recognizer import

Keep the [supported YAML subset](README.md) explicit. Preserve literal deny-list entries and report unsupported patterns and low scores. Lossy import requires explicit selection and diagnostics.

## Verification

Run `cargo test -p pasu-inspect-presidio`. Pair accepted fixtures with malformed, mixed-validity and unsupported recognizers. Verify proxy integration with only `presidio` enabled.
