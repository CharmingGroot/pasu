# pasu-inspect-pii-kr

Apply the [workspace rules](../../AGENTS.md) and [SPEC](../../SPEC/README.md) first.

## Scanner adapter

Map every match to an Inspector finding with the correct rule and byte range. Keep scanner logic in the standalone package and policy decisions in the host. Never copy the matched value into metadata.

## Verification

Run `cargo test -p pasu-inspect-pii-kr`. Cover multibyte input, repeated matches, ordinary text and proxy integration with only `pii-kr` enabled.
