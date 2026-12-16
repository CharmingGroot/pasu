# pasu-integrity

Read [the workspace rules](../../AGENTS.md) and [the format](../../SPEC/integrity.md).
This package is internal: `publish = false`, outside the default members, no
features and no dependency on another pasu package.

It owns bytes in and findings out: links, the companion file's encoding and
their comparison. It opens no file, takes no lock and makes no random number.
Its caller does those. It never repairs: a companion file that does not parse,
or does not match, is reported as it is.

A change to what a link covers, or to any width or order in the companion
file, needs a new domain string and new vectors in
[`SPEC/vectors/run-jsonl-chain.json`](../../SPEC/vectors/run-jsonl-chain.json).
Run `cargo test --locked -p pasu-integrity` and
`python3 -B SPEC/test_integrity.py -v`.
