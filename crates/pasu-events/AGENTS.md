# pasu-events

Read [the workspace rules](../../AGENTS.md) and [the contract](../../SPEC/events.md).
Keep this package independent of the guard and storage. Validate wire data before
use. Untrusted input cannot assert host identity. Preserve the legacy replay
fixture, overlap, incomplete lifetime and conflicting identity tests.

Run `cargo test --locked -p pasu-events --all-targets` and the SPEC suite.
