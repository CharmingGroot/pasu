# pasu-events

Read [the workspace rules](../../AGENTS.md) and [the contract](../../SPEC/events.md).
Keep this package independent of the guard and storage. Validate wire data before
use. Untrusted input cannot assert host identity. Preserve the legacy replay
fixture, overlap, incomplete lifetime and conflicting identity tests.

Version 4 records are refused whole when a reference, a run, a view or a pair
of axes is not whole: never repair one, and never read a part of a refused
line. What a valid record may leave out stays absent for the reader to report.

Run `cargo test --locked -p pasu-events --all-targets` and the SPEC suite.
