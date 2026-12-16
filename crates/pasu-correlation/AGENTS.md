# pasu-correlation

Read [the workspace rules](../../AGENTS.md), [the event contract](../../SPEC/events.md)
and [the evidence levels](../../SPEC/observation.md#evidence-levels). Depend only
on pasu-events within the workspace. No storage, clock reads or process control.

An observed relation and an inferred one are different types. Time proximity
and a shared call identifier confirm nothing, and a chain of candidates stays a
candidate. Run `cargo test --locked -p pasu-correlation` and keep the
[controls](../../SPEC/controls/README.md) at zero misattributed calls with every
expected run membership confirmed.
