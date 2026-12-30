# pasu-correlation

Read [the workspace rules](../../AGENTS.md), [the event contract](../../SPEC/events.md)
and [the evidence levels](../../SPEC/observation.md#evidence-levels). Depend only
on pasu-events within the workspace. No storage, clock reads or process control.

An observed relation and an inferred one are different types. Time proximity
and a shared call identifier confirm nothing, and a chain of candidates stays a
candidate. Join a request for approval to its answer by the guard's request key
only, and keep the response, the approver and the verdict in separate fields.
Records of versions 1 to 3 keep the reading of `pasu-correlation/2`, alone or
beside a record of version 4. Read axes apart only for a named host collector,
and compare a scope only with a run that launcher and broker records tie to its
decision. A scope is inside only when every stated condition was compared.
Run `cargo test --locked -p pasu-correlation` and keep the
[controls](../../SPEC/controls/README.md) at zero misattributed calls with every
expected run membership confirmed.
