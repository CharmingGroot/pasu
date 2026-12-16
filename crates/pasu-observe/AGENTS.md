# pasu-observe

Read [the workspace rules](../../AGENTS.md), [the event contract](../../SPEC/events.md)
and [the observation design](../../SPEC/observation.md). Depend only on
pasu-events within the workspace. Keep kernel, file and network access in the
host that feeds this crate.

A record that cannot be bound to exactly one cgroup lifetime carries no scope.
Never guess a run. Run `cargo test --locked -p pasu-observe` and keep the
two-run answer sheet at zero wrong assignments.
