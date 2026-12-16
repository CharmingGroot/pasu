# pasu-journal

Read [the workspace rules](../../AGENTS.md) and [storage limits](../../SPEC/journal.md).
Depend only on pasu-events within the workspace. Keep I/O off the guard path.
Exercise restart, eviction, replay, conflicts, write failures and unknown schema
with `cargo test --locked -p pasu-journal`. Preserve existing databases.
