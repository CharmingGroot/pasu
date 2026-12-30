# pasu-cli

Apply the [workspace rules](../../AGENTS.md) and [SPEC](../../SPEC/README.md) first.

## Guarded command lifecycle

Keep the launched command in its dedicated cgroup and attach the guard before starting it. Preserve child exit status, failure cleanup and the separation of diagnostics from structured records.

## Verification

On isolated Linux run `cargo test -p pasu-cli --bins` and the privileged run_e2e suite. Check invalid policy, launch failure and child cleanup.

## Run records

Write the start record before the command exists and the end record only for an empty cgroup. Never close a run that left a process behind.

Records go through `chain`: the row first and synced, then its entry in the
companion file, under a lock held for one row. Refuse a pair that does not
verify before the command starts and stop writing to one that stops matching
during a run. Never repair either file. See
[the chain](../../SPEC/integrity.md). Check `--events` with two concurrent runs in the privileged E2E.

## pasu-daemon

`src/bin/pasu-daemon.rs` guards a cgroup that already exists. It writes no run
records and shares no module with `pasu`. Accept one policy source at a time.
Preserve user overrides and use the shared policy conversion. Reject
unsupported defaults before guard startup. Keep configuration loading separate
from kernel enforcement.

Cover files and layered directories, conflicting sources and invalid defaults.
Run the guard E2E for changes to the launch configuration.
