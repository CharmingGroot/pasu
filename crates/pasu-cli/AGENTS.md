# pasu-cli

Apply the [workspace rules](../../AGENTS.md) and [SPEC](../../SPEC/README.md) first.

## Guarded command lifecycle

Keep the launched command in its dedicated cgroup and attach the guard before starting it. Preserve child exit status, failure cleanup and the separation of diagnostics from structured records.

## Verification

On isolated Linux run `cargo test -p pasu-cli --bin pasu` and the privileged run_e2e suite. Check invalid policy, launch failure and child cleanup.
