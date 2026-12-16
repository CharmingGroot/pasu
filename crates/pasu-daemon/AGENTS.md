# pasu-daemon

Apply the [workspace rules](../../AGENTS.md) and [SPEC](../../SPEC/README.md) first.

## Policy loading and guard startup

Accept one policy source at a time. Preserve user overrides and use the shared policy conversion. Reject unsupported defaults before guard startup. Keep configuration loading separate from kernel enforcement.

## Verification

On isolated Linux run `cargo test -p pasu-daemon`. Cover files and layered directories, conflicting sources and invalid defaults. Run the guard E2E for changes to the launch configuration.
