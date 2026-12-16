# pasu-egress

Apply the [workspace rules](../../AGENTS.md) and [SPEC](../../SPEC/README.md) first.

## Kernel guard lifecycle

Use only a dedicated test cgroup. Never target the root cgroup. Check attachment, cleanup, map contents and the shared event layout. Use the AuditSink contract in the library.

`guard.rs` owns the order below and nothing else. The parts are private
modules: `guard/filter.rs` for the allowlist and refusal records,
`guard/observation.rs` for the observation programs, watched paths and
losses, and `guard/control.rs` for the admin socket. Keep the public paths
`guard::{Guard, GuardConfig, Observations, run}` and the re-exported kernel
constants.

| Step | What happens | Owns | On failure |
| --- | --- | --- | --- |
| Load | The kernel object is loaded and the allowlist maps are filled | `aya::Ebpf` and its maps | `attach` fails. Nothing is guarded and the caller must not start the command |
| Enforce | The egress filter is attached to the cgroup | The cgroup link, released when the guard is dropped | Same |
| Observe | Only when asked: process, connection and file programs are attached, after the filter | Tracepoint and cgroup links | `attach` fails. The filter attached a moment ago is released with the guard |
| Serve | Only when asked: the admin socket is bound | The socket file | `attach` fails |
| Hold | Drop and observation buffers are read, domains refreshed, admin commands applied | Both ring buffers and the loss counter | A record that cannot be delivered changes no verdict |
| Stop | Both buffers are read once more, losses are reported, the socket file is removed | — | Dropping the guard detaches the programs |

Observation is optional and enforcement is not: a failure to observe stops
the start, and it never leaves the cgroup running without the filter.

## Verification

Follow the [Linux CI sequence](../../.github/workflows/ci.yml). Run `cargo test -p pasu-egress --lib` and the privileged egress E2E. Verify allow and deny results independently of audit delivery.
