# Registry rollout

[Task #126](https://github.com/CharmingGroot/pasu/issues/126) covers the first
release of the portable packages. The [publishing guide](publishing.md) lists
them and describes the procedure. This page records what each one must prove and
which packages stay out of the registry.

## Portable packages

`packaging/check-crate.sh` tests every package from its unpacked archive,
outside the workspace, on the declared Rust minimum.

| Package | Acceptance check |
| --- | --- |
| `pasu-core` | A downstream guard with a custom rule engine denies when the audit sink fails. |
| `pasu-events` | Records replay and unsupported versions are refused. |
| `pasu-pii-kr` | Four feature combinations pass. Without YAML, regex is the only dependency. |
| `pasu-rules` | Policies parse, unmatched events are denied and unknown event kinds are denied. |
| `pasu-ui` | Assets are packaged. Requests without the access token are refused. |
| `pasu-audit` | Default and `otel` builds pass. |
| `pasu-inspect-presidio` | A mixed recognizer file is refused and its conversion losses are named. |
| `pasu-inspect-pii-kr` | Findings report UTF-8 spans through the public API. |
| `pasu-proxy` | The wire, approval and gateway tests pass against the production policy. |

## Packages left out

| Track | Package | Required pasu packages | Release constraint |
| --- | --- | --- | --- |
| Storage | `pasu-journal` | `pasu-events` | [Draft #130](https://github.com/CharmingGroot/pasu/pull/130), v0.4. Keep `publish = false` until API review, approval, SQLite version checks, replay and loss tests pass. |
| Linux 1 | `pasu-ebpf-common` | None | Verify kernel and userspace ABI, including the optional `user` feature. |
| Linux 2 | `pasu-ebpf` | `pasu-ebpf-common` | Validate the kernel target using nightly and bpf-linker. This is the kernel program. |
| Linux 3 | `pasu-egress` | `pasu-core`, `pasu-audit`, `pasu-ebpf-common`, `pasu-ebpf` | Resolve the kernel build input in an isolated registry consumer and run privileged Linux E2E. |
| Linux 4 | `pasu-cli` | `pasu-audit`, `pasu-egress`, `pasu-rules` | Verify the installed `pasu` command and process lifecycle. |
| Linux 4 | `pasu-daemon` | `pasu-audit`, `pasu-egress`, `pasu-rules` | Verify policy loading, startup failure and shutdown on Linux. |

The storage track can proceed independently. Keep Linux distribution
on its existing path until both blockers are resolved.

1. Replace the five Git-only Aya declarations with verified registry versions
   and recheck toolchains, ABI and kernel tests.
2. [The egress build script](../crates/pasu-egress/build.rs) looks for
   `pasu-ebpf` in workspace metadata with `--no-deps`. A registry consumer
   lacks that workspace member. Validate the packaging design with an
   isolated consumer before committing to a registry release. The kernel
   and userspace binaries also share the name `pasu-egress`.
