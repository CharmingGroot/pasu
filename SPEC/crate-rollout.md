# Distribution of workspace members

Every workspace member is in exactly one class, declared in
[registry.py](registry.py) and checked by [test_registry.py](test_registry.py).
The class is a decision. It is not derived from whether a member is in the
default build: `pasu-events` and `pasu-journal` are outside the default build
and in the registry list. Tracked in [#179](https://github.com/CharmingGroot/pasu/issues/179). The procedure for
a release is in the [publishing guide](publishing.md) and
[task #126](https://github.com/CharmingGroot/pasu/issues/126).

| Class | Distributed as | Members |
| --- | --- | --- |
| Registry | crates.io, by the release workflow | The nine packages of `PACKAGES` |
| Container image | The proxy and guard images | The five Linux packages of `IMAGES` |
| Internal | Not distributed | The three packages of `INTERNAL`, with `publish = false` |

## Registry packages

`packaging/check-crate.sh <package>` tests a package from its unpacked
archive, outside the workspace, on the declared Rust minimum. Eight packages
have version 0.3.0 in the registry. `pasu-journal` has none: its first
version is published by hand with the next release.

| Package | In the registry | Acceptance check |
| --- | --- | --- |
| `pasu-core` | 0.3.0 | A downstream guard with a custom rule engine denies when the audit sink fails. |
| `pasu-events` | 0.3.0 | Records replay and unsupported versions are refused. |
| `pasu-journal` | Not yet | Records replay after a restart, eviction is reported and write failures are counted. |
| `pasu-pii-kr` | 0.3.0 | Five feature combinations pass. Without `yaml` and `inspector`, regex is the only dependency. Findings of `inspector` report UTF-8 spans. |
| `pasu-rules` | 0.3.0 | Policies parse, unmatched events are denied and unknown event kinds are denied. |
| `pasu-ui` | 0.3.0 | Assets are packaged. Requests without the access token are refused. |
| `pasu-audit` | 0.3.0 | Default and `otel` builds pass. The `journal` feature needs `pasu-journal` in the registry. |
| `pasu-inspect-presidio` | 0.3.0 | A mixed recognizer file is refused and its conversion losses are named. |
| `pasu-proxy` | 0.3.0 | The wire, approval and gateway tests pass against the production policy. |

`pasu-inspect-pii-kr` 0.3.0 stays in the registry and gets no later version.
Its `PiiKr` is `pasu_pii_kr::PiiKr` with the `inspector` feature.

## Container image packages

Their manifests do not forbid publishing, and nothing publishes them: the
release workflow takes its list from `PACKAGES`.

| Package | Required pasu packages | What blocks a registry release |
| --- | --- | --- |
| `pasu-ebpf-common` | None | Verify kernel and userspace ABI, including the optional `user` feature. |
| `pasu-ebpf` | `pasu-ebpf-common` | Validate the kernel target using nightly and bpf-linker. This is the kernel program. |
| `pasu-egress` | `pasu-core`, `pasu-audit`, `pasu-ebpf-common`, `pasu-ebpf` | Resolve the kernel build input in an isolated registry consumer and run privileged Linux E2E. |
| `pasu-cli` | `pasu-audit`, `pasu-egress`, `pasu-events`, `pasu-integrity`, `pasu-observe`, `pasu-rules` | Needs `pasu-observe` and `pasu-integrity`, which are internal. Verify the installed `pasu` command and process lifecycle, and policy loading, startup failure and shutdown of `pasu-daemon`. |

Check them with the privileged Linux jobs: `cargo test -p pasu-egress --test egress_e2e`
and `cargo test -p pasu-cli --test run_e2e`.

## Internal packages

| Package | Required pasu packages | Becomes a candidate when |
| --- | --- | --- |
| `pasu-observe` | `pasu-events` | `pasu-cli` moves to the registry, or another consumer needs run binding. |
| `pasu-correlation` | `pasu-events` | The relation types are stable and a consumer outside this repository exists. |
| `pasu-integrity` | None | The run record file chain is stable and a verifier outside this repository needs it. |
| `pasu-analyze` | `pasu-correlation`, `pasu-events`, `pasu-integrity`, `pasu-journal`, `pasu-observe` | Its output format is declared stable. It also waits for `pasu-correlation`. |
| `pasu-server` | None | It is distributed as a container image, and its library is not an interface. |

Check them with `cargo test --locked -p <package>`. Moving a package out of
this class is a release decision: change `registry.py`, the manifest and this
page together.

## Linux blockers

Keep Linux distribution
on its existing path until both blockers are resolved.

1. Replace the five Git-only Aya declarations with verified registry versions
   and recheck toolchains, ABI and kernel tests.
2. [The egress build script](../crates/pasu-egress/build.rs) looks for
   `pasu-ebpf` in workspace metadata with `--no-deps`. A registry consumer
   lacks that workspace member. Validate the packaging design with an
   isolated consumer before committing to a registry release. The kernel
   and userspace binaries also share the name `pasu-egress`.
