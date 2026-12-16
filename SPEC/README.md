# Composing pasu

This specification describes the workspace including [observations v1](events.md) and the dependency checks
for [#116](https://github.com/CharmingGroot/pasu/issues/116). The
[observation design](observation.md) records the contract boundary accepted in
[#115](https://github.com/CharmingGroot/pasu/issues/115) and the
[evidence levels](observation.md#evidence-levels) a reader may assign.
See the [release plan](releases.md) for scope and acceptance criteria.

## Crate guides

Read the [common rules](../CLAUDE.md) and this specification before changing a
package. Read each affected guide, including those of consumers when changing a
contract. Local rules add constraints and tests within their package. If a new
package has no additional invariants, the common rules suffice. Add a guide and
link it here when the package needs its own instructions.

| Package | Additional checks |
| --- | --- |
| [pasu-journal](../crates/pasu-journal/AGENTS.md) | [SQLite replay](journal.md) |
| [pasu-events](../crates/pasu-events/AGENTS.md) | Standalone observation contract |
| [pasu-observe](../crates/pasu-observe/AGENTS.md) | Run binding for host records |
| [pasu-correlation](../crates/pasu-correlation/AGENTS.md) | [Attribution controls](controls/README.md) |
| [pasu-analyze](../crates/pasu-analyze/AGENTS.md) | Read-only replay |
| [pasu-core](../crates/pasu-core/AGENTS.md) | Guard contracts |
| [pasu-rules](../crates/pasu-rules/AGENTS.md) | Policy evaluation |
| [pasu-audit](../crates/pasu-audit/AGENTS.md) | Decision export |
| [pasu-ui](../crates/pasu-ui/AGENTS.md) | Approval, audit and egress views |
| [pasu-proxy](../crates/pasu-proxy/AGENTS.md) | Provider boundary |
| [pasu-pii-kr](../crates/pasu-pii-kr/AGENTS.md) | Standalone scanning |
| [pasu-inspect-pii-kr](../crates/pasu-inspect-pii-kr/AGENTS.md) | Scanner adapter |
| [pasu-inspect-presidio](../crates/pasu-inspect-presidio/AGENTS.md) | Recognizer import |
| [pasu-ebpf-common](../crates/pasu-ebpf-common/AGENTS.md) | Shared kernel ABI |
| [pasu-ebpf](../crates/pasu-ebpf/AGENTS.md) | Kernel program |
| [pasu-egress](../crates/pasu-egress/AGENTS.md) | Kernel guard lifecycle |
| [pasu-cli](../crates/pasu-cli/AGENTS.md) | Guarded command lifecycle |
| [pasu-daemon](../crates/pasu-daemon/AGENTS.md) | Policy loading and guard startup |

## Current guard

An arrow points from a **consumer to its direct Cargo dependency**. The graph
shows normal, optional and build dependencies. The table below also lists test
dependencies. The names refer to packages, which can contain both a library and
a binary.

```mermaid
flowchart TD
    cli[pasu-cli] --> rules[pasu-rules]
    cli --> audit[pasu-audit]
    cli --> eg[pasu-egress]
    daemon[pasu-daemon] --> rules
    daemon --> audit
    daemon --> eg
    eg --> audit
    eg --> common[pasu-ebpf-common]
    eg -. build .-> bpf[pasu-ebpf]
    bpf --> common
    eg --> core[pasu-core]
    rules --> core
    audit --> core
    proxy[pasu-proxy] --> core
    proxy --> rules
    proxy --> ui[pasu-ui]
    proxy -. pii-kr .-> kr[pasu-inspect-pii-kr]
    proxy -. presidio .-> pres[pasu-inspect-presidio]
    ui --> core
    kr --> core
    kr --> pii[pasu-pii-kr]
    pres --> core
```

| Package | Direct internal dependencies | Constraints |
| --- | --- | --- |
| pasu-journal | pasu-events | Explicit selection for bounded SQLite replay. |
| pasu-audit `journal` | pasu-events, pasu-journal | Optional sink that stores guard decisions. Off by default. |
| pasu-events | None | Explicit selection, independent of the guard. |
| pasu-observe | pasu-events | Explicit selection. Binds host records to one cgroup lifetime. No I/O. |
| pasu-correlation | pasu-events | Explicit selection. Per-run relations and their evidence. No I/O, no clock. |
| pasu-analyze | pasu-correlation, pasu-events, pasu-journal | Analysis application. Reads run record files and journals read-only. No guard package depends on it. |
| pasu-core | None | Guard contracts and decisions. No concrete engines. |
| pasu-pii-kr | None | Standalone library. The default features are `yaml` and `ko`. |
| pasu-rules, pasu-ui, pasu-audit | pasu-core | Independent rule engine, approval UI and audit sinks. |
| pasu-inspect-pii-kr | pasu-core, pasu-pii-kr | Adapts the standalone scanner to the guard. |
| pasu-inspect-presidio | pasu-core | Also declares pasu-core for development. |
| pasu-proxy | pasu-core, pasu-rules, pasu-ui | Optional inspectors and the `ext-proc` front end enabled by default. The Korean inspector is also a dev dependency. |
| pasu-ebpf-common | None | Shared kernel ABI. The userspace side enables `user`. |
| pasu-ebpf | pasu-ebpf-common | Kernel target. No dependency on the userspace guard. |
| pasu-egress | pasu-core, pasu-audit, pasu-ebpf-common | Builds pasu-ebpf via a build dependency. |
| pasu-cli, pasu-daemon | pasu-audit, pasu-egress, pasu-rules | Linux applications wire the selected implementations. The CLI also takes pasu-events and pasu-observe to write run records. |

Keep concrete rule engines, UI and sink selection in application entry points.
For example, the proxy binary selects the rules and UI. Its library uses guard
traits in production. Both targets share a manifest, so disabling default
features still resolves the rules and UI packages. A package graph cannot verify
which Rust modules import those dependencies. Review library imports separately.

## Choose a combination

Use each row in a separate Cargo invocation. Run `cargo tree --locked -e normal,build`
with the arguments below to inspect that selection without dev dependencies.
The Linux rows require a Linux kernel and the eBPF toolchain to build and run.

| Purpose | Cargo arguments | What the selection provides |
| --- | --- | --- |
| Replay observations | `-p pasu-events` | Versioned records and run attribution. |
| Embedded guard | `-p pasu-core` | Application supplies the rule engine and any sinks. |
| Embedded YAML policy | `-p pasu-rules` | Rule engine and core. No network front end. |
| Standalone PII scanner | `-p pasu-pii-kr --no-default-features` | Regex scanner without YAML loading or Korean validators. |
| Default proxy | `-p pasu-proxy` | Both inspector adapters and the Envoy ext_proc server available. Runtime configuration selects their use. |
| Proxy without inspectors | `-p pasu-proxy --no-default-features` | Proxy, rules, UI and core. No built-in content inspector or ext_proc server. |
| Proxy with one inspector | Append `--features pii-kr` or `--features presidio` to the previous row | Only the selected adapter is linked. |
| Local audit sink | `-p pasu-audit` | JSONL and memory sinks. |
| Audit export | `-p pasu-audit --features otel` | Optional OTLP exporter. The host must instantiate the sink. |
| Run a guarded command | `-p pasu-cli` | Linux binary `pasu`, policy, egress and audit. |
| Guard a configured scope | `-p pasu-daemon` | Linux daemon with the same internal dependencies as the CLI. |

The proxy alone does not enforce kernel egress. The CLI does not route model
requests through the proxy automatically. Configure both paths when both
controls are required. A missing required guard must deny the action. An
optional analytics failure must never turn a denial into an allow.

## Change the graph

1. Identify the consuming target, contract owner, dependency kind and affected
   combinations. Record new design decisions in a linked issue.
2. Add a failing case in [test_dependencies.py](test_dependencies.py). Update
   [dependencies.json](dependencies.json) only after reviewing the changed
   boundary. Omitted edge lists are empty. `portable` means membership in the
   default workspace build and defaults to true.
3. Run `python3 SPEC/check_dependencies.py` for the declared package graph and
   `python3 -B SPEC/test_dependencies.py -v` for negative cases and eleven resolved
   combinations. The latter runs in the portable CI job. It checks internal
   package names and the OTLP exporter. It does not compile the kernel stack.
4. Run the affected build, test and MSRV jobs. Keep privileged kernel tests
   separate. Update the table and the affected examples in the same PR.

The declaration check includes inactive optional edges, target conditions,
build and dev edges, default feature names and default workspace membership.
It does not pin third-party versions or prove runtime behavior. Use the lockfile,
dependency review and guard integration tests for those checks.
