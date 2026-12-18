# Composing pasu

This specification describes the workspace including [observations v1](events.md) and the dependency checks
for [#116](https://github.com/CharmingGroot/pasu/issues/116). The
[observation design](observation.md) records the contract boundary accepted in
[#115](https://github.com/CharmingGroot/pasu/issues/115) and the
[evidence levels](observation.md#evidence-levels) a reader may assign.
Contract version 4 separates [run evidence from target evidence](evidence-axes.md) and records [what was allowed](approval-scope.md). It is read and replayed, and nothing writes it yet.
See the [release plan](releases.md) for scope and acceptance criteria.
See [CI job selection](ci.md) for which jobs a change reaches.
See [approval](approval.md) for who may turn an `Ask` into an allow.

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
| [pasu-integrity](../crates/pasu-integrity/AGENTS.md) | [Run record file chain](integrity.md) |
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

## Responsibilities

Each row is one build target. A package that has a library and a binary has
two rows, because the two take different dependencies. "Does not own" is what
a change to that target must not add. Tracked in [#175](https://github.com/CharmingGroot/pasu/issues/175).

| Role | Package | Target | Owns | Does not own | Consumers | Internal dependencies |
| --- | --- | --- | --- | --- | --- | --- |
| Contract | pasu-core | lib | Guard request, verdict, `RuleEngine`, `Approver`, `Inspector`, `AuditSink` and the `Guard` that calls them | Concrete rules, storage, network, observation records | Every guard package and embedding applications | None |
| Contract | pasu-events | lib | Versioned observation records, their validation, and the run attribution of one host record against launcher lifetimes | Reading sources, storage, relations between several records | Observation, storage and analysis packages, `pasu-audit` `journal`, `pasu-cli` | None |
| Guard library | pasu-rules | lib | YAML policy loading and evaluation | Network front ends, approval, audit output | `pasu-proxy`, `pasu-cli`, `pasu-daemon`, embedding applications | pasu-core |
| Guard library | pasu-audit | lib | `AuditSink` implementations: JSONL, memory, tee, optional OTLP, optional journal sink | Deciding, analyzing, reading records back | `pasu-egress`, the three guard programs | pasu-core. Optional: pasu-events, pasu-journal |
| Guard library | pasu-ui | lib | Approval queue and the approval, audit and egress views | Policy, authentication of the upstream provider | `pasu-proxy` | pasu-core |
| Inspector | pasu-pii-kr | lib | Standalone PII scanning with Korean validators | Guard traits, network | `pasu-inspect-pii-kr`, applications outside pasu | None |
| Inspector | pasu-inspect-pii-kr | lib | Adapter from the scanner to `Inspector` | Scanning rules | `pasu-proxy` `pii-kr` | pasu-core, pasu-pii-kr |
| Inspector | pasu-inspect-presidio | lib | `Inspector` built from imported Presidio recognizers | Calling a Presidio service | `pasu-proxy` `presidio` | pasu-core |
| Linux runtime | pasu-ebpf-common | lib | The ABI shared by kernel programs and user space | Any behavior | `pasu-ebpf`, `pasu-egress` | None |
| Linux runtime | pasu-ebpf | kernel program, lib, build script | Egress filter and observation programs for the BPF target | User space, policy, records | `pasu-egress`, at build time | pasu-ebpf-common |
| Linux runtime | pasu-egress | lib | Loading and attaching the kernel programs to one cgroup, the allowlist, reading kernel drops and observations | Policy files, run lifetimes, the form of stored records | `pasu-cli`, `pasu-daemon` | pasu-core, pasu-audit, pasu-ebpf-common. Build: pasu-ebpf |
| Linux runtime | pasu-egress | bin `pasu-egress` | A minimal attach program for one cgroup | Policy loading | Operators and tests | Same package |
| Observation | pasu-observe | lib | Turning launcher, kernel and OTLP GenAI input into `pasu-events` records bound to a cgroup lifetime | Kernel, file and network access, relations | `pasu-cli`, `pasu-analyze` | pasu-events |
| Storage | pasu-journal | lib | Bounded SQLite store: append, replay from a cursor, read-only reader, hash chain, background writer | Deciding, analyzing, choosing which records to keep | `pasu-audit` `journal`, `pasu-analyze` | pasu-events |
| Storage | pasu-integrity | lib | The hash chain of a run record file: links over row bytes, the companion file's encoding and parsing, and the comparison of the two | Opening or locking files, random numbers, repair, the journal's chain | `pasu-cli`, `pasu-analyze` | None |
| Analysis | pasu-correlation | lib | Per-run observed edges, run membership, call references and causes from several records, with gaps and limits | Input files, databases, output formats, any effect on a guard | `pasu-analyze` | pasu-events |
| Program | pasu-proxy | lib | The LLM API boundary: provider formats, tool call extraction, inspection, the `ext-proc` server | Choosing the rule engine, UI and sinks | Its own binary, embedding gateways | pasu-core. Optional inspectors |
| Program | pasu-proxy | bin `pasu-proxy` | Wiring rules, UI, inspectors and sinks behind one listener | Kernel egress | Operators | pasu-rules, pasu-ui. Optional: pasu-audit |
| Program | pasu-cli | bin `pasu` | Running one command in a dedicated cgroup under the kernel guard, and writing its run records | Model traffic, analysis | Operators | pasu-rules, pasu-audit, pasu-egress, pasu-events, pasu-observe, pasu-integrity |
| Program | pasu-daemon | bin `pasu-daemon` | Guarding a configured cgroup and serving the admin socket | Run records, analysis | Operators | pasu-rules, pasu-audit, pasu-egress |
| Program | pasu-analyze | bin `pasu-analyze`, lib | Choosing input files and databases, reading them read-only, printing relations and chain checks | Writing any store, moving a cursor, changing a policy or a verdict | Operators | pasu-events, pasu-journal, pasu-correlation, pasu-observe, pasu-integrity |

Where a rule is decided:

- `pasu-events` owns the version, the validity of one record and the run
  attribution of one host record.
- `pasu-observe` normalizes input from each source into those records.
- `pasu-correlation` evaluates several records together, with what was lost.
- `pasu-analyze` chooses the files and databases to read and the output.

Nothing flows from analysis back to a guard. No guard package depends on
`pasu-correlation` or `pasu-analyze`, and those two depend on no guard
package. A guard's policy changes only when its operator changes it.

## Cargo dependencies

An arrow points from a **consumer to its direct Cargo dependency**. It is not
the direction in which records move: see [data flow](observation.md#data-flow-and-independent-use)
for that. Solid arrows are normal dependencies, dotted arrows are optional or
build dependencies and are labelled. The names are packages, which can hold a
library and a binary. `python3 SPEC/test_architecture.py` checks this graph
against [dependencies.json](dependencies.json) and the table above against the
workspace.

```mermaid
flowchart TD
    subgraph contracts["Contracts"]
        core[pasu-core]
        events[pasu-events]
    end
    subgraph guard["Guard libraries"]
        rules[pasu-rules]
        audit[pasu-audit]
        ui[pasu-ui]
        pii_kr[pasu-pii-kr]
        inspect_pii_kr[pasu-inspect-pii-kr]
        inspect_presidio[pasu-inspect-presidio]
    end
    subgraph linux["Linux runtime"]
        ebpf_common[pasu-ebpf-common]
        ebpf[pasu-ebpf]
        egress[pasu-egress]
    end
    subgraph observation["Observation and storage"]
        observe[pasu-observe]
        journal[pasu-journal]
        integrity[pasu-integrity]
    end
    subgraph analysis["Analysis"]
        correlation[pasu-correlation]
    end
    subgraph apps["Programs"]
        proxy[pasu-proxy]
        cli[pasu-cli]
        daemon[pasu-daemon]
        analyze[pasu-analyze]
    end
    rules --> core
    audit --> core
    audit -. optional .-> events
    audit -. optional .-> journal
    ui --> core
    inspect_pii_kr --> core
    inspect_pii_kr --> pii_kr
    inspect_presidio --> core
    ebpf --> ebpf_common
    egress --> audit
    egress --> core
    egress --> ebpf_common
    egress -. build .-> ebpf
    observe --> events
    journal --> events
    correlation --> events
    proxy --> core
    proxy --> rules
    proxy --> ui
    proxy -. optional .-> audit
    proxy -. optional .-> inspect_pii_kr
    proxy -. optional .-> inspect_presidio
    cli --> audit
    cli --> egress
    cli --> events
    cli --> observe
    cli --> integrity
    cli --> rules
    daemon --> audit
    daemon --> egress
    daemon --> rules
    analyze --> correlation
    analyze --> events
    analyze --> journal
    analyze --> observe
    analyze --> integrity
```

- `pasu-core` and `pasu-events` have no edge between them, in either direction.
- The only edges from a guard package to the observation side are the
  optional `journal` feature of `pasu-audit`, and `pasu-cli`, which writes run
  records. Both are off unless selected.
- `pasu-proxy` reaches `pasu-rules` and `pasu-ui` for its binary. Its library
  uses the guard traits. Both targets share a manifest, so the package edge is
  the same: [#177](https://github.com/CharmingGroot/pasu/issues/177) decides whether to separate them.

Development dependencies are not drawn.

| Package | Development dependency | Why |
| --- | --- | --- |
| pasu-inspect-presidio | pasu-core | Tests build a guard around the inspector. |
| pasu-proxy | pasu-inspect-pii-kr | Tests run the Korean inspector with default features off. |

Two packages share tests without a dependency: `pasu-observe` and
`pasu-correlation` both include [`controls/scorer.rs`](controls/README.md).
The [timeline scenes](timeline/README.md) reuse the controls and state what a
run timeline shows for each, checked by `pasu-analyze`.

### Planned packages

These are not workspace members. Each stays a module until it meets the rule
below.

| Planned | Would own | Tracked in |
| --- | --- | --- |
| pasu-detection | Findings from single records and rule versions | Not scheduled |
| Approval scope | Scope records and departures of a run or a call | [#168](https://github.com/CharmingGroot/pasu/issues/168), [#169](https://github.com/CharmingGroot/pasu/issues/169) |
| Scoring | Scores and contributions from verdicts | [#121](https://github.com/CharmingGroot/pasu/issues/121) |
| Improvement | Candidate evaluation | [#122](https://github.com/CharmingGroot/pasu/issues/122), no target |

### Proposing a package

A new package needs all of the following in its issue. Otherwise the code
goes into a module of an existing package.

1. A consumer that exists today and needs the code without the rest of the
   package it would otherwise live in.
2. What staying a module would cost that consumer: a dependency it must not
   take, a build target it cannot compile, or a release it cannot wait for.
3. The public contract, and which package owns each type in it.
4. The cost: new edges in [dependencies.json](dependencies.json), features,
   test combinations and CI time.
5. Whether and when it is published.

Applied to the approval scope work of [#168](https://github.com/CharmingGroot/pasu/issues/168) and [#169](https://github.com/CharmingGroot/pasu/issues/169): the
only consumer is `pasu-analyze`, it already takes `pasu-correlation`, and the
evaluation reads the relations that package computes. No consumer needs scope
evaluation without relations, so it starts as a module of `pasu-correlation`.
The same holds for scoring in [#121](https://github.com/CharmingGroot/pasu/issues/121) until something other than
`pasu-analyze` consumes scores.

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
| Normalize host and span input | `-p pasu-observe` | Records bound to a cgroup lifetime. Events only. |
| Store and replay records | `-p pasu-journal` | SQLite store and events. No guard package. |
| Chain a run record file | `-p pasu-integrity` | The chain format alone. No other pasu package, no SQLite. |
| Relate records in memory | `-p pasu-correlation` | Relations and events. No SQLite, network runtime or eBPF toolchain. |
| Analyze stored records | `-p pasu-analyze` | The program, correlation, journal, observe, integrity and events. Always links SQLite. No guard package. |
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

`pasu-analyze` takes run record files, journals and OTLP/JSON trace exports.
It reads the files and enforces their size limits; `pasu-observe` only
converts the text it is handed. A run of
`replay --events` alone opens no database, but the program is built with the
journal reader either way, so selecting it resolves SQLite. A consumer that
must not link SQLite selects `pasu-correlation` and reads the records itself.
The journal reaches a guard only through the `journal` feature of
`pasu-audit`, `pasu-proxy`, `pasu-cli` and `pasu-daemon`, which is off by default.

[test_dependencies.py](test_dependencies.py) resolves each row and compares
the internal packages with the expected set. It also fails when a selection
resolves SQLite, a network runtime or the eBPF toolchain that its row does
not allow, and when a selection that should have one resolves none.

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
   `python3 -B SPEC/test_dependencies.py -v` for negative cases and the resolved
   combinations. The latter runs in the portable CI job. It checks internal
   package names and the OTLP exporter. It does not compile the kernel stack.
4. Run the affected build, test and MSRV jobs. Keep privileged kernel tests
   separate. Update the table and the affected examples in the same PR.

The declaration check includes inactive optional edges, target conditions,
build and dev edges, default feature names and default workspace membership.
It does not pin third-party versions or prove runtime behavior. Use the lockfile,
dependency review and guard integration tests for those checks.
