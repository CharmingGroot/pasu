# Agent interoperability and runtime evidence

This design tracks [#165](https://github.com/CharmingGroot/pasu/issues/165).
The [AAIF project list](https://aaif.io/projects) guides integration choices.
The table below defines experiments. A project name does not imply tested
compatibility. Record the version, transport, configuration, controls and
last verified boundary for each result.

## Where decisions happen

A local guard applies the active policy. Offline replay compares recorded
actions with the scope in force at the time. An optional integration may
supply evidence. It cannot grant approval, change policy or raise a
candidate to a confirmed relation on its own.

```mermaid
flowchart TB
  subgraph Local["Local execution"]
    P[Active policy] --> G[Proxy and approval]
    P --> K[Linux egress filter]
    L[Launcher and kernel observation]
    G --> R[Decision and audit records]
    K --> R
  end
  subgraph Inputs["Optional evidence"]
    A[Open Responses and MCP] -.-> X[Source specific conversion]
    B[OpenSandbox lifecycle] -.-> X
    C[OTLP spans and SDK hooks] -.-> X
  end
  subgraph Replay["Read-only replay"]
    R --> H[Run membership and call references]
    L --> H
    X -.-> H
    R --> S[Scope at decision time]
    H --> D[Run and call comparisons]
    S --> D
    D --> V[Risk contributions]
    H --> T[Local report]
    D --> T
    V --> T
  end
  T -.-> M[Restricted MCP queries]
  T -.-> O[SIEM and OpenTelemetry]
  style Local fill:#403522,stroke:#cca45d,color:#ffffff
  style Inputs fill:#263548,stroke:#6995cf,color:#ffffff
  style Replay fill:#173b34,stroke:#50bda2,color:#ffffff
```

Arrows show data flow. See the [package graph](README.md#responsibilities)
for build dependencies. Local guard decisions and replay must work without
any external collector, agent SDK or query service. An explicitly guarded
tool path must stop if required checks fail.

## What a record establishes

| Boundary | Evidence to preserve | Limit and control |
| --- | --- | --- |
| [Open Responses](https://www.openresponses.org/specification) | Provider, response context and function call reference | A proposal or result alone cannot identify a host process. Test interrupted streams and repeated IDs. |
| [MCP](https://modelcontextprotocol.io/specification/latest/server/tools) and [agentgateway](https://agentgateway.dev/docs/kubernetes/latest/documentation/mcp/guardrails/processors/) | Session, request, receiving tool boundary and verified mapping if present | Test HTTP ext_proc and ExtMCP separately. A model call ID and a JSON-RPC ID have distinct scopes. A gateway may change a request. |
| [OpenSandbox](https://open-sandbox.ai/architecture/) | Sandbox generation and lifecycle mapped by a trusted source to a host, boot and cgroup lifetime | Start with single-host Docker. Repeat after recreation. A sidecar connection or remote VM ID alone cannot prove guest activity. |
| OTLP and optional SDK hooks | Source, span and claimed run or call | Preserve the claim, even when a call ID matches. Never infer missing IDs from timing or names. |
| Approval and broker | Issuer, approval key, exact request binding, validity, policy version and worker lifetime | A policy allow differs from a human response. Changed targets, expiry and reuse invalidate the binding. A shared worker leaves the call unresolved. |
| Linux observation | Source, clock interval, run and target quality, observed operation and gaps | Opening a file does not establish a read. A connection attempt does not establish delivery. |

For a trusted run with two concurrent calls on a shared worker, a prohibited
connection attempt can violate run policy while both calls remain candidates.
Test a dedicated worker as a positive control. Require the broker to verify
the same request before execution, the worker generation and a complete
lifetime. Even then the evidence establishes worker activity, with intent and
delivery assessed separately. Follow the [evidence rules](observation.md#evidence-levels)
and [controls](controls/README.md). Report unknowns and false matches alongside
positive matches.

## Implementation order

1. Use [#119](https://github.com/CharmingGroot/pasu/issues/119) for sandbox
   lifetimes and [#167](https://github.com/CharmingGroot/pasu/issues/167) for
   the MCP Python client and isolated sibling cgroups. Keep a negative result.
2. Combine versioned approval scope (#168) and separate run and target
   quality (#193) in #169. Preserve older record semantics. Test with local
   fixtures first. The optional SDK (#206) and gateway study (#218) can run
   independently. Try Goose after the fixed protocol controls.
3. Deduplicate the same observed action in #121. Keep distinct retries.
   Report missing coverage separately from a zero score. Leave OpenEnv for
   later evaluation of independent samples in #122.
4. Consider A2A delegation in #170 without inheriting approval across agents.
   Defer Agent Router until a separate transport test is needed. Export
   filtered results in #171. In #219 expose bounded, read-only report queries
   through local MCP. Test Goose, Codex and Claude separately. Agent Skills
   and AGENTS.md provide instructions only. Deny arbitrary paths, raw queries,
   policy changes and approval actions.

## Package budget

Start with **zero new packages**. Follow the [package criteria](README.md#proposing-a-package).
Keep experiments in SPEC/experiments and client setup in integrations.
Keep source conversion in existing input modules. Use pasu-correlation
modules for scope comparisons and scoring. Keep file selection, limits and
output in pasu-analyze. Preserve the separate pasu-core and pasu-events
contracts. Introduce a shared trait only when concrete consumers demonstrate
the same behavior and failure semantics. Compare dependency isolation, public
API migration and test costs before merging packages.
