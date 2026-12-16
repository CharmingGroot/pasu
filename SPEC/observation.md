# Observation contracts and proposed components

The contract separation was accepted in [#115](https://github.com/CharmingGroot/pasu/issues/115).
Implementation is tracked in [#117](https://github.com/CharmingGroot/pasu/issues/117). Downstream packages remain proposals. No new package is required to run the guard.

## Dependency direction

Keep two independent contracts. The existing `pasu-core` owns guard requests,
decisions and the `AuditSink` interface. The independent `pasu-events` contract owns
versioned observations, execution identity, evidence references and results.
Neither contract imports the other. Keep filesystem, network, database, OS and
engine dependencies outside the event contract.

Each arrow below means **depends on**. The host selects and wires
concrete implementations.

```mermaid
flowchart TB
    guard[Existing guard applications] --> core[pasu-core]
    host[Analysis application] --> bridge[Optional in-process audit adapter]
    bridge --> core
    bridge --> events[pasu-events]
    host --> obs[pasu-observe]
    host --> store[pasu-journal]
    host --> detect[pasu-detection]
    host --> corr[pasu-correlation]
    host --> score[pasu-scoring]
    host --> improve[pasu-improvement]
    host --> events
    obs --> events
    store --> events
    detect --> events
    corr --> events
    score --> events
    improve --> events
```

The guard box summarizes its contract dependency. The [current graph](README.md)
lists its concrete dependencies. Start with a JSONL reader in the analysis
application. If an embedded integration is needed, keep the audit adapter in
the application that implements `AuditSink`. No change to guard libraries is
required to replay saved records.

| Proposed component | Accepts | Produces | Allowed internal library dependency |
| --- | --- | --- | --- |
| pasu-events | Versioned typed fields | Validated records, quality and identity | None |
| pasu-observe | Runtime metadata, OTLP or host records | Observations and gaps | pasu-events |
| pasu-journal | Records and cursors | Durable references and replay pages | pasu-events |
| pasu-detection | Observations, rule versions | Findings and evidence IDs | pasu-events |
| pasu-correlation | Evidence and execution scopes | Candidate or confirmed relations and incidents | pasu-events |
| pasu-scoring | Findings, incidents and weight versions | Score and contributions | pasu-events |
| pasu-improvement | Feedback and replay comparisons | Versioned candidate and evaluation report | pasu-events |

The table defines allowed edges. Start with modules and extract a package when
a real consumer needs the boundary. Put only shared types in the contract.
Keep pure algorithms free of storage, time reads and process control. Keep
Moldette, YARA-X, Sigma and external schema types inside optional adapters.
Separate Linux and portable inputs at build time. Do not add analysis
dependencies to the guard's default build.

## Data flow and independent use

Data flows between implementations through host calls. A downstream stage
receives records and never needs to import the preceding implementation.

| Goal | Select with pasu-events | Host responsibility |
| --- | --- | --- |
| Collect without analysis | observe + journal | Bound input, persist quality, enforce retention. |
| Replay without privileges | journal + correlation | Read existing evidence and supply execution scopes. |
| Detect without SQLite | detection | Supply observations and collect findings in memory. |
| Evaluate an existing incident | scoring | Supply evidence and a pinned weight set. |
| Investigate one run | observe + journal + detection + correlation + scoring | Assemble a timeline with original evidence IDs. |
| Compare candidates offline | scoring + improvement | Replay held-out records, compare results, request explicit approval. |

These are planned compositions. Existing [guard combinations](README.md) work
independently. No runtime plugin loading or automatic enforcement is proposed.

## First conformance cases

- Preserve the existing four-field audit record. Legacy input without a trusted
  run binding stays unattributed. A tool request, guard decision, process start,
  connection attempt and successful transfer are different facts.
- Record source identity, record ID, schema version, time domain and precision,
  collection time, evidence reference and collection quality. Do not ingest
  prompts, raw arguments, credentials or response bodies by default.
- Bind a run to a trusted launcher record and a bounded sandbox or cgroup
  lifetime. Identify a process by host, boot, host PID and start generation.
  An application trace ID alone cannot certify ownership. A shared worker can
  establish a run association without proving a specific tool caused an action.
- Test two overlapping runs contacting the same destination. Include reused
  PIDs, delayed records, conflicting IDs, gaps and a missing end record. Check
  positive assignments as well as zero cross-run assignments on the fixture.
- Bound audit handoff and isolate analysis failures. Make drops observable when
  measurable and mark unknown coverage otherwise. Never infer completeness from
  a quiet best-effort sink. Preserve denial under analysis failure.
- Keep original severity, risk, attribution confidence and coverage separate.
  Replay the same evidence once per version. Compare candidate weights on a
  separate period. Promotion requires approval and a rollback record.
