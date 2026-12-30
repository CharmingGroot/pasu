# Observation contracts and proposed components

The contract separation was accepted in [#115](https://github.com/CharmingGroot/pasu/issues/115).
Implementation is tracked in [#117](https://github.com/CharmingGroot/pasu/issues/117). Downstream packages remain proposals. No new package is required to run the guard.

## Dependency direction

Keep two independent contracts. The existing `pasu-core` owns guard requests,
decisions and the `AuditSink` interface. The independent `pasu-events` contract owns
versioned observations, execution identity, evidence references and results.
Neither contract imports the other. Keep filesystem, network, database, OS and
engine dependencies outside the event contract.

The Cargo dependency graph, the responsibility of each target and the packages
that are only planned are in [the workspace specification](README.md#responsibilities).
That file is the one place they are maintained. Start with modules and extract
a package when it meets [the rule for new packages](README.md#proposing-a-package).
Put only shared types in the contract. Keep pure algorithms free of storage,
time reads and process control. Keep Moldette, YARA-X, Sigma and external
schema types inside optional adapters. Separate Linux and portable inputs at
build time. Do not add analysis dependencies to the guard's default build.

## Data flow and independent use

Data flows between implementations through host calls. A downstream stage
receives records and never needs to import the preceding implementation.

The diagram shows where **records move**. It is not the Cargo graph: an arrow
here does not mean that one package depends on another.

```mermaid
flowchart LR
    launcher[Launcher] --> observe[pasu-observe]
    kernel[Kernel reader] --> observe
    spans[Application spans] --> observe
    observe --> file[(Run record file)]
    guard[Guard decisions] --> sink[pasu-audit journal sink]
    sink --> journal[(Journal)]
    file --> analyze[pasu-analyze]
    journal --> analyze
    analyze --> relations[pasu-correlation]
    relations --> report[Report]
```

Nothing leaves the report for a guard. The guard side writes records and
reads none.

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

## Evidence levels

A record says what one source saw. It does not say why it happened. The
relations below are kept apart, and a weaker one is never promoted by adding
time proximity or a matching identifier. Tracked in [#165](https://github.com/CharmingGroot/pasu/issues/165).

### What each record establishes

| Fact | Record kind | Source | Trusted party | Identifier scope | Time domain | No longer holds when |
| --- | --- | --- | --- | --- | --- | --- |
| A tool was requested | `tool_request` | Application span | The application, as a claim | Call identifier, unique at most within one provider conversation | Unix, application clock | The exporter is not authenticated, or the identifier appears in two runs |
| A call was judged or approved | `decision` | Guard journal | The guard process | Guard session and sequence. The call identifier is a copied label | Unix, at the decision | A gap covers the interval, or the label is missing |
| An approval was requested and answered | `decision` with `approval` | Guard journal | The guard process, and the approval server for the approver | The request key, unique per guard source | Unix, at the decision | The answer is missing, or one key has two answers |
| A run started or ended | `run_start`, `run_end` | Launcher | The launcher | Host, boot, cgroup, generation | Boot clock | The end record is missing, or the cgroup is seen outside its lifetime |
| A process started | `process_start` | Kernel exec tracepoint | The kernel reader | Host, boot, PID, start time | Boot clock | A gap covers the interval, or the start time is unknown |
| A file open was attempted | `file_access` | Kernel system call exit | The kernel reader | Same as the process | Boot clock | The path was relative or a link, or the call bypassed `openat` |
| A connection was attempted | `connect_attempt` | Cgroup connect hook | The kernel reader | Same as the process | Boot clock | A gap covers the interval |
| Egress was refused | `decision` with `deny` | Kernel egress filter | The kernel reader | Destination only. No process | Unix, when pasu read it | Repeats inside the suppression window |
| A result | `transfer` | None in this version | — | — | — | Always: not observed |

- An approval is not an execution. A `decision` with `allow` says the guard
  let a call through, not that anything ran.
- An open attempt is not a successful open, and neither is a read. The path
  is the argument the process passed.
- A connection attempt is not a completed connection or a transfer.
- A refused packet names a destination and no process.

### Relations

| Relation | Between | Confirmed by | Otherwise |
| --- | --- | --- | --- |
| Run membership | A host record and a run | The scope and lifetime rule of [observations](events.md): one observed, fully contained match | Candidate for an open end, partial quality or a boundary overlap. Unknown for a conflict, a missing scope or incomparable clocks |
| Call reference match | Two records that carry the same `cause` | Nothing. It is a reference | A reference within one run. Unknown when the identifier appears in more than one run |
| Dedicated worker membership | A process and the worker started for one request | A trusted broker record that names the request, the worker cgroup and its generation, with the process inside that lifetime ([#167](https://github.com/CharmingGroot/pasu/issues/167)) | Not available. A wrapper around a shared server does not establish it |
| Cause of an action | A host record and one tool call | Dedicated worker membership of the acting process. It then means the worker of that call acted, not that the user intended the effect | Candidate when the run holds the call. Unknown when the run is unknown |

Rules that hold for every relation:

- The same call identifier on a request and a decision is a reference. It
  joins the two records and proves nothing about a system call.
- Time proximity selects no cause. The nearest approval is one candidate among
  all calls open in the run.
- A chain of candidates is a candidate. Two candidate links never make a
  confirmed one.
- One visible call does not confirm it as the cause: a background task in the
  same process can perform the same action.
- A gap in the interval lowers every relation over it to candidate at most,
  since the lost records could name another actor. An observation spans
  [time, time + precision) and so does a gap. A gap that shares any instant
  with an observation lowers it, wherever the observation starts. Two
  intervals that only meet at a boundary share none.
- A dedicated worker is believed only where the launcher's record of its run
  does not contradict it: the same host and boot, so that the two boot
  clocks are one clock, and a lifetime inside the run's. The worker's cgroup
  is its own and differs from the run's. A worker that starts before its run,
  ends after it, or sits on another boot or host makes its lifetime unusable:
  neither its call nor its run is confirmed from it. A worker of a run with
  no end record is a candidate.
- Whether a relation can be confirmed at all depends on the deployment.
  Passive observation of an unchanged agent confirms run membership only.
  Confirming the cause of an action needs a tool executor that can be
  configured to start one worker per request. Agent source is never changed.

### Verdicts under conflict, loss and partial observation

| Situation | Run membership | Call reference | Cause of an action |
| --- | --- | --- | --- |
| Complete records, one run, one call open | Confirmed | Reference | Candidate |
| Complete records, one run, two calls open | Confirmed | Reference for each | Candidate for both |
| Same call identifier in two runs | Confirmed for host records | Unknown | Unknown across runs. Candidate inside each run |
| Approved, and no host record follows | Confirmed for the run records | Reference | None. Nothing ran that was observed |
| Gap record overlapping the action | Candidate | Reference | Candidate at most |
| No end record for the run | Candidate | Reference | Candidate |
| Application names a run the launcher never recorded | Unknown | Reference | Unknown |
| Request and host clocks cannot be compared | By scope only | Reference | Candidate. Order is not used |
| Path recorded as passed, not resolved | Candidate. Quality belongs to the whole record, so a partial path lowers its membership too | — | Candidate |
| Process inside a dedicated worker lifetime | Confirmed | Reference | Confirmed as that worker's action |
| Worker lifetime outside its run, or on another boot or host | Unknown from the worker | Reference | Unknown from the worker |
| Worker of a run with no end record | Candidate | Reference | Candidate: that worker's call |

### Counterexample: a shared worker

[`examples/shared-worker.json`](examples/shared-worker.json) holds one run in
which calls A and B to the same tool are both approved and one worker process
opens a watched file once. Two answer keys are given. In the first, the worker
opened the file while serving A. In the second, while serving B. The records
are the same bytes under both keys, so no analysis of these records can tell
them apart. The expected output is identical for both: the open is a
candidate member of the run, because its path is partial, and A and B are
both candidates for its cause.

| Example | Records differ between answer keys | Run membership of the action | Cause |
| --- | --- | --- | --- |
| Shared worker, calls A and B | No | Candidate, partial path | Candidate: A and B |
| Two runs contacting one destination | — | Confirmed per run, by cgroup | Candidate inside each run. Never across runs |
| One worker per request, started by a trusted broker | Yes | Confirmed | Confirmed as the worker of one call |

`python3 SPEC/test_evidence.py` checks that the example keeps these properties.
`pasu-correlation` computes these relations from records in memory. Its
result names the rule version, the evidence of each relation, the calls it
ruled out and whatever limits the result: a gap, a run without an end, a
conflict or a record limit. The same records give the same result in any
order, with duplicates or in overlapping pages.

`pasu-analyze replay` is the analysis application chosen in
[#148](https://github.com/CharmingGroot/pasu/issues/148). It reads run record
files and journals read-only and prints the relations as text or JSON.
[`examples/replay-shared-worker.json`](examples/replay-shared-worker.json) is
its output for the shared-worker control. The launcher source is trusted by
default and a broker source only when named. The operator authenticates the
files before naming a source.

Two more kinds of source are named for records of contract version 4, and
neither has a default. `--host-source` names a host collector whose
[run and target evidence](evidence-axes.md) are read apart.
`--authorization-source` names a guard whose [scopes](approval-scope.md),
answers and withdrawals are compared with what ran. Without it, the axes of a source are ignored, its scopes are listed and
compared with nothing, and a host record of version 4 from it confirms no
membership and no cause. The source of OTLP/JSON input is an application's
and cannot be named for any of the four, whatever input is read. Naming a
source does not check who wrote a file: it says the operator authenticated
the path the records came by. Records of versions 1 to 3 alone are
analyzed under `pasu-correlation/2`. Once a record of version 4 is among the
input the result states `pasu-correlation/3`, and every earlier record in it
is still read as before.

```sh
pasu-analyze replay --events run.jsonl --journal journal.db --format json
```

Two lists stand beside the incidents, each left out when it has no entry:

| List | Holds | Rule |
| --- | --- | --- |
| `unlinked_tool_requests` | A tool request that names no call: record, source, evidence, tool, time, quality, the run it claims and the reason `missing_call_id` | Once for each identity, after repeats and conflicts. Linked to no decision and no action by its run, tool or time. Not a loss |
| `gaps` | A collection gap a note names: record, evidence and the interval its record holds | The time is the record's. None is taken from the text of an identifier |

`record_index` is always there: for each record read, by key, its kind, time,
quality, evidence, verdict and target. A key that two differing records share
and a record the contract refuses have no entry.

The [timeline scenes](timeline/README.md) state what a screen shows for them.

The controls that an analysis must pass are built in
[#166](https://github.com/CharmingGroot/pasu/issues/166). Relations and incidents are
computed in [#120](https://github.com/CharmingGroot/pasu/issues/120) and shown in
[#149](https://github.com/CharmingGroot/pasu/issues/149). Approver identity is
recorded in [#159](https://github.com/CharmingGroot/pasu/issues/159), and scoring in
[#121](https://github.com/CharmingGroot/pasu/issues/121) uses verdicts and never
raises a relation.
