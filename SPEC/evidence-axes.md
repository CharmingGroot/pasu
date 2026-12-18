# Run evidence and target evidence

**Proposed.** Nothing on this page is implemented. It is the design for
[#193](https://github.com/CharmingGroot/pasu/issues/193), written before any
code, and its open points are listed at the end. Until they are decided, the
[evidence levels](observation.md#evidence-levels) of v0.5 are the contract.

## What v0.5 does, and what it costs

A record has one `quality` for all of it. A file open whose path was
recorded as the process passed it, and not resolved, is `partial`. The
[relation table](observation.md#verdicts-under-conflict-loss-and-partial-observation)
then lowers its run membership to a candidate too:

> Quality belongs to the whole record, so a partial path lowers its
> membership too.

So two things that are known apart are reported as one. Which run a process
belongs to rests on the launcher's lifetime record and the cgroup the kernel
reported. What file the process opened rests on the path argument. A path
that was not resolved says nothing against the cgroup.

This was measured for [#167](https://github.com/CharmingGroot/pasu/issues/167). With
one worker for each call, each in a cgroup of its own with a closed lifetime,
the open of each marker file was recorded in its own worker's run and in no
other, and its membership was still a candidate, by the rule
`not_fully_bounded`.

The v0.5 results stay as they are.
[`controls/expected-v0.5.json`](controls/expected-v0.5.json) holds the level of every
action of the [controls](controls/README.md) under the rules
`pasu-correlation/2` for records of contract versions 1 to 3, and
`test_controls.py` fails when an answer moves from it.

## Two axes

A host observation states two things, each with a level of its own:

| Axis | What it says | `observed` | `partial` | `unknown` |
| --- | --- | --- | --- | --- |
| Run evidence | Which scope the acting process was in | The kernel reader reported host, boot, cgroup and generation with the record | The scope is there and something of it was not seen whole | No scope, or one that contradicts another record |
| Target evidence | What the action was aimed at | The target is what the kernel resolved | The target is an argument as the process passed it: a relative path, a link, a name before resolution | No target could be read |

The record's overall `quality` stays, and stays conservative: it is never
better than the weaker axis. A reader that knows one quality keeps reading
what it read.

## Who may state an axis

Only a host collector of [`pasu-observe`](../crates/pasu-observe/AGENTS.md).
An axis on a record from an application, an SDK, a gateway or a sandbox is a
claim like its run identifier, and is not used: a missing host fact is never
filled from what a guest says of itself.

## When the axes are used apart

Only for a record of the contract version that defines them, from a trusted
host source, with both axes present and no conflict between them and the
overall quality. In every other case the v0.5 rule holds:

| Input | Rule |
| --- | --- |
| A record of contract version 1 to 3 | The one quality, as in v0.5 |
| A new record with an axis missing | The one quality. No separate promotion |
| Axes that say more than the overall quality allows | Refused as invalid |
| Axes on a record of an untrusted source | Ignored |

## Confirming run membership

All of these, and nothing less:

- a trusted source for the lifetime and for the observation,
- the same host, boot and cgroup generation,
- clocks that can be compared,
- one lifetime, closed at both ends, that holds the whole interval
  `[time, time + precision)` of the observation,
- run evidence `observed`.

A lifetime with no end, a gap over the interval and a partial lifetime give a
candidate at most. Two lifetimes for one scope, a scope seen outside its
lifetime and clocks that cannot be compared give unknown.

## What a confirmed membership does not confirm

The analysis reports four things apart: the run, the target, the cause and
the gaps. None is raised by another.

| Known | Not known from it |
| --- | --- |
| The process was in this run | Which file it was: a whole path string is still a name, and not the file object |
| The open was attempted | That it succeeded, or that anything was read |
| The run holds one call | That the call caused the action |
| The run is confirmed | That the action left an approved scope |

The combination this page exists for:

| Run evidence | Target evidence | Worker | Run membership | Target | Cause |
| --- | --- | --- | --- | --- | --- |
| Observed, closed lifetime | Partial path | Shared by two calls | Confirmed | Partial | Candidate for both calls |
| Observed, closed lifetime | Partial path | One for each call | Confirmed | Partial | That worker's call, by the broker record |
| Observed, closed lifetime | Observed | Shared | Confirmed | Observed | Candidate for both calls |
| Partial or unknown | Observed | Any | Candidate or unknown | Observed | Not above the run |
| A path with no host scope | Observed by the guest's word | Any | Unknown | A claim | Unknown |

## Order of work

1. Keep the v0.5 expectations as regression data. Done with this page.
2. Read, validate and replay the new records, with new controls for the
   table above and for its opposites: an application's claim, overlapping
   lifetimes, an open end, a loss, a reused PID or cgroup, a boundary of the
   precision, a forged quality and an old record.
3. Only then let a producer write them.
4. Show each axis, its reason and the contract version of the input in the
   run view of [#149](https://github.com/CharmingGroot/pasu/issues/149). Stored records
   are not rewritten.

Scores and automatic enforcement are no part of this.

## Open points

These are decided on the issue before step 2 starts.

1. **The contract version.** Version 3 carries approvals
   ([#159](https://github.com/CharmingGroot/pasu/issues/159)). The axes are independent
   of approvals and belong in a version of their own, which a reader of
   version 3 refuses as it refuses any version it does not know. Whether that
   is version 4, and whether a decision record may carry both an approval
   and axes.
2. **The field.** One object with two members, or two fields, and its name.
3. **`partial` run evidence.** What a collector reports it for, beyond a
   lifetime the launcher did not close.
4. **The rules identifier.** `pasu-correlation/2` gives the v0.5 levels.
   Rules that use the axes give other levels for the same action and need
   another identifier, so that a stored result says which rules made it.
5. **Scope of [#168](https://github.com/CharmingGroot/pasu/issues/168).** Approval scope
   records change the same contract. Both are designed apart and the change
   to the shared contract and to the two lock files is made once.
