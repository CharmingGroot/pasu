# Run evidence and target evidence

**Read and replayed, not yet written.** The design for
[#193](https://github.com/CharmingGroot/pasu/issues/193). `pasu-events` reads the axes
as part of [contract version 4](events.md), and `pasu-correlation` applies
them under the rules `pasu-correlation/3`. No collector writes them yet. For
records of versions 1 to 3 the
[evidence levels](observation.md#evidence-levels) of v0.5 are unchanged.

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
`pasu-correlation/2`, and `test_controls.py` fails when an answer moves from
it, when the file names other rules, and when the rules of the analysis
change with no file of their own.

The file states two ranges apart. The v0.5 reader accepts contract versions
1 to 3. Every record of the controls is of version 2, so the controls show
the levels for version 2 and for no other. That a record of version 1 or 3
gets the same level is not shown by them and is checked separately in
step 2.

## Two axes

A host observation states two things, each with a level of its own:

| Axis | What it says | `observed` | `partial` | `unknown` |
| --- | --- | --- | --- | --- |
| Run evidence | Which scope the acting process was in | The kernel reader reported host, boot, cgroup and generation with the record | The scope is there and something of it was not seen whole | No scope, or one that contradicts another record |
| Target evidence | What the action was aimed at | The target is what the kernel resolved | The target is an argument as the process passed it: a relative path, a link, a name before resolution | No target could be read |

The record's overall `quality` stays, and it is the weaker of the two axes.
A reader that knows one quality keeps reading what it read.

The axes are one optional object, `evidence_quality`, with the members `run`
and `target`, on a host observation. A decision record carries none: an
approval is no observation of a process.

`partial` run evidence means one thing: the collector saw a part of the
scope and not all of it, for instance the cgroup with no generation. A
lifetime with no end and a loss over the interval are not run evidence of a
record. They are found from the lifetime and loss records, and lower the
relation and not the axis.

## Who may state an axis

Only a host collector of [`pasu-observe`](../crates/pasu-observe/AGENTS.md).
An axis on a record from an application, an SDK, a gateway or a sandbox is a
claim like its run identifier, and is not used: a missing host fact is never
filled from what a guest says of itself.

The same holds for the record as a whole. A record of version 4 from a
source that was not named as a host collector confirms nothing, whatever
quality and whatever axes it states: its membership is a candidate at most,
it is the cause of nothing that is confirmed, and no scope is compared with
it. Records of versions 1 to 3 are read as they always were.

A source is a string in the record, and a record can state any string.
Which sources are host collectors is named by the one who runs the
analysis, as the broker and the launcher are named in v0.5. The string alone
gives a record no trust.

## When the axes are used apart

Only for a record of the contract version that defines them, from a host
source named to the analysis, with both axes present and an overall quality
that is the weaker of the two. In every other case the v0.5 rule holds:

| Input | Rule |
| --- | --- |
| A record of contract version 1 to 3 | The one quality, as in v0.5. Its reading does not change |
| A new record with no `evidence_quality` | The one quality |
| A new record with one axis missing | Refused as invalid |
| Axes on a record of a source not named as a host collector | Ignored. The one quality, and never better than `partial` |

The overall quality is compared with the axes before either is used. With
`observed` above `partial` above `unknown`:

| Run | Target | Overall | Reading |
| --- | --- | --- | --- |
| Observed | Partial | Partial | Valid. The axes are used apart |
| Partial | Observed | Partial | Valid. The axes are used apart |
| Observed | Observed | Observed | Valid |
| Observed | Partial | Observed | Refused: the overall quality is above the weaker axis |
| Partial | Unknown | Partial | Refused, for the same reason |
| Observed | Observed | Partial | Accepted and read by the one quality. The axes are not used |
| Observed | Partial | Unknown | Accepted and read by the one quality. The axes are not used |

A record whose overall quality is above an axis claims more than its parts
and is refused whole. A record whose overall quality is below both the axes
claims less: nothing in it is raised, so it is kept, and it is read as a
record with one quality.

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

## The contract and the rules

Taken from the review of this page on the issue:

- The axes and the approval scope of
  [#168](https://github.com/CharmingGroot/pasu/issues/168) are one change of the
  reader, to contract version 4, made once with the two lock files. Each is
  designed on its own page. What a reader does with versions 1 to 3 does not
  change.
- Levels that use the axes come from rules with an identifier of their own.
  `pasu-correlation/2` keeps giving the v0.5 levels, and a stored result
  says which rules made it.

The reader of version 4 is that change. No package is added and no
dependency changes.

## What is shown, and what is not

Shown by this page and its data: the v0.5 levels of the eleven controls for
records of version 2, and that they are tied to the rules identifier.

Shown since the reader: the eight controls of [`controls/v4`](controls/v4),
two of them a record with observed axes from a source that was not named,
replayed by `pasu-correlation`, with an earlier record beside a record of
version 4 in one run, and the eleven controls of v0.5 replayed under their
own rules with a host collector named.

Not shown: a producer of the new records, a measurement on Linux, and a
replay of records of versions 1 and 3.

## Decisions

Recorded on the [issue](https://github.com/CharmingGroot/pasu/issues/193) and used above:

1. The rules are `pasu-correlation/3` and there is no option to choose.
   Records of versions 1 to 3 alone are analyzed under `pasu-correlation/2`.
   A replay that holds a record of version 4 states `/3`, and every earlier
   record in it keeps the reading it had: nothing it says is raised. A
   membership states whether its axes were read apart.
2. Host collectors are named with `--host-source`, which may be given more
   than once and has no default. Naming one rests on the path the input came
   by: a record of the same source name from an application is not raised.
3. A record that is not whole, or whose overall quality is above an axis, is
   refused where it is read and counted once as rejected. The replay is then
   not complete. Nothing the refused line says places a gap in a run.

[`controls/expected-v0.6.json`](controls/expected-v0.6.json) holds the levels of the
controls in [`controls/v4`](controls/v4) under `pasu-correlation/3`, with
whether each action was read by its axes or by its one quality.
