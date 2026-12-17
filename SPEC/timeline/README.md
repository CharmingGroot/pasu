# Timeline scenes

Synthetic records and the state a run timeline shows for each, for
[#149](https://github.com/CharmingGroot/pasu/issues/149). This is the first
part of that work: what the screen must say, before a screen reads anything.
No screen exists yet.

- `expected.json` lists the scenes. A scene names its records and the state
  each run, action and approval is shown in.
- Five scenes reuse the [attribution controls](../controls/README.md). Two
  have records of their own in `inputs/`, in the form the controls use.
- `cargo test --locked -p pasu-analyze --test timeline` replays every scene
  with `pasu-analyze` and compares what the report gives with `expected.json`.

## States

A state is a word on the screen, never a colour alone.

| What | States | From the report |
| --- | --- | --- |
| Run membership of an action | `confirmed`, `candidate`, `unknown` | `incidents[].memberships[].level` |
| Cause of an action | `confirmed`, `candidate`, `unknown`, with every call it may be | `incidents[].causes[].level` and `calls` |
| End of a run | `recorded`, `no_end_record` | An `open_run` note for the run |
| Collection gap | A marked interval, apart from an interval with no records | A `gap` note |
| Approval | Outcome and approver, listed apart from every run | `approvals[]` |
| Result | `complete`, `incomplete` | `complete` |

A run with `no_end_record` is not shown as ended, as succeeded or as failed.
A candidate with two calls is shown with both, and neither is picked.

## Scenes

| Scene | Records | Shown |
| --- | --- | --- |
| `two-concurrent-runs` | Two overlapping runs contact one destination at one time | Two runs. Each action under its own run, membership `confirmed`, cause `candidate` with that run's one call. No action under both |
| `dedicated-workers` | A broker starts one worker for each call | Both actions `confirmed` for run and for cause, one call each |
| `shared-worker` | Two calls, one shared worker, one file open | Membership `candidate`, cause `candidate` with both calls |
| `approval-without-a-run` | A guard's ask and an approver's answer, and no run | No run. The approval with its outcome and approver, under no run |
| `span-without-a-call-id` | An exported tool execution that names its run and no call, and a decision for the same tool | The run, with no action and no cause. The span is linked to no decision |
| `run-without-an-end-record` | A run whose launcher wrote no end | End `no_end_record`, result `incomplete`, the action `candidate` |
| `collection-gap` | Kernel records lost over the action | A marked gap, result `incomplete`, the action `candidate` |

## What the report does not give yet

- **A span without a call identifier is in no part of the report.** It is
  read and counted in `input.records`, and no incident lists it. A screen
  that reads the report alone cannot show it as an observation of its own.
  `expected.json` names it under `not_in_the_report`, and the test holds
  that this is so, so the gap is closed on purpose and not by accident.
- **An approval carries no run.** It is shown apart from runs until a record
  says which run asked.

## Integrity of what is shown

Every scene here is replayed from record lines alone, with no check of the
file. The screen says so.

| What was checked, over the same rows the screen shows | Shown |
| --- | --- |
| Nothing: a replay of record lines | `not verified` |
| `verify` found the pair or the chain intact, with no anchor | `matches itself`, up to the last row checked |
| `verify` compared an anchor and it matches | `anchored` up to the anchor's row, `not anchored` after it |
| The read was not stable, and `verify` gave `not_compared` | `comparison held`, and no range is shown as anchored |
| A check of other rows than the screen shows | `not verified` |

A screen does not read the whole of a live store again and again to keep
this current. It shows the check it was given and when that check was made.
