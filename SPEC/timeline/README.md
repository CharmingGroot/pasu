# Timeline scenes

Synthetic records and the state a run timeline shows for each, for
[#149](https://github.com/CharmingGroot/pasu/issues/149). The console's run view (`/runs` of `pasu-ui`)
shows them, from the report alone.

```sh
pasu-analyze replay --events run.jsonl --journal journal.db --format json > report.json
pasu-proxy --policy rules.yaml --upstream URL --ui 127.0.0.1:8789 --timeline-report report.json
```

The proxy analyzes nothing and opens no record file. It reads the report
file again for each page, up to 32 MiB. A file that is missing, too large or
no report gives a page that says the report could not be read, and no run:
neither the last report read nor an empty list. At startup such a file stops
the proxy before anything listens. Only a regular file is read: the path
is opened without waiting and the open file is asked what it is, so a FIFO
or a directory is refused at once, at startup and for each page. A report of
exactly 32 MiB is read and one byte more is not. Reading and parsing run off
the threads that serve requests, at most two at a time.

- `expected.json` lists the scenes. A scene names its records and the state
  each run, action and approval is shown in.
- Five scenes reuse the [attribution controls](../controls/README.md). Two
  have records of their own in `inputs/`, in the form the controls use.
- `cargo test --locked -p pasu-analyze --test timeline` replays every scene
  with `pasu-analyze` and compares what the report gives with `expected.json`.
  `cargo test --locked -p pasu-correlation --test unlinked` holds the rules
  of the two lists.
- The same test replays all scenes at once, each under names of its own, and
  holds that every run keeps the state its scene has alone. That report is
  `crates/pasu-ui/examples/timeline-report.json`, which the console's demo
  and `cargo test --locked -p pasu-ui --test timeline_e2e` read.

## States

A state is a word on the screen, never a colour alone.

| What | States | From the report |
| --- | --- | --- |
| Run membership of an action | `confirmed`, `candidate`, `unknown` | `incidents[].memberships[].level` |
| Cause of an action | `confirmed`, `candidate`, `unknown`, with every call it may be | `incidents[].causes[].level` and `calls` |
| End of a run | `recorded`, `no_end_record` | An `open_run` note for the run |
| Collection gap | A marked interval, apart from an interval with no records | `gaps[]`: the record, its evidence and the interval it holds, on its own clock |
| Tool request that names no call | `not linked`, once, under no run, with the run it claims shown as a claim | `unlinked_tool_requests[]` |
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
| `span-without-a-call-id` | An exported tool execution that names its run and no call, and a decision for the same tool | The run, with no action and no cause. The span once as `not linked`, reason `missing_call_id`, under no run and linked to no decision |
| `run-without-an-end-record` | A run whose launcher wrote no end | End `no_end_record`, result `incomplete`, the action `candidate` |
| `collection-gap` | Kernel records lost over the action | A marked gap over the interval its record holds, end `recorded`, result `incomplete`, the action `candidate` |

## What the screen reads

The screen reads the report and nothing else. It does not open a record file
again, and it takes no time from the text of an identifier.

- **A tool request that names no call** is in `unlinked_tool_requests`, once,
  after repeats were dropped and conflicts left out. It carries its record,
  source, evidence, tool, time with clock and precision, quality, the run it
  claims if any, and the reason `missing_call_id`. Arguments and results are
  never there. Its run, tool and time link it to no decision. Naming no call
  is not a loss: the result stays `complete`. A span that was rejected or is
  in conflict is a loss or a conflict, and is no entry here.
- **A gap** is in `gaps` with the interval its record holds. The end of a
  run and the completeness of the result are states of their own: a run can
  have an end record and a result that is `incomplete`.
- **An approval carries no run.** It is shown apart from runs until a record
  says which run asked.
- Both lists are left out when they have no entry. A missing list is an
  empty one.
- **`record_index`** gives, for every record the report read, its kind, its
  time with clock and precision, its quality and its evidence. The screen
  orders a run's requests, decisions and actions by it. Times of different
  clocks are shown in sections of their own and are not compared. A key two
  differing records share has no entry.

## What a relation rests on

Each action of a run opens to its evidence, closed until asked for and
opened with the keyboard like any disclosure:

- the action's own record, with its source, quality and time,
- the rule that places it in the run and the record that rule used,
- the rule of the cause and the record it used,
- every candidate that stays, each with the record that names it,
- every candidate that was set aside, with the reason in words: it belongs
  to another run, its run was not recorded, or it lies outside the worker
  that acted. A reason this console does not know is shown as it is.

The source of a record is the `source` its entry in `record_index` states. A
key is one string in which either part may hold a slash, so no source is cut
out of a key: a report that states none shows `source not stated`. A record
that is not in `record_index` is said to be missing, and a quality the report
does not give is `not recorded`. Two records whose keys are the same string
have no entry, so neither is shown as the other. When a run holds two records
under one key, each is shown with membership and cause `not determined` and
without its evidence: the report does not say which is whose, and the first
one found is not taken. The list counts no cause of such a record as
confirmed. A report that names records by source and identifier apart is
followed in [#120](https://github.com/CharmingGroot/pasu/issues/120).

## Integrity of what is shown

Every scene here is replayed from record lines alone, with no check of the
file. The screen says so.

A check is of the rows one journal chained, read together with them. It is
shown for those rows and for no others.

| What the report holds | Shown |
| --- | --- |
| No check: a replay of record lines | `not verified` |
| A journal's chain check, intact, with every replayed row in the chain and no other input | `matches itself`, over all rows |
| The same with rows written before the chain | `partly checked`: the rows replayed, the rows in the chain that match, and the rows from before the chain as not verified |
| A journal that holds no chain | `not verified`, with the rows replayed |
| A chain that does not verify | `does not verify`, with the finding and the rows before the break that match |
| A journal beside record lines or an OTLP/JSON file | `partly checked`: the journal's rows as above, and the other input as not verified |
| A check whose counts are missing, disagree or cannot be added up | `range of the check unknown`, and nothing is taken as verified |

A whole match is said only when every count it rests on is in the report and
they agree: the rows replayed, the rows in the chain and the rows from before
it for each journal, and the records, audit lines and rejected lines of the
input. A count that is missing is not a zero. A verdict that disagrees with
its finding, more rows counted than were replayed, more journal rows than
were read, and a sum past the last number are each a report that cannot be
relied on for this, on the list and on a run's page alike.

Each journal has a line of its own, and one journal's check says nothing of
another's rows. No anchor is compared in a replay, so every page says that a
rewrite of a whole file cannot be ruled out. `anchored` and `comparison held`
are not shown until a report carries the range such a check covered.

## Times

A time is shown as the interval its record holds, on its clock:
`boot [6003000, 6004000) ns` for `ns` 6003000 and `precision_ns` 1000. A
value with no clock, no start, a precision of zero or none, or an end past
the last number is shown as `time not usable` and never as a moment. Gaps,
requests, decisions and actions are shown the same way. Times of different
clocks stay in sections of their own.

A screen does not read the whole of a live store again and again to keep
this current. It shows the check it was given and when that check was made.
