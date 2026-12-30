# Rules over a run

`pasu-analyze` built with the `rules` feature evaluates an operator's
[chainette](https://github.com/CharmingGroot/chainette) rules over the records
of each run. Tracked in [#228](https://github.com/CharmingGroot/pasu/issues/228).

```sh
cargo run -p pasu-analyze --features rules -- \
  replay --events run.jsonl --rules SPEC/examples/run-rules.yaml --format json
```

A match is a reading of records and no evidence of its own. It raises no
[evidence level](observation.md#evidence-levels), names no cause for
`causes`, does not touch `complete` and reaches no guard. The
[rule reference](https://github.com/CharmingGroot/chainette/blob/v0.6.0/docs/RULES.md)
describes the format. The engine is pinned to 0.6.0, and the report names it.

## What a rule sees

| Rule field | Content |
| --- | --- |
| `kind` | `process_start`, `file_access`, `connect_attempt` or `transfer` |
| `entity` | The process, by its number and start time. A reused number is another process. |
| `path` | The path of a file or an executable, as recorded |
| `host`, `port` | The destination of a connection. `port` is a number. |
| `call` | The tool call, only where a worker lifetime confirmed it |
| Link `spawned` | From a process to one it started, by the records of the run |

- Each run is evaluated by itself. No match contains records of two runs, and
  no rule can ask for one.
- Only host records the analysis placed in the run are used, on the boot
  clock. Tool requests, decisions and approvals are on another clock or name
  no process, and are not compared with them.
- A rule cannot compare a path or a host with a fixed text. A
  [classification](#classification) can, and gives the record a tag.
- A rule file is read before any input. A faulty one, a file over 1 MiB, a
  link other than `spawned` or a group ends the program with an error.
- `valid` is an error as well. The records are on the boot clock, so a period
  of dates would leave a rule without a match and without a notice.

## Classification

`--classify` takes one [moldette](https://github.com/CharmingGroot/moldette)
configuration, which gives records tags and values before the rules:

```sh
cargo run -p pasu-analyze --features rules -- \
  replay --events run.jsonl \
  --classify SPEC/examples/run-classification.yaml \
  --rules SPEC/examples/run-labelled-rules.yaml
```

It reads one JSON object per record with `kind`, and `path` or `host` and
`port`, as the table above describes them.

| Schema field | Result |
| --- | --- |
| `tag` | A tag, or one for each item when the field is a list |
| Any other | A value of that name: `int` and `float` as a number, `string`, `bool` and `ip` as a text |

- A classification only adds. The names `kind`, `entity`, `path`, `host`,
  `port` and `call` are refused, so no configuration can replace what the
  analysis gave or hide a record from a rule.
- A record without a tag is classified. One the configuration cannot read, or
  that lacks a required field, is counted in `unclassified`, keeps its kind
  and makes the matches of the run candidates.
- `backtrack_steps`, lists other than `tag` and `timestamp` fields are errors.
- A pattern compares the path as it was recorded. A relative path, a link or
  `..` can name a file that no pattern describes, so a missing tag is no
  evidence that the file was not opened.
- The engine is pinned to 0.28.0. `moldette check` and `moldette explain`
  test a configuration outside of pasu.

## Levels

A match is `matched` or `candidate`. It is a candidate for any reason in `why`:

| Reason | Meaning |
| --- | --- |
| `membership_not_confirmed` | A record it rests on is a member of the run as a candidate. Opens recorded by `pasu run --watch-path` are, because their path is not resolved. |
| `run_incomplete` | The run is incomplete |
| `records_lost` | A collection gap touches the run, also where it overlaps no record |
| `records_not_used` | Records in conflict or refused by the contract. Which run they were about is not known. |
| `records_left_out` | Members without a process or on another clock |
| `input_incomplete` | Part of the input was not read |
| `records_not_classified` | The classification could not read a record of the run |
| `order_not_resolved` | Two of its records could have occurred in either order |

The engine compares whole milliseconds, so two records of one millisecond are
in order for it. The same holds for the bounds of a time limit: they are exact
to a millisecond. A match of a rule over the events of other rules inherits
their reasons.

A rule with `cause` gives an entry in `groups`. The records name no such
cause, so it is always a candidate, and one without a record has an empty list.

## Report

`rule_findings` is present only with `--rules`:

| Key | Content |
| --- | --- |
| `engine`, `rules` | The engine and every rule with its version |
| `classifier` | The classification engine with the name and version of the schema, or null |
| `disabled` | Rules with `enabled: false`. They were not evaluated. |
| `runs[].evaluated`, `candidates`, `left_out` | Members given to the engine, how many of them are candidates, and members it was not given |
| `runs[].unclassified`, `tags` | Records the classification could not read, and how many records have each tag |
| `runs[].findings` | Every event a rule created: the rule, its version, the process, the records of each pattern, `used` when another rule took it, `level` and `why` |
| `runs[].groups` | What `cause` rules put together |
| `runs[].pending` | Matches in a run with no end that a later record could prevent |
| `runs[].skipped` | Rules over `--rule-comparisons`, and rules that use them. They have no result, which is not the same as no match. |
| `runs[].excluded` | Matches an exception in a rule file left out: the rule, the reason and the records |
| `runs[].warnings` | What the engine reports about rules that could not match |

The same records and rules give the same report, whatever the order of the
records, the rule files or repeats.
