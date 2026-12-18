# Observations

Decision [#115](https://github.com/CharmingGroot/pasu/issues/115) keeps the
guard and analysis contracts independent. [pasu-events](../crates/pasu-events/README.md)
is an explicit workspace selection. Its wire version is independent of SemVer.

- Each JSON line has a 64 KiB limit. The identity is (source, id). Sources
  require adapter-assigned namespaces. Evidence contains an opaque reference.
  Identifiers are nonblank, at most 256 UTF-8 bytes and exclude control characters.
- Timestamps include a clock (Unix or time since boot), nanoseconds and positive
  precision. Use occurrence intervals for association and collection time for
  delivery. Reject overflow and unknown fields or versions.
- A trusted launcher supplies start and optional end records with distinct IDs,
  the same source, run claim and scope (host, boot, cgroup, generation). Use the
  latest possible start and earliest possible end. Match host observations in
  the half-open interval. Identify processes by host, boot, PID and start time.
- Confirm only one observed, fully contained match. An open end, partial quality
  or boundary overlap yields a candidate. Conflicts, missing scope, incomparable
  clocks and unknown quality yield unknown. No decision proves an action.
- Authenticate the source outside the library. Use the application constructor
  to strip supplied host identity, replace source with the adapter namespace and
  validate again. Never infer trust from an event kind or source string.
- Version 2 adds three optional fields, decided in
  [#152](https://github.com/CharmingGroot/pasu/issues/152). `parent` names the
  process that started this one and requires `process`. `target` is one of a
  tool name, a path of at most 4096 bytes, or an endpoint with host and port.
  `cause` names another record by source and ID and is a claim, not proof.
  Prompts, arguments, response bodies and reason text stay out.
- Readers accept versions 1 and 2. A version 1 record with a version 2 field
  is rejected. A version 1 record keeps its meaning: read and written again,
  it is the same JSON value with no version 2 field added. Key order and
  whitespace of the original text are not preserved. The
  application constructor strips `parent` with the rest of the host identity.
- Version 3 adds `approval` to a `decision`, decided in
  [#159](https://github.com/CharmingGroot/pasu/issues/159). A version 2
  reader refuses unknown fields, so a record that carries it cannot be
  version 2. A decision the rules made on their own has no `approval` and is
  still written as version 2.

  | Field | Meaning |
  | --- | --- |
  | `request_id` | The key the guard issued for the request. The `ask` and its answer carry the same one |
  | `response_kind` | `approved`, `denied`, `expired`, `cancelled`, `disconnected`, `error` or `unclassified`. Absent on the `ask` |
  | `actor_id` | The identifier of the credential that answered, as the approval server verified it |
  | `refusal` | `actor_unidentified` when the response approved and the guard denied because it named nobody |

  | `verdict` | Requires |
  | --- | --- |
  | `ask` | `request_id` only |
  | `allow` | `response_kind` `approved`, no `refusal` |
  | `deny` | A `response_kind`. `refusal` is present exactly when it is `approved` |

  `refusal` `actor_unidentified` and an `actor_id` never appear together:
  one of the two would be false. A guard has never written that pair. A
  reader refuses it like any other invalid record and does not repair it: in
  a record file the line is counted as rejected and the replay is incomplete,
  and in a journal the replay stops with an error that names the journal.
  Stored rows are not rewritten.

  The request key is not the provider's call identifier, which stays in
  `cause`, and not a credential. Two requests may share a call identifier and
  never share a key from one source. `actor_id` names a credential, not a
  person. An `ask` with no answer was cancelled, interrupted or lost: the
  record does not say which. The application constructor strips `approval`.
- Version 4 adds what was allowed and how well a host observation is known,
  decided in [#168](https://github.com/CharmingGroot/pasu/issues/168) and
  [#193](https://github.com/CharmingGroot/pasu/issues/193). It is read and
  replayed. No guard and no collector writes it yet.

  | Addition | On | Meaning |
  | --- | --- | --- |
  | Kind `authorization_scope` with `authorization` | A record of its own | What a guard allowed, for a run or for one call. See [the scope](approval-scope.md) |
  | Kind `authorization_revoked` with `revokes` | A record of its own | The issuer withdrew the scope it names by `(source, id)` |
  | `evidence_quality` | A host observation | `run` and `target`, each `observed`, `partial` or `unknown`. See [the axes](evidence-axes.md) |
  | `view` | A host observation | The mount namespace, by identifier and start, and the filesystem root a path was resolved in |

  The issuer of a scope and of a withdrawal is the source of the record, and
  the record's `(source, id)` is the reference others name. Both are whole
  statements: `observed`, with no scope of a process, no verdict, no target
  and no claimed run.

  | `authorization` | Rule |
  | --- | --- |
  | `level` | `run` or `call` |
  | `run` | Host, boot, cgroup and generation, all four. Required for a run scope. A call scope may leave it out and is then compared with nothing |
  | `decision` | The decision record, by `(source, id)`. Required for a call scope and absent on a run scope |
  | `asked`, `request_id`, `requested` | Whether an approval was asked for, its request key, and the target of the request. The last two only where `asked` is true |
  | `policy` | `semantics_version` 1, one to 64 `files` each with `layer` `default` or `user` and a `digest`, and `rule` with `file`, `index` and `name`, absent when the fallback judged |
  | `conditions` | `tool`, `host`, `path`, `period` and `program`, all five, each with a `state` |
  | `valid` | `clock`, `from_ns` and `until_ns`, with the start before the end |

  | `state` | Allowed for | Carries |
  | --- | --- | --- |
  | `not_specified`, `not_supported` | Every dimension | Nothing |
  | `unrestricted`, `forbidden` | Every dimension but `period` | Nothing |
  | `exact` | `tool`, `host` | `value` |
  | `exact` | `program` | `value`, an absolute path, and optionally `view` |
  | `suffix` | `host` | `value` that starts with a dot |
  | `prefix` | `path` | `value`, an absolute path with no `.` or `..`, and optionally `view` |

  A condition holds the fields of its state and no other. A state with no
  value is `{"state": ...}` alone: any field beside it is refused, as an
  unknown field is anywhere else.

  A `view` of a condition holds `host`, `boot`, `mount_namespace` with `id`
  and `start_ns`, and `root`, all of them. The overall `quality` of a record
  with `evidence_quality` is never above either axis.

  What is not whole is refused where it is read, like any other invalid
  record: a reference with an empty or missing part, a run with one of its
  four parts missing, a view with a part missing or of another type, one axis
  alone, an overall quality above an axis, a field of version 4 on a record
  of an earlier version or on another kind. A refused line is counted as
  rejected, the replay is not complete, and nothing is taken from it: not a
  run, not a time and not a withdrawal. What a valid record may leave out is
  read as absent, and the comparison reports it as not comparable.

  The application constructor refuses a scope and a withdrawal, and strips
  `evidence_quality` and `view` with the rest of the host identity.
- Readers accept versions 1 to 4 and refuse later ones. Read and written
  again, a record of any version is the same JSON value with no field of a
  later version added. To move a consumer, deploy a reader of the newer
  version before any writer of it reaches the store it reads: an earlier
  reader refuses the whole record, not the one field.
- A record states one fact and no cause. `cause` and a shared call identifier
  are references. [Evidence levels](observation.md#evidence-levels) lists what
  each kind establishes and which relations a reader may confirm.
- The replay example recognizes four-field audit decisions without assigning
  a run or inventing time. A failed replay has no path to change a verdict.

## Reading approvals back

`pasu-correlation` joins the `ask` and its answer, and `pasu-analyze replay`
prints the result.

- The join key is the record source and `approval.request_id`, and nothing
  else. A target, a call identifier and time never join two records.
- Once joined, the two records are compared. A `target` both carry must be
  equal, and so must a `cause`, source and identifier together. If either
  differs the request is reported as `approval_conflict` with the reason and
  every record of the key, and is not listed as an approval. A value only
  one of them carries is kept, with the record it was read from: absence is
  not disagreement.
- A key with more than one request or more than one answer is the same
  conflict with the reason `repeated`. The same record read twice is one
  record.
- Three things are separate fields: `outcome`, what the guard recorded;
  `response_kind`, how the request ended; and `actor_identified` with
  `refusal`, whether an approval behind it named anyone. An `allowed`
  outcome with nobody identified was recorded by a guard that did not require
  an approver. It is never presented as an identified approval.
- A request with no answer is `unanswered` and no reason is given for it.
  `answer_may_be_unread` is true on it when some input was not read: the
  answer may be among that input.
- Input is counted three ways. `records` were read. `legacy` are four-field
  audit lines, which lose nothing. An audit line is what the journal imports
  as one: an object of at most 64 KiB with exactly `layer`, `subject`,
  `verdict` and `reason`, each once, where `layer` and `subject` are
  non-blank strings, `verdict` is `allow`, `ask` or `deny` and `reason` is a
  string or null. Four fields with those names and any other content are
  not an audit line. A line is read as bytes up to its line feed, and the
  line feed with one carriage return before it is removed, once: the size
  limit applies to what is left, exactly as in the import. A second carriage
  return is part of the line. A line too long to be a record is one rejected
  line, and so is one that is not UTF-8. `rejected` are lines that are neither a
  record nor an audit line: not JSON, an unknown version or a record the
  contract refuses. `skipped` is `legacy` and `rejected` together. A replay
  with a rejected line or an evicted row is not `complete`.
- A decision whose `quality` is not `observed` and that carries no approval
  is reported as `partial_decision`, and the replay is not `complete`.

## OpenTelemetry GenAI spans

`pasu_observe::genai` reads `execute_tool` spans from an OTLP/JSON trace export.
It follows release 0.1.0 of
[semantic-conventions-genai](https://github.com/open-telemetry/semantic-conventions-genai/blob/v0.1.0/docs/gen-ai/execute-tool.md),
whose conventions are in development. Change the attribute names and this
section together when raising the version.

| Record field | Span value |
| --- | --- |
| `kind` | `tool_request`, for spans whose `gen_ai.operation.name` is `execute_tool` |
| `id`, `evidence` | Trace and span identifiers |
| `occurred` | Start time on the Unix clock. The precision is the span duration |
| `target` | `gen_ai.tool.name` |
| `cause` | Source `gen_ai.tool.call` and the value of `gen_ai.tool.call.id` |
| `claimed_run` | Resource attribute `pasu.run.id` |

- `gen_ai.tool.call.arguments` and `gen_ai.tool.call.result` are never read.
- Only registry names are read. A span that uses another spelling keeps its
  tool name and loses the fields it misnamed.
- The spans come from the application, so they carry no scope or process and
  the run is a claim. `pasu run --events` sets `pasu.run.id` for the command
  through `OTEL_RESOURCE_ATTRIBUTES`.

### Replaying an export file

`pasu-analyze replay --otlp-json FILE` reads a trace export from a local
file, decided in [#155](https://github.com/CharmingGroot/pasu/issues/155) and
[#194](https://github.com/CharmingGroot/pasu/issues/194). Nothing listens on a
network and neither a guard nor a collector runs.

| Property | Rule |
| --- | --- |
| Form | One OTLP/JSON object with `resourceSpans`, in UTF-8. A JSONL dump, binary protobuf and a stream are refused |
| Size | 16 MiB a file and 64 MiB for all files of one replay, checked before parsing. Over either, the replay fails |
| Source | Always `app.otlp`. The file cannot choose it, and that source cannot be named as a launcher or a broker |
| Collection time | `--otlp-collected-unix-ns`, required. An export does not record it. A span's time or the present moment is never used in its place. One time is given for every file of a replay. A time no record can hold is refused before any input is opened |
| Identity | Trace and span identifier. An exact repeat among the files is dropped and counted. Records that share the identifier and differ are a conflict, and none of them is used |
| Counts | Tool requests, other spans, rejected tool executions, malformed parts, duplicates and conflicts are reported apart, for all files and for each file under the path it was given by |
| Duplicates | `duplicates` of all files is every repeat dropped. A file's own `duplicates` is what that file holds more than once. `duplicates_between_files` is the rest: repeats of what another file holds, which belong to no one file. Conflicts are counted for all files only |
| Scope of the counts | Only what the files held. A record of source `app.otlp` read from a record file or a journal is in none of them, and an empty export changes no count. A repeat or a conflict between a file and another input is the analysis's to report |
| Structure | A part left out holds nothing. An entry of `resourceSpans`, `scopeSpans` or `spans` that is not an object, and a `scopeSpans` or `spans` that is not an array, is a malformed part: counted, and never read as an empty one |
| Completeness | A rejected tool execution or a malformed part was not read. `complete` is false, and the text form prints `INCOMPLETE`. A span of another kind is not a loss |
| Call identifier | A tool execution without `gen_ai.tool.call.id` is kept as it is. It is linked to no decision by its run, tool name or time |
| Order | The order the inputs are read in changes no count and no finding. Only the order of the per-file rows follows it |
| Errors | Name the file and the rule. Never a part of its content |

A replay of record files and journals alone prints no `otlp` section and is
otherwise what it was.

The counts of a replay of two files, the second repeating one tool execution
of the first and holding one without a start time. Paths and sizes are
examples:

```json
{
  "complete": false,
  "input": {
    "records": 1,
    "otlp": {
      "source": "app.otlp",
      "files": 2,
      "bytes": 1482,
      "tool_requests": 2,
      "other_spans": 0,
      "rejected": 1,
      "duplicates": 1,
      "duplicates_between_files": 1,
      "conflicts": 0,
      "malformed": 0,
      "inputs": [
        {"path": "first.json", "bytes": 512, "tool_requests": 1, "other_spans": 0,
         "rejected": 0, "malformed": 0, "duplicates": 0},
        {"path": "second.json", "bytes": 970, "tool_requests": 1, "other_spans": 0,
         "rejected": 1, "malformed": 0, "duplicates": 0}
      ]
    }
  }
}
```

A reader of this result keeps four things apart: what was not read
(`rejected`, `malformed`), what was read twice (`duplicates`), what
contradicts itself (`conflicts`, and the analysis's notes for a conflict with
another input), and what a record refers to (`cause` of a record, which is
absent when the span named no call).

[One real framework](experiments/genai-spans/README.md) was compared with
these rules. Two instrumentations of it export the tool execution span and
the tool name on their own, and neither puts `gen_ai.tool.call.id` on that
span without a line of extra code in the tool. A span without it is still a
tool request and cannot be joined to a decision by call. Other frameworks
are not established.
