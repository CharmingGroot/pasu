# Dedicated worker experiment

Preparation for [#167](https://github.com/CharmingGroot/pasu/issues/167), following its
[decision](https://github.com/CharmingGroot/pasu/issues/167#issuecomment-7761833931). The question is how far a tool
call can be tied to what a process did **without changing agent source**,
when only the command that starts the tool server may be configured.

This directory is an experiment. Nothing here is a pasu feature, and no
default of pasu changes because of it.

## What is here

| File | Role |
| --- | --- |
| `server.py` | A stdio tool server with one tool, on the standard library. `--mode shared` runs the tool in the server process. `--mode dedicated` starts one worker process per call and can write broker records |
| `worker.py` | The one synthetic tool: open a marker file under a given directory and hold it. It takes a marker name and no command |
| `client.py` | A test client. It starts the server named in a configuration file, so the shared and the dedicated path differ in configuration only |
| `test_experiment.py` | What can be shown without privileges |
| `versions.json` | The versions the real run is pinned to |
| `sdk_server.py` | A tool server on the official MCP Python SDK, with one tool that holds and reports where it ran |
| `sdk_measure.py` | Two calls on one stdio session with the SDK's own client, measured |
| `test_sdk_measure.py` | The measurement as checks. Skipped where the SDK is not installed |
| `cgroup_measure.py` | Two calls at once with each worker under its own `pasu run`, and the shared control. Privileged Linux |
| `test_cgroups.py` | The refusals, which run anywhere, and the measurement, which is skipped without privileged Linux |

`server.py` is a stand-in that speaks newline-delimited JSON-RPC with
`initialize`, `tools/list` and `tools/call`. It is not an MCP implementation.
The real run replaces `client.py` with the official MCP Python SDK client and
keeps the same configuration file.

## Shown so far, without privileges

```sh
python3 SPEC/experiments/dedicated-worker/test_experiment.py
```

| Claim | Shared | Dedicated |
| --- | --- | --- |
| Two calls are open at once on one connection | Yes | Yes |
| Answers leave in reverse order of the requests | Yes | Yes |
| Processes that ran the two calls | One | Two |
| A broker record per worker, with start, end and exit | Not applicable | Yes |
| The broker's request key differs from the transport request identifier | Not applicable | Yes |
| Tool arguments in the broker records | Not applicable | None |

The call is not serialized: the slow call is sent first and answered last.

## Measured with the official SDK

`sdk_measure.py` uses the SDK's own `Client` and `MCPServer` and no stand-in.
The SDK is no dependency of this repository, and CI does not install it: the
checks are skipped there. Run them where the SDK is installed:

```sh
python SPEC/experiments/dedicated-worker/test_sdk_measure.py -v
```

Measured on Linux 7.0 arm64 with Python 3.14.4 and `mcp` 2.3.0, three runs
with the same result:

| Question | Result |
| --- | --- |
| Are two calls open at once on one stdio session? | Yes. The slow call was sent first and both ran over the same interval |
| In which order do the answers leave? | The fast call first, then the slow one |
| How many processes ran the two calls? | One: the server process |
| What does the server see to tell the requests apart? | A number the client gives within its session, here 2 and 3. That they follow each other is what this run observed: with other messages in between they do not |
| By default, does anything the caller chose reach the server besides the tool's arguments? | No. The request metadata holds the SDK's own entries under `io.modelcontextprotocol/` and nothing else |
| With `meta` given to `call_tool`, does it reach the server? | Yes. A synthetic key arrived with both calls |

So with the SDK as it is, what the server process does while two calls are
open belongs to neither call in particular, and the request identifier is a
number of the session and not a model's call identifier. This is the shared
path. It says nothing yet of a dedicated worker, of a cgroup or of an
approval.

A caller can send a value of its own as request metadata, and the server
receives it. That is a way for a caller to state something, not evidence of
it: the value is the caller's claim, like a call identifier an application
exports. Nothing here raises it to a link with an approval or with a model's
call, and no model or approval path was run.

## Measured with a cgroup for each worker

With `--launch` the dedicated server starts every worker through a launcher,
here `pasu run`: a cgroup of its own, an egress filter of its own and records
of its own, with the broker's request key as the run identifier. The server
gives the request to the worker only after it has seen, in the cgroup the
launcher named, exactly one process, which is the worker and which says of
itself that it is in that whole path. Two workers in one cgroup, and a
cgroup whose path only ends the same, are refused. When the answer comes,
the process that answered must be the one that was seen. Until then the worker has been
told nothing. A launcher puts its child in the cgroup before it starts the
worker there, so the cgroup is looked at until it holds the worker alone or
the time is up.

```sh
sudo PASU_E2E_KERNEL=1 PASU_BIN=... PASU_ANALYZE_BIN=... PASU_POLICY=... \
    python SPEC/experiments/dedicated-worker/test_cgroups.py -v
```

Measured on Linux 7.0 arm64, twenty runs with the same result. The records
were replayed with `pasu-analyze replay --launcher pasu.run`:

| Question | Dedicated, one `pasu run` per worker | Shared, the server under one `pasu run` |
| --- | --- | --- |
| Were both calls open at once, by the intervals the calls report? | Yes | Yes |
| Runs recorded | Two, named by the two request keys | One |
| The open of marker `a` | In the run of call 1 only | In the server's run |
| The open of marker `b` | In the run of call 2 only | In the same run |
| Level of that run membership | `candidate`, rule `not_fully_bounded` | `candidate`, rule `not_fully_bounded` |
| A call named as the cause | None | None |
| Placement seen before the request was given | Yes, for both workers, in two cgroups | Not applicable |

So with one worker per call, the two calls' file opens are recorded apart, in
two runs that do not mix, and each run is tied to one tool request by the
broker's own key. On the shared path both opens are in one run and nothing
says which call made which. On neither path is a model's call named: there
is no model here, and a tool request is not a model's approval.

A worker whose placement cannot be seen is refused and told nothing:

| Launcher | Result |
| --- | --- |
| Names no cgroup | Refused |
| Names a cgroup that holds nothing | Refused |
| Names a cgroup that holds something else than the worker | Refused |
| Names a cgroup that holds two workers | Refused |
| Names a cgroup whose path only ends like the worker's | Refused |

## Not shown, and not claimed

- **A confirmed membership.** The open of a marker is a `candidate` member of
  its run on both paths, by the rule `not_fully_bounded`. What would make it
  `confirmed` is not examined here.
- **Egress limits on a worker.** Every worker's launcher attaches its own
  egress filter. A connection a worker is denied is not exercised: the tool
  opens a file and connects to nothing.
- **A worker that leaves its cgroup, a child that stays behind, a worker
  reused for a second request, and a request cancelled before it runs.**
- **A broker that fails between the check and the request.**
- **The real client on the dedicated path.** The SDK's client and server
  are measured above on the shared path. The SDK's client against the
  dedicated `server.py`, with one worker per call, is not run yet.
- **The link from a model's approval to the tool request.** There is no
  model. A transport request identifier is scoped to one session and is not a
  model's call identifier. Until a trusted mapping is delivered, the result is
  "tool request to worker" only, and no output of this experiment may say that
  a model approval was confirmed.
- **Approval reference.** The request key of [#159](https://github.com/CharmingGroot/pasu/issues/159) is not used: no
  approval path runs here.

## Broker records

Written with `--records`, one JSON object per line. They are versioned and
belong to this experiment. They are not `pasu-events` records and no public
event kind is added for them.

| Field | Meaning |
| --- | --- |
| `version` | 1 |
| `session` | The broker session, random per server start |
| `kind` | `worker_start` or `worker_end` |
| `request` | The broker's own request key: session and a sequence number |
| `pid` | The worker process |
| `at_ns` | Unix time in nanoseconds |
| `exit` | The worker's exit status, on `worker_end` |

Still to add for the privileged run: the worker's cgroup and generation, the
host and boot session, the process start time on the boot clock, the parent
run and the reason for a missing end.

## Next steps

1. With approval, install the pinned SDK in the isolated Linux environment
   and repeat the concurrency check with its client.
2. Create two sibling cgroups under a test scope. Attach a guard and an
   observation instance to each and verify both before the first action.
3. Run the shared and the dedicated path, and record for each: concurrent
   requests, workers started and ended, correct links, cross links, unknown,
   lost records, start delay and cleanup.
4. Stop and report where a step cannot be shown. A failure is a result.
