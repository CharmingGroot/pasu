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

## Not shown, and not claimed

- **Kernel observation.** Whether the open of each marker file is observed and
  attributed to the right worker needs the guard and privileged Linux. The
  expected result for the shared path is that both answer keys give the same
  records, so no call may be confirmed.
- **Cgroup placement.** A worker is started as a plain child process here.
  The decision calls for two sibling cgroups under a test scope, each with
  its own guard and observation instance, checked before the worker's first
  action. Nothing here creates a cgroup.
- **Egress limits on a worker.** Not attached, not tested.
- **The real client.** The MCP Python SDK is not installed. Whether its
  client keeps two calls open on one stdio session is to be shown with the
  SDK itself, not with `client.py`.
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
