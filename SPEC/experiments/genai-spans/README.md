# GenAI span experiment

A real agent framework's tool execution spans, compared with what
`pasu-analyze replay --otlp-json` reads. For
[#194](https://github.com/CharmingGroot/pasu/issues/194).

This directory is an experiment. Nothing here is a pasu feature, and it
covers one framework, two instrumentations and one tool call.

## What is here

| File | Role |
| --- | --- |
| `mock_provider.py` | A chat completions endpoint on loopback that asks for one tool call and then answers. Standard library only |
| `agent.py` | Runs one agent with one tool through the real framework and instrumentation, and writes the finished spans as OTLP/JSON |
| `sanitize.py` | Replaces message, instruction, argument and result values before an export is kept |
| `fixtures/` | The four exports of the run below, sanitized |
| `versions.json` | What the run used |

The framework and the instrumentation are real. The provider is the mock, so
no model and no external endpoint took part. `agent.py` writes the export
from the SDK's finished spans by the OTLP/JSON mapping; no collector wrote it.

## Result

One run each, on 2026-12-17, with the versions in `versions.json`.

| Field pasu reads | contrib-v2 | openllmetry | How it got there |
| --- | --- | --- | --- |
| A tool execution span | `execute_tool read_file` | `read_file.tool` | Instrumentation alone |
| `gen_ai.operation.name` = `execute_tool` | Yes | Yes | Instrumentation alone |
| `gen_ai.tool.name` | Yes | Yes | Instrumentation alone |
| Trace and span identifier, start and end time | Yes | Yes | SDK |
| Resource `pasu.run.id` | Yes | Yes | `OTEL_RESOURCE_ATTRIBUTES` alone |
| `gen_ai.tool.call.id` | **No** | **No** | Missing without extra code |
| `gen_ai.tool.call.id`, with `--call-id` | Yes | Yes | One line in the tool, see below |

| Replay of the fixture | Tool requests | Other spans | Rejected | Call reference |
| --- | --- | --- | --- | --- |
| `contrib-v2.json` | 1 | 7 | 0 | None |
| `contrib-v2-call-id.json` | 1 | 7 | 0 | `call_synthetic_1` |
| `openllmetry.json` | 1 | 4 | 0 | None |
| `openllmetry-call-id.json` | 1 | 4 | 0 | `call_synthetic_1` |

- **Without extra code the tool span carries no call identifier.** Both
  instrumentations put the identifier only inside message attributes of the
  model spans. Those hold conversation content and are never read. Such a
  tool request names its tool and its run claim and cannot be joined to a
  guard decision by call.
- **The extra code is one line in the tool.** The framework hands a tool its
  call identifier (`ToolContext.tool_call_id`), and writing it on the current
  span puts it on the tool execution span under both instrumentations. This
  changes agent source, which pasu does not require anywhere else.
- Both instrumentations export tool arguments and results by default. pasu
  reads neither, and the fixtures hold neither.
- Nothing here confirms a run or a cause. Every field is the application's
  claim.

## Not covered

- Other frameworks, other instrumentations, streaming, several tool calls,
  nested agents, failed tools and hosted tools.
- An export written by a collector's file exporter.
- A real model or provider.
- The proxy and `traceparent`: `pasu-proxy` neither reads nor writes it
  today, so there is no mapping to compare yet. Sending is
  [#171](https://github.com/CharmingGroot/pasu/issues/171).

## Run it again

Needs network access to install, and nothing afterwards.

```sh
python3 -m venv /tmp/genai-a
/tmp/genai-a/bin/pip install openai-agents==0.27.0 opentelemetry-sdk==1.46.1 \
  opentelemetry-instrumentation-openai-agents-v2==0.1.0
python3 SPEC/experiments/genai-spans/mock_provider.py 18081 &
OTEL_RESOURCE_ATTRIBUTES=pasu.run.id=run-1 \
  /tmp/genai-a/bin/python SPEC/experiments/genai-spans/agent.py 18081 /tmp/trace.json
python3 SPEC/experiments/genai-spans/sanitize.py /tmp/trace.json /tmp/fixture.json
pasu-analyze replay --otlp-json /tmp/fixture.json --otlp-collected-unix-ns 1800000000000000000
```

For the other instrumentation install
`opentelemetry-instrumentation-openai-agents==0.64.1` in a second environment
in place of the `-v2` package: the two share a module name. Add `--call-id`
to `agent.py` for the extra line. Identifiers and times differ on every run.

`cargo test -p pasu-analyze --test otlp` replays the four fixtures and checks
the second table.
