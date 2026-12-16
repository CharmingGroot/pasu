"""Run one agent with one tool against the mock provider and write the spans
the instrumentation produced as an OTLP/JSON trace export.

Usage: agent.py <mock port> <output file> [--call-id]

The agent framework and the instrumentation are real. The provider is the
mock, and the export file is written here from the SDK's finished spans by
the OTLP/JSON mapping (hexadecimal identifiers, 64-bit integers as strings),
not by a collector.
"""
import asyncio
import json
import sys

from agents import (
    Agent,
    OpenAIChatCompletionsModel,
    Runner,
    function_tool,
    set_trace_processors,
)
from agents.tool_context import ToolContext
from openai import AsyncOpenAI
from opentelemetry import trace
from opentelemetry.instrumentation.openai_agents import OpenAIAgentsInstrumentor
from opentelemetry.sdk.resources import Resource
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import SimpleSpanProcessor, SpanExporter, SpanExportResult


class Collect(SpanExporter):
    def __init__(self):
        self.spans = []

    def export(self, spans):
        self.spans.extend(spans)
        return SpanExportResult.SUCCESS

    def shutdown(self):
        pass


def any_value(value):
    if isinstance(value, bool):
        return {"boolValue": value}
    if isinstance(value, int):
        return {"intValue": str(value)}
    if isinstance(value, float):
        return {"doubleValue": value}
    if isinstance(value, (list, tuple)):
        return {"arrayValue": {"values": [any_value(v) for v in value]}}
    return {"stringValue": str(value)}


def attributes(mapping):
    return [{"key": key, "value": any_value(value)} for key, value in (mapping or {}).items()]


def otlp_json(spans):
    resources = {}
    for span in spans:
        key = id(span.resource)
        scope = span.instrumentation_scope
        entry = resources.setdefault(key, (span.resource, {}))
        scoped = entry[1].setdefault((scope.name, scope.version), [])
        context = span.get_span_context()
        item = {
            "traceId": format(context.trace_id, "032x"),
            "spanId": format(context.span_id, "016x"),
            "name": span.name,
            "kind": span.kind.value + 1,
            "startTimeUnixNano": str(span.start_time),
            "endTimeUnixNano": str(span.end_time),
            "attributes": attributes(span.attributes),
        }
        if span.parent is not None:
            item["parentSpanId"] = format(span.parent.span_id, "016x")
        scoped.append(item)
    return {
        "resourceSpans": [
            {
                "resource": {"attributes": attributes(resource.attributes)},
                "scopeSpans": [
                    {"scope": {"name": name, "version": version or ""}, "spans": items}
                    for (name, version), items in scopes.items()
                ],
            }
            for resource, scopes in resources.values()
        ]
    }


@function_tool
def read_file(path: str) -> str:
    """Read a file."""
    return "synthetic-result"


@function_tool(name_override="read_file")
def read_file_with_call_id(context: ToolContext, path: str) -> str:
    """Read a file."""
    # Extra instrumentation: the framework hands the tool its call
    # identifier, and the tool writes it on whatever span is current.
    trace.get_current_span().set_attribute("gen_ai.tool.call.id", context.tool_call_id)
    return "synthetic-result"


async def main(port, out, extra):
    collect = Collect()
    # Resource.create reads OTEL_RESOURCE_ATTRIBUTES, where `pasu run` puts
    # the run claim.
    provider = TracerProvider(resource=Resource.create())
    provider.add_span_processor(SimpleSpanProcessor(collect))
    trace.set_tracer_provider(provider)
    # Drop the framework's own exporter, which would call its vendor.
    set_trace_processors([])
    OpenAIAgentsInstrumentor().instrument(tracer_provider=provider)

    client = AsyncOpenAI(base_url=f"http://127.0.0.1:{port}/v1", api_key="synthetic")
    agent = Agent(
        name="synthetic-agent",
        instructions="Use the tool.",
        tools=[read_file_with_call_id if extra else read_file],
        model=OpenAIChatCompletionsModel(model="synthetic-model", openai_client=client),
    )
    result = await Runner.run(agent, "read the file")
    provider.force_flush()
    with open(out, "w", encoding="utf-8") as file:
        json.dump(otlp_json(collect.spans), file, indent=1)
    print(f"final output: {result.final_output!r}, spans: {len(collect.spans)}")


if __name__ == "__main__":
    asyncio.run(main(int(sys.argv[1]), sys.argv[2], "--call-id" in sys.argv[3:]))
