"""Measure what the official MCP Python SDK does with two calls on one
stdio session. Part of #167. Needs the `mcp` package of `versions.json`.

    python sdk_measure.py            # prints one JSON object

It answers, for the SDK's own client and server and no stand-in:

- whether two calls are open at once on one session,
- whether answers may leave in another order than the requests,
- whether the two calls ran in one process,
- what identifier the server saw for each request, and whether anything the
  caller chose reached the server besides the tool's own arguments.

Nothing here observes a kernel, places a process in a cgroup or approves
anything. The labels are synthetic and no model takes part.
"""

import asyncio
import importlib.metadata
import json
import pathlib
import sys
import time

from mcp import Client, StdioServerParameters

SERVER = pathlib.Path(__file__).with_name("sdk_server.py")
SLOW, FAST = 0.6, 0.05
# A synthetic key under a reserved example domain. Its value says nothing.
PROBE = "example.org/probe"


def structured(result):
    """The tool's own object, however this SDK version carries it."""
    value = getattr(result, "structured_content", None) or getattr(result, "structuredContent", None)
    if isinstance(value, dict):
        return value.get("result", value)
    for block in result.content:
        text = getattr(block, "text", None)
        if text:
            return json.loads(text)
    raise ValueError("the tool returned nothing to read")


async def measure(meta=None):
    """Two calls on one session. With `meta`, each call also sends it as
    request metadata, which the protocol lets a caller add."""
    params = StdioServerParameters(command=sys.executable, args=[str(SERVER)])
    order = []

    async def call(client, label, seconds):
        sent = time.monotonic_ns()
        more = {"meta": meta} if meta is not None else {}
        result = await client.call_tool("hold", {"label": label, "seconds": seconds}, **more)
        order.append(label)
        return {"sent_ns": sent, **structured(result)}

    async with Client(params) as client:
        # The slow call is sent first.
        slow = asyncio.create_task(call(client, "slow", SLOW))
        await asyncio.sleep(0.01)
        fast = asyncio.create_task(call(client, "fast", FAST))
        a, b = await slow, await fast
    return {
        "sdk": importlib.metadata.version("mcp"),
        "python": sys.version.split()[0],
        "calls": [a, b],
        "answered_in_order": order,
        "open_at_once": a["started_ns"] < b["ended_ns"] and b["started_ns"] < a["ended_ns"],
        "one_process": a["pid"] == b["pid"],
        "request_ids": [a["request_id"], b["request_id"]],
        "request_ids_differ": a["request_id"] != b["request_id"],
        "meta_keys": [a["meta_keys"], b["meta_keys"]],
    }


if __name__ == "__main__":
    print(json.dumps({
        "default": asyncio.run(measure()),
        "with_meta": asyncio.run(measure({PROBE: "synthetic"})),
    }, indent=2))
