"""A tool server on the official MCP Python SDK, for the real run of #167.

One tool, `hold`: it holds for a given time and says which process ran it,
when, and which request identifier the server saw. It opens no file and runs
no command. `server.py` in this directory is the stand-in on the standard
library; this file is the SDK's own server and is measured apart from it.
"""

import os
import time

from mcp.server.mcpserver import Context, MCPServer

server = MCPServer("pasu-167-sdk-measure")


@server.tool()
async def hold(label: str, seconds: float, ctx: Context) -> dict:
    """Hold for `seconds` and report where and when this call ran."""
    import anyio

    started = time.monotonic_ns()
    await anyio.sleep(seconds)
    return {
        "label": label,
        "pid": os.getpid(),
        "started_ns": started,
        "ended_ns": time.monotonic_ns(),
        # What the server was given to tell this request from another.
        "request_id": str(ctx.request_id),
        # The names of what the caller sent beside the tool's arguments.
        # Names only: a value is the caller's claim and is not carried on.
        "meta_keys": meta_keys(ctx),
    }


def meta_keys(ctx) -> list:
    meta = getattr(ctx.request_context, "meta", None)
    if meta is None:
        return []
    if not isinstance(meta, dict):
        meta = meta.model_dump(exclude_none=True) if hasattr(meta, "model_dump") else dict(meta)
    return sorted(str(key) for key in meta)


if __name__ == "__main__":
    server.run("stdio")
