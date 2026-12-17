"""The one synthetic tool: open a marker file, hold it, report what ran.

Run as the shared server's handler (in process) or as a dedicated worker
(one process per request). It touches only paths under the directory it is
given and takes no command from its input.
"""
import json
import os
import sys
import time


def run(directory, name, hold_s):
    """Open `<directory>/<name>.marker` for reading and hold it open."""
    if not name.isalnum() or len(name) > 32:
        raise ValueError("the marker name must be 1-32 letters or digits")
    path = os.path.join(directory, f"{name}.marker")
    started = time.monotonic_ns()
    with open(path, "rb") as marker:
        marker.read(1)
        time.sleep(hold_s)
    ended = time.monotonic_ns()
    # One clock for every process of the host, so two workers' intervals
    # can be compared.
    return {"pid": os.getpid(), "path": path, "held_ns": ended - started,
            "started_ns": started, "ended_ns": ended}


if __name__ == "__main__":
    request = json.loads(sys.stdin.readline())
    print(json.dumps(run(request["directory"], request["name"], request["hold_s"])), flush=True)
