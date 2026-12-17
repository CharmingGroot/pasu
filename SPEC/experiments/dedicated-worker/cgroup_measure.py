"""Two calls at once, each worker in a cgroup of its own, observed by the
guard. Part of #167. Privileged Linux only: it starts `pasu run`.

    sudo PASU_BIN=... PASU_ANALYZE_BIN=... PASU_POLICY=... python cgroup_measure.py

`measure("dedicated")` starts the server with a launcher, so every call's
worker runs under its own `pasu run`: its own cgroup, its own egress filter
and its own records. `measure("shared")` is the control: the whole server
runs under one `pasu run` and serves both calls in its own process.

The result says, for each marker file, which recorded run its open belongs
to and at which level. Nothing here involves a model or an approval.
"""

import json
import os
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
SLOW, FAST = 0.6, 0.05


def tools():
    return os.environ["PASU_BIN"], os.environ["PASU_ANALYZE_BIN"], os.environ["PASU_POLICY"]


def measure(mode):
    pasu, analyze, policy = tools()
    # Short, so the watched prefix stays within the launcher's limit.
    root = tempfile.mkdtemp(prefix="p167-", dir="/tmp")
    try:
        markers = os.path.join(root, "m")
        os.mkdir(markers)
        for name in ("a", "b"):
            with open(os.path.join(markers, f"{name}.marker"), "w", encoding="ascii") as marker:
                marker.write("x")
        events, records = os.path.join(root, "e.jsonl"), os.path.join(root, "broker.jsonl")
        run = [pasu, "run", "--policy", policy, "--events", events, "--watch-path", markers, "--run-id"]
        server = [sys.executable, os.path.join(HERE, "server.py"), "--directory", markers]
        if mode == "dedicated":
            launch = json.dumps(run + ["{key}", "--"])
            command = server + ["--mode", "dedicated", "--records", records, "--launch", launch]
        else:
            command = run + ["shared-server", "--"] + server + ["--mode", "shared"]
        process = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
        try:
            return finish(process, mode, analyze, events, records, markers)
        finally:
            # Whatever happened, the server and its pipes are gone after this.
            for stream in (process.stdin, process.stdout):
                if stream and not stream.closed:
                    stream.close()
            if process.poll() is None:
                process.kill()
            process.wait()
    finally:
        shutil.rmtree(root, ignore_errors=True)


def finish(process, mode, analyze, events, records, markers):
    """Send the two calls, read the answers and replay what was recorded."""
    calls = [("a", SLOW), ("b", FAST)]
    for number, (name, hold_s) in enumerate(calls, start=1):
        process.stdin.write(json.dumps({
            "jsonrpc": "2.0", "id": number, "method": "tools/call",
            "params": {"name": "hold_marker", "arguments": {"name": name, "hold_s": hold_s}},
        }) + "\n")
        process.stdin.flush()
    process.stdin.close()
    answers = {}
    order = []
    for line in process.stdout:
        if not line.startswith("{"):
            continue  # the launcher's own lines, in the shared control
        message = json.loads(line)
        order.append(message["id"])
        answers[message["id"]] = json.loads(message["result"]["content"][0]["text"])
    process.wait()
    report = json.loads(subprocess.run(
        [analyze, "replay", "--events", events, "--launcher", "pasu.run", "--format", "json"],
        check=True, capture_output=True, text=True,
    ).stdout)
    broker = []
    if os.path.exists(records):
        with open(records, encoding="utf-8") as log:
            broker = [json.loads(line) for line in log]
    first, second = answers[1], answers[2]
    return {
        "mode": mode,
        "answered_in_order": order,
        "answers": answers,
        # The two calls' own intervals, apart from the order of answers.
        "open_at_once": first["started_ns"] < second["ended_ns"]
        and second["started_ns"] < first["ended_ns"],
        "opens": opens(report, markers),
        "runs": sorted(incident["run"] for incident in report["incidents"]),
        "complete": report["complete"],
        "notes": report["notes"],
        "broker": broker,
    }


def opens(report, markers):
    """For each marker, the runs its open is recorded in, with the level of
    the membership and of the cause."""
    found = {}
    index = report["record_index"]
    for incident in report["incidents"]:
        causes = {cause["action"]: cause for cause in incident["causes"]}
        for member in incident["memberships"]:
            entry = index.get(member["record"], {})
            path = (entry.get("target") or {}).get("path", "")
            if entry.get("kind") != "file_access" or not path.startswith(markers):
                continue
            name = os.path.basename(path).split(".")[0]
            cause = causes.get(member["record"], {})
            found.setdefault(name, []).append({
                "run": incident["run"],
                "membership": member["level"],
                "membership_rule": member["reason"].get("rule"),
                "cause": cause.get("level"),
                "calls": cause.get("calls", []),
            })
    return found


if __name__ == "__main__":
    print(json.dumps({mode: measure(mode) for mode in ("dedicated", "shared")}, indent=2))
