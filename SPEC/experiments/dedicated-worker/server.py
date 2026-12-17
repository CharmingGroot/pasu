"""A stdio tool server with one tool, written against the standard library.

It speaks newline-delimited JSON-RPC 2.0 with the three methods a tool client
needs (`initialize`, `tools/list`, `tools/call`). It is a stand-in for an MCP
server, not an implementation of the protocol: use it to prepare the
experiment before the real SDK is installed.

Requests are served on threads, so two calls can be open at once and answers
can leave in another order than the requests arrived.

  --mode shared      the tool runs inside this process (the negative control)
  --mode dedicated   every call starts one `worker.py` process and, with
                     --records, writes a broker record for it

With --launch the worker is started through a launcher that puts it in a
cgroup of its own, and the request is given to the worker only after this
server has seen the worker, and nothing else, in that cgroup.
"""
import argparse
import json
import os
import subprocess
import sys
import threading
import time
import uuid

import worker

HERE = os.path.dirname(os.path.abspath(__file__))
TOOL = {
    "name": "hold_marker",
    "description": "Open one marker file and hold it open.",
    "inputSchema": {
        "type": "object",
        "properties": {"name": {"type": "string"}, "hold_s": {"type": "number"}},
        "required": ["name"],
    },
}
# Version of the broker record written with --records. Experiment only: it is
# not a pasu-events record.
RECORD_VERSION = 2
# How long a launcher has to name its cgroup and place the worker in it.
PLACEMENT_SECONDS = 10.0
CGROUP_LINE = "cgroup: "
# Where the cgroup file system is mounted.
CGROUP_ROOT = "/sys/fs/cgroup"


class Server:
    def __init__(self, options):
        self.options = options
        self.out = threading.Lock()
        self.records = threading.Lock()
        self.session = uuid.uuid4().hex
        self.sequence = 0
        self.cgroups = set()

    def reply(self, message):
        with self.out:
            sys.stdout.write(json.dumps(message) + "\n")
            sys.stdout.flush()

    def record(self, entry):
        if not self.options.records:
            return
        with self.records, open(self.options.records, "a", encoding="utf-8") as log:
            log.write(json.dumps({"version": RECORD_VERSION, "session": self.session, **entry}) + "\n")

    def call(self, arguments):
        name = arguments["name"]
        hold_s = min(float(arguments.get("hold_s", 0.2)), 5.0)
        if self.options.mode == "shared":
            return worker.run(self.options.directory, name, hold_s)
        with self.records:
            self.sequence += 1
            key = f"{self.session}-{self.sequence}"
        if self.options.launch:
            return self.launched(key, name, hold_s)
        started = time.time_ns()
        process = subprocess.Popen(
            [sys.executable, os.path.join(HERE, "worker.py")],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True,
        )
        # The broker's own request key. It is not the transport request
        # identifier and not a model's call identifier.
        self.record({"kind": "worker_start", "request": key, "pid": process.pid, "at_ns": started})
        request = {"directory": self.options.directory, "name": name, "hold_s": hold_s}
        output, _ = process.communicate(json.dumps(request) + "\n")
        self.record({
            "kind": "worker_end", "request": key, "pid": process.pid,
            "at_ns": time.time_ns(), "exit": process.returncode,
        })
        if process.returncode != 0:
            raise RuntimeError("the worker failed")
        return {**json.loads(output), "request": key}

    def placed(self, process, key):
        """The cgroup the launcher named and the processes in it, once the
        worker and nothing else is there. Raises when that cannot be seen."""
        deadline = time.monotonic() + self.options.placement_seconds
        cgroup = None
        for line in process.stdout:
            if line.startswith(CGROUP_LINE):
                cgroup = line[len(CGROUP_LINE):].strip()
                break
            if time.monotonic() > deadline:
                break
        if not cgroup:
            raise RuntimeError("the launcher named no cgroup")
        with self.records:
            if cgroup in self.cgroups:
                raise RuntimeError("the cgroup already holds another worker of this server")
            self.cgroups.add(cgroup)
        # A launcher puts its child in the cgroup and then starts the worker
        # in it. Between the two the process there is not yet the worker, so
        # the cgroup is looked at until it holds the worker and nothing else,
        # or the time is up. What is refused is the state at the end.
        worker = os.path.join(HERE, "worker.py").encode()
        members, why = [], "no process is in the cgroup the launcher named"
        while time.monotonic() < deadline:
            members, why = self.examined(cgroup, worker)
            if not why:
                return cgroup, members
            time.sleep(0.01)
        raise RuntimeError(why)

    @staticmethod
    def examined(cgroup, worker, root=CGROUP_ROOT):
        """The processes in `cgroup`, and why they are not the worker alone."""
        try:
            with open(os.path.join(cgroup, "cgroup.procs"), encoding="ascii") as procs:
                members = [int(pid) for pid in procs.read().split()]
        except OSError:
            members = []
        if not members:
            return members, "no process is in the cgroup the launcher named"
        if len(members) != 1:
            # Two workers in one cgroup are not told apart by their cgroup.
            return members, "more than one process is in the cgroup the launcher named"
        (pid,) = members
        try:
            with open(f"/proc/{pid}/cmdline", "rb") as cmdline:
                arguments = cmdline.read().split(b"\0")
            with open(f"/proc/{pid}/cgroup", encoding="ascii") as own:
                inside = own.read().strip().split("::", 1)[-1]
        except OSError:
            return members, "a process in the cgroup cannot be examined"
        if worker not in arguments:
            return members, "a process in the cgroup is not the worker"
        # The whole path, and not its end: another cgroup can end the same.
        if os.path.normpath(cgroup) != os.path.normpath(root + inside):
            return members, "the worker is not in the cgroup the launcher named"
        return members, None

    def launched(self, key, name, hold_s):
        """One worker in a cgroup of its own. The request is written to the
        worker only after its placement was seen: until then it has been
        told nothing and has done nothing."""
        command = [part.replace("{key}", key) for part in json.loads(self.options.launch)]
        command += [sys.executable, os.path.join(HERE, "worker.py")]
        started = time.time_ns()
        process = subprocess.Popen(
            command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True,
        )
        watchdog = threading.Timer(self.options.placement_seconds, process.kill)
        watchdog.start()
        try:
            cgroup, members = self.placed(process, key)
        except RuntimeError as error:
            process.kill()
            process.wait()
            self.record({"kind": "worker_refused", "request": key, "at_ns": time.time_ns(), "why": str(error)})
            raise
        finally:
            watchdog.cancel()
        self.record({
            "kind": "worker_start", "request": key, "pid": members[0], "at_ns": started,
            "cgroup": cgroup, "placement_checked_before_request": True,
        })
        request = {"directory": self.options.directory, "name": name, "hold_s": hold_s}
        output, _ = process.communicate(json.dumps(request) + "\n")
        self.record({
            "kind": "worker_end", "request": key, "pid": members[0],
            "at_ns": time.time_ns(), "exit": process.returncode,
        })
        if process.returncode != 0:
            raise RuntimeError("the worker failed")
        # The launcher writes its own lines to the same stream.
        answer = json.loads(next(line for line in output.splitlines() if line.startswith("{")))
        if answer["pid"] != members[0]:
            # What answered is not what was seen in the cgroup: the
            # placement that was checked says nothing of this answer.
            raise RuntimeError("the process that answered is not the worker that was placed")
        return {**answer, "request": key, "cgroup": cgroup}

    def handle(self, message):
        method, identifier = message.get("method"), message.get("id")
        try:
            if method == "initialize":
                result = {"serverInfo": {"name": "pasu-experiment", "mode": self.options.mode}}
            elif method == "tools/list":
                result = {"tools": [TOOL]}
            elif method == "tools/call" and message["params"]["name"] == TOOL["name"]:
                done = self.call(message["params"].get("arguments", {}))
                result = {"content": [{"type": "text", "text": json.dumps(done)}]}
            else:
                raise KeyError(f"unknown method or tool: {method}")
        except Exception as error:  # every failure is an error reply, never a crash
            self.reply({"jsonrpc": "2.0", "id": identifier, "error": {"code": -32000, "message": str(error)}})
            return
        self.reply({"jsonrpc": "2.0", "id": identifier, "result": result})

    def serve(self):
        threads = []
        for line in sys.stdin:
            if not line.strip():
                continue
            thread = threading.Thread(target=self.handle, args=(json.loads(line),))
            thread.start()
            threads.append(thread)
        for thread in threads:
            thread.join()


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--mode", choices=["shared", "dedicated"], required=True)
    parser.add_argument("--directory", required=True, help="where the marker files are")
    parser.add_argument("--records", help="append broker records to this file (dedicated mode)")
    parser.add_argument(
        "--launch",
        help="a JSON list: the command that starts a worker in a cgroup of its own and prints "
        "`cgroup: <path>`. `{key}` is replaced by the request key",
    )
    parser.add_argument("--placement-seconds", type=float, default=PLACEMENT_SECONDS)
    Server(parser.parse_args()).serve()
