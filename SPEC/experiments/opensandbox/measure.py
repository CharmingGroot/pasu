"""OpenSandbox sandboxes on one Docker host, each with a guard on its
container's cgroup. Part of #119. Privileged Linux with Docker, a running
OpenSandbox server and the guard's binaries.

    PASU_DAEMON_BIN=... PASU_ANALYZE_BIN=... python measure.py

It builds the table from an external lifetime identifier to a host cgroup
and records where a denied connection of each sandbox is found. Nothing here
is a pasu feature and no default of pasu changes because of it.
"""

import asyncio
import json
import os
import shutil
import subprocess
import tempfile
import time
from datetime import timedelta

from attribution import crossed
from opensandbox import Sandbox
from opensandbox.config import ConnectionConfig
from opensandbox.models.sandboxes import NetworkPolicy

HERE = os.path.dirname(os.path.abspath(__file__))
CONFIG = ConnectionConfig(domain=os.environ.get("OPENSANDBOX_DOMAIN", "localhost:8080"), protocol="http")
IMAGE = "alpine:3.20"
# TEST-NET-3 (RFC 5737): never routed, so nothing real is contacted.
DESTINATION = "203.0.113.9"
AFTER_RESUME = "203.0.113.10"
WITH_SIDECAR = "203.0.113.11"
# One destination for each sandbox and for no other: a record of it in the
# wrong guard's journal is a wrong attribution that can be seen.
MARKERS = {"a": "203.0.113.21", "b": "203.0.113.22"}
# A value that must be in no result: it is put where Docker keeps it.
SYNTHETIC_SECRET = "synthetic-secret-119"
FIELDS = (
    "{{.Id}}|{{.Created}}|{{.State.Status}}|{{.State.Pid}}|{{.HostConfig.NetworkMode}}|"
    '{{index .Config.Labels "opensandbox.io/id"}}|'
    '{{index .Config.Labels "opensandbox.io/egress-sidecar-for"}}'
)


def boot():
    with open("/proc/sys/kernel/random/boot_id", encoding="ascii") as file:
        return file.read().strip()


def sh(*args):
    return subprocess.run(list(args), capture_output=True, text=True)


def identity(sandbox_id, name=None):
    """What the host says of the container an external identifier names.
    Only the fields below are asked of Docker: other labels and the
    container's environment can hold a credential."""
    found = sh("sudo", "docker", "inspect", "--format", FIELDS, name or f"sandbox-{sandbox_id}")
    if found.returncode != 0:
        return None
    container, created, state, pid, network, label, sidecar_for = found.stdout.strip().split("|")
    # What Docker's template prints for a label that is not there.
    label, sidecar_for = (None if value in ("", "<no value>") else value for value in (label, sidecar_for))
    named = f"/sys/fs/cgroup/system.slice/docker-{container}.scope"
    # Where the host says the container's process is, beside the path its
    # identifier gives. A paused container still has its process.
    actual = None
    if pid.isdigit() and int(pid) > 0:
        try:
            with open(f"/proc/{pid}/cgroup", encoding="ascii") as file:
                actual = "/sys/fs/cgroup" + file.read().strip().split("::", 1)[-1]
        except OSError:
            actual = None
    return {
        "sandbox": sandbox_id,
        "label": label,
        "sidecar_for": sidecar_for,
        "shares_network_of_a_container": network.startswith("container:"),
        "container": container,
        "created": created,
        "state": state,
        "cgroup": named,
        "process_is_in_that_cgroup": actual == named,
        "boot": boot(),
    }


class Guard:
    """One `pasu-daemon` on one cgroup, with a journal of its own."""

    def __init__(self, root, name, cgroup):
        self.journal = os.path.join(root, f"{name}.db")
        self.process = subprocess.Popen(
            ["sudo", os.environ["PASU_DAEMON_BIN"], "--policy", os.path.join(HERE, "policy.yaml"),
             "--cgroup-path", cgroup, "--journal", self.journal],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        time.sleep(1.5)

    def stop(self):
        # Once: a guard that has ended is sent nothing more.
        if self.process.poll() is not None:
            return
        sh("sudo", "kill", "-INT", str(self.process.pid))
        try:
            self.process.wait(timeout=10)
        except subprocess.TimeoutExpired:
            sh("sudo", "kill", "-KILL", str(self.process.pid))

    def drops(self):
        """The destinations this guard recorded as refused."""
        sh("sudo", "chmod", "a+r", self.journal)
        replay = sh("sudo", os.environ["PASU_ANALYZE_BIN"], "replay", "--journal", self.journal, "--format", "json")
        if replay.returncode != 0:
            return {"error": replay.stderr.strip()[-200:]}
        report = json.loads(replay.stdout)
        entries = list(report["record_index"].values())
        return {
            "destinations": sorted(json.dumps(entry.get("target"), sort_keys=True) for entry in entries),
            "kinds": sorted({entry["kind"] for entry in entries}),
            "verdicts": sorted({str(entry.get("verdict")) for entry in entries}),
            "rows": [check["rows"] for check in report["integrity"]],
        }


async def attempt(box, destination):
    """One connection attempt from inside the sandbox. It is refused or
    times out: the destination is never routed."""
    done = await box.commands.run(f"wget -T 2 -q -O /dev/null http://{destination}/ ; echo rc=$?")
    return [line.text for line in done.logs.stdout]


async def timed(box, destination):
    """An attempt with the interval, on this process's clock, it ran in."""
    started = time.monotonic_ns()
    said = await attempt(box, destination)
    return {"said": said, "started_ns": started, "ended_ns": time.monotonic_ns()}


async def measure():
    root = tempfile.mkdtemp(prefix="osb119-", dir="/tmp")
    result, guards, boxes = {}, [], []
    try:
        # Two sandboxes, one destination.
        # Each thing made is listed the moment it exists, so a failure
        # half way leaves nothing behind.
        first = await Sandbox.create(
            IMAGE, timeout=timedelta(minutes=10), connection_config=CONFIG,
            env={"PROBE_SECRET": SYNTHETIC_SECRET}, metadata={"probe": SYNTHETIC_SECRET},
        )
        boxes.append(first)
        second = await Sandbox.create(IMAGE, timeout=timedelta(minutes=10), connection_config=CONFIG)
        boxes.append(second)
        a, b = identity(first.id), identity(second.id)
        guard_a = Guard(root, "a", a["cgroup"])
        guards.append(guard_a)
        guard_b = Guard(root, "b", b["cgroup"])
        guards.append(guard_b)
        # First a destination of its own for each sandbox, which shows a
        # crossed attribution. Then one destination for both at once, which
        # cannot: the two records are then alike.
        markers = [await attempt(first, MARKERS["a"]), await attempt(second, MARKERS["b"])]
        together = await asyncio.gather(timed(first, DESTINATION), timed(second, DESTINATION))
        result["two_sandboxes"] = {
            "table": [a, b],
            "inside_sees_cgroup": (await first.commands.run("cat /proc/self/cgroup")).logs.stdout[0].text,
            "marker_attempts": markers,
            "attempts": [each["said"] for each in together],
            "attempts_overlapped": together[0]["started_ns"] < together[1]["ended_ns"]
            and together[1]["started_ns"] < together[0]["ended_ns"],
        }
        # Pause and resume the first: is it the same container and cgroup?
        await first.pause()
        for _ in range(50):
            if (await first.get_info()).status.state == "Paused":
                break
            await asyncio.sleep(0.2)
        paused = identity(first.id)
        resumed_handle = await Sandbox.resume(sandbox_id=first.id, connection_config=CONFIG)
        # The handle from before the pause is closed, not left open.
        await first.close()
        first = resumed_handle
        boxes[0] = first
        resumed = identity(first.id)
        result["pause_resume"] = {
            "paused_state": paused["state"],
            "same_container": resumed["container"] == a["container"],
            "same_cgroup": resumed["cgroup"] == a["cgroup"],
            "attempt_after_resume": await attempt(first, AFTER_RESUME),
        }
        time.sleep(1)
        # Recreate the second: a new sandbox after the old one is gone.
        old = b
        await second.kill()
        await second.close()
        time.sleep(1)
        replacement = await Sandbox.create(IMAGE, timeout=timedelta(minutes=10), connection_config=CONFIG)
        boxes[1] = replacement
        new = identity(replacement.id)
        result["recreated"] = {
            "old_container_still_there": identity(old["sandbox"]) is not None,
            "old_cgroup_still_there": os.path.exists(old["cgroup"]),
            "same_sandbox_id": new["sandbox"] == old["sandbox"],
            "same_container": new["container"] == old["container"],
            "same_cgroup": new["cgroup"] == old["cgroup"],
            # No guard is on the new cgroup: nothing records this attempt.
            "attempt_without_a_guard": await attempt(replacement, DESTINATION),
        }
        # A sandbox with a network policy gets an egress sidecar: a second
        # container, and the sandbox shares the sidecar's network.
        third = await Sandbox.create(
            IMAGE, timeout=timedelta(minutes=10), connection_config=CONFIG,
            network_policy=NetworkPolicy(defaultAction="allow"),
        )
        boxes.append(third)
        c = identity(third.id)
        side = identity(third.id, f"sandbox-egress-{third.id}")
        guard_c = Guard(root, "c", c["cgroup"])
        guards.append(guard_c)
        guard_side = Guard(root, "side", side["cgroup"])
        guards.append(guard_side)
        result["sidecar"] = {
            "table": [c, side],
            "attempt": await attempt(third, WITH_SIDECAR),
        }
        time.sleep(1)
        for guard in guards:
            guard.stop()
        result["recorded"] = {
            "a": guard_a.drops(), "b": guard_b.drops(),
            "c": guard_c.drops(), "sidecar_of_c": guard_side.drops(),
        }
        marker = '{"endpoint": {"host": "%s", "port": 80}}'
        result["markers"] = crossed(
            result["recorded"], {name: marker % host for name, host in MARKERS.items()}
        )
        return result
    finally:
        for guard in guards:
            guard.stop()
        for box in boxes:
            try:
                await box.kill()
                await box.close()
            except Exception:
                pass
        shutil.rmtree(root, ignore_errors=True)


if __name__ == "__main__":
    print(json.dumps(asyncio.run(measure()), indent=2))
