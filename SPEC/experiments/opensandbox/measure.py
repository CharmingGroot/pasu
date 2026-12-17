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


def sh(*args):
    return subprocess.run(list(args), capture_output=True, text=True)


def identity(sandbox_id, name=None):
    """What the host says of the container an external identifier names.
    Only the identifier label is read: other labels can hold a credential."""
    found = sh("sudo", "docker", "inspect", name or f"sandbox-{sandbox_id}")
    if found.returncode != 0:
        return None
    container = json.loads(found.stdout)[0]
    return {
        "sandbox": sandbox_id,
        "label": container["Config"]["Labels"].get("opensandbox.io/id"),
        "sidecar_for": container["Config"]["Labels"].get("opensandbox.io/egress-sidecar-for"),
        "shares_network_of_a_container": container["HostConfig"]["NetworkMode"].startswith("container:"),
        "container": container["Id"],
        "created": container["Created"],
        "state": container["State"]["Status"],
        "cgroup": f"/sys/fs/cgroup/system.slice/docker-{container['Id']}.scope",
        "boot": open("/proc/sys/kernel/random/boot_id", encoding="ascii").read().strip(),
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


async def measure():
    root = tempfile.mkdtemp(prefix="osb119-", dir="/tmp")
    result, guards, boxes = {}, [], []
    try:
        # Two sandboxes, one destination.
        first = await Sandbox.create(IMAGE, timeout=timedelta(minutes=10), connection_config=CONFIG)
        second = await Sandbox.create(IMAGE, timeout=timedelta(minutes=10), connection_config=CONFIG)
        boxes += [first, second]
        a, b = identity(first.id), identity(second.id)
        guard_a, guard_b = Guard(root, "a", a["cgroup"]), Guard(root, "b", b["cgroup"])
        guards += [guard_a, guard_b]
        result["two_sandboxes"] = {
            "table": [a, b],
            "inside_sees_cgroup": (await first.commands.run("cat /proc/self/cgroup")).logs.stdout[0].text,
            "attempts": [await attempt(first, DESTINATION), await attempt(second, DESTINATION)],
        }
        # Pause and resume the first: is it the same container and cgroup?
        await first.pause()
        for _ in range(50):
            if (await first.get_info()).status.state == "Paused":
                break
            await asyncio.sleep(0.2)
        paused = identity(first.id)
        first = await Sandbox.resume(sandbox_id=first.id, connection_config=CONFIG)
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
        guard_c, guard_side = Guard(root, "c", c["cgroup"]), Guard(root, "side", side["cgroup"])
        guards += [guard_c, guard_side]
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
