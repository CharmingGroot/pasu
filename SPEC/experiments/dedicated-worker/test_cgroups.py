"""Workers in cgroups of their own, for #167.

Two parts. The refusals need no privilege and run anywhere. The measurement
needs privileged Linux and the guard's binaries, and is skipped without them:

    sudo PASU_E2E_KERNEL=1 PASU_BIN=... PASU_ANALYZE_BIN=... PASU_POLICY=... \\
        python test_cgroups.py -v
"""

import json
import os
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
PRIVILEGED = (
    sys.platform == "linux"
    and os.environ.get("PASU_E2E_KERNEL") == "1"
    and all(os.environ.get(name) for name in ("PASU_BIN", "PASU_ANALYZE_BIN", "PASU_POLICY"))
    and os.geteuid() == 0
)


def one_call(launch, directory, records):
    """The server's answer to one call, with a launcher that is not the guard."""
    command = [
        sys.executable, os.path.join(HERE, "server.py"), "--mode", "dedicated",
        "--directory", directory, "--records", records, "--launch", json.dumps(launch),
        "--placement-seconds", "1",
    ]
    request = {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
               "params": {"name": "hold_marker", "arguments": {"name": "a", "hold_s": 0.01}}}
    done = subprocess.run(command, input=json.dumps(request) + "\n", capture_output=True, text=True, timeout=30)
    with open(records, encoding="utf-8") as log:
        return json.loads(done.stdout.splitlines()[-1]), [json.loads(line) for line in log]


class PlacementIsCheckedBeforeTheRequest(unittest.TestCase):
    """A worker whose placement cannot be seen is told nothing. The marker
    stays unopened because the request never reaches the worker."""

    def refused(self, launch, why):
        with tempfile.TemporaryDirectory() as directory:
            marker = os.path.join(directory, "a.marker")
            with open(marker, "w", encoding="ascii") as file:
                file.write("x")
            # The worker would leave this beside the marker if it ran.
            ran = os.path.join(directory, "ran")
            launch = [part.replace("{ran}", ran) for part in launch]
            answer, records = one_call(launch, directory, os.path.join(directory, "broker.jsonl"))
            self.assertIn("error", answer, answer)
            reasons = (why,) if isinstance(why, str) else why
            self.assertTrue(
                any(reason in answer["error"]["message"] for reason in reasons),
                answer["error"]["message"],
            )
            self.assertEqual([record["kind"] for record in records], ["worker_refused"])
            self.assertNotIn("worker_start", [record["kind"] for record in records])
            self.assertFalse(os.path.exists(ran), "the worker was given the request")

    def test_a_launcher_that_names_no_cgroup(self):
        self.refused(["env"], "named no cgroup")

    def test_a_cgroup_line_for_a_cgroup_that_holds_nothing(self):
        # A forged line: the launcher says a cgroup, and nothing is in it.
        script = 'echo "cgroup: /nonexistent/forged"; exec "$@"'
        self.refused(["sh", "-c", script, "sh"], "no process is in the cgroup")

    @unittest.skipUnless(sys.platform == "linux", "needs /proc and a cgroup file system")
    def test_a_cgroup_that_holds_something_else_than_the_worker(self):
        # A real cgroup whose only process is not the worker: this server's
        # own cgroup, named by a launcher that put nothing of its own there.
        with open("/proc/self/cgroup", encoding="ascii") as own:
            inside = own.read().strip().split("::", 1)[-1]
        script = f'echo "cgroup: /sys/fs/cgroup{inside}"; cat > /dev/null; : > "{{ran}}"'
        # One process there that is not the worker, or several: either way
        # the cgroup does not hold the worker alone.
        self.refused(["sh", "-c", script, "sh"], ("is not the worker", "more than one process"))

    def test_a_worker_that_would_run_is_only_reached_after_the_check(self):
        # The control for the two above: the same wrapper marks that the
        # worker was reached, so the absence of the mark means something.
        script = 'echo "cgroup: /nonexistent/forged"; cat > /dev/null; : > "{ran}"'
        self.refused(["sh", "-c", script, "sh"], "no process is in the cgroup")


class WhatCountsAsPlaced(unittest.TestCase):
    """The check itself, on stand-ins for `cgroup.procs` and `/proc`."""

    WORKER = b"/example/worker.py"

    def examined(self, members, cgroup, inside, root="/sys/fs/cgroup"):
        from io import BytesIO, StringIO
        from unittest.mock import patch

        import server

        def opened(file, *args, **kwargs):
            if file.endswith("/cgroup.procs"):
                return StringIO(members)
            if file.endswith("/cmdline"):
                return BytesIO(b"python\0" + self.WORKER + b"\0")
            if file.endswith("/cgroup"):
                return StringIO(f"0::{inside}\n")
            raise AssertionError(file)

        with patch("builtins.open", opened):
            return server.Server.examined(cgroup, self.WORKER, root)

    def test_one_worker_in_the_cgroup_it_names_is_placed(self):
        self.assertEqual(self.examined("101", "/sys/fs/cgroup/example", "/example"), ([101], None))

    def test_two_workers_in_one_cgroup_are_not_a_worker_alone(self):
        members, why = self.examined("101 102", "/sys/fs/cgroup/example", "/example")
        self.assertEqual(members, [101, 102])
        self.assertIn("more than one process", why)

    def test_a_path_that_only_ends_the_same_is_another_cgroup(self):
        for cgroup, inside in (
            ("/sys/fs/cgroup/other/example", "/example"),
            ("/sys/fs/cgroup/example", "/other/example"),
            ("/sys/fs/cgroup/other", "/example"),
            ("/elsewhere/example", "/example"),
        ):
            _, why = self.examined("101", cgroup, inside)
            self.assertIn("is not in the cgroup the launcher named", str(why), (cgroup, inside))


@unittest.skipUnless(PRIVILEGED, "needs privileged Linux, PASU_E2E_KERNEL=1 and the guard's binaries")
class EachWorkerInItsOwnCgroup(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import cgroup_measure

        cls.dedicated = cgroup_measure.measure("dedicated")
        cls.shared = cgroup_measure.measure("shared")

    def test_both_calls_were_open_at_once_on_both_paths(self):
        for found in (self.dedicated, self.shared):
            self.assertEqual(found["answered_in_order"], [2, 1], found["mode"])
            # By the intervals the calls themselves report, and not only
            # by the order their answers left in.
            self.assertTrue(found["open_at_once"], found["mode"])

    def test_the_membership_is_a_candidate_on_both_paths(self):
        # What was measured, stated: an open of a marker is no confirmed
        # member of its run here, on either path.
        for found in (self.dedicated, self.shared):
            for entries in found["opens"].values():
                for entry in entries:
                    self.assertEqual(
                        (entry["membership"], entry["membership_rule"], entry["cause"]),
                        ("candidate", "not_fully_bounded", "none"),
                        found["mode"],
                    )

    def test_the_worker_that_answered_is_the_one_that_was_placed(self):
        starts = {r["request"]: r for r in self.dedicated["broker"] if r["kind"] == "worker_start"}
        for answer in self.dedicated["answers"].values():
            self.assertEqual(answer["pid"], starts[answer["request"]]["pid"])

    def test_dedicated_workers_do_not_mix(self):
        found = self.dedicated
        a, b = found["opens"]["a"], found["opens"]["b"]
        # Each marker's open is recorded in one run, and not in the other's.
        self.assertEqual((len(a), len(b)), (1, 1), found["opens"])
        self.assertNotEqual(a[0]["run"], b[0]["run"])
        # The run is the broker's own request key for that call.
        self.assertEqual(a[0]["run"], found["answers"][1]["request"])
        self.assertEqual(b[0]["run"], found["answers"][2]["request"])
        self.assertEqual(found["runs"], sorted([a[0]["run"], b[0]["run"]]))
        self.assertNotEqual(found["answers"][1]["cgroup"], found["answers"][2]["cgroup"])
        self.assertTrue(found["complete"], found["notes"])

    def test_every_worker_was_placed_before_it_was_told_anything(self):
        starts = [r for r in self.dedicated["broker"] if r["kind"] == "worker_start"]
        self.assertEqual(len(starts), 2)
        for start in starts:
            self.assertTrue(start["placement_checked_before_request"])
            self.assertTrue(start["cgroup"].startswith("/sys/fs/cgroup/"))
        self.assertEqual(len({start["cgroup"] for start in starts}), 2)
        self.assertNotIn("worker_refused", [r["kind"] for r in self.dedicated["broker"]])

    def test_the_shared_path_gives_neither_open_to_a_call(self):
        found = self.shared
        self.assertEqual(found["runs"], ["shared-server"])
        for name in ("a", "b"):
            (only,) = found["opens"][name]
            self.assertEqual(only["run"], "shared-server")
            # One process ran both calls: the records name no call for it.
            self.assertEqual(only["calls"], [])

    def test_no_call_is_named_as_a_cause_on_either_path(self):
        # No record here ties a model's call to a tool request. The link on
        # the dedicated path is "tool request to worker", by the broker's key.
        for found in (self.dedicated, self.shared):
            for entries in found["opens"].values():
                for entry in entries:
                    self.assertEqual(entry["calls"], [], found["mode"])
                    self.assertNotEqual(entry["cause"], "confirmed", found["mode"])


if __name__ == "__main__":
    unittest.main()
