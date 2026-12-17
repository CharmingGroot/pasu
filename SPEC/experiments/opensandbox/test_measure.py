"""Sandbox lifetimes and host cgroups, for #119.

Skipped unless it is asked for on a host that has everything: privileged
Linux, Docker, a running OpenSandbox server and the guard's binaries.

    PASU_OPENSANDBOX=1 PASU_DAEMON_BIN=... PASU_ANALYZE_BIN=... python test_measure.py -v
"""

import asyncio
import json
import os
import sys
import unittest

READY = (
    sys.platform == "linux"
    and os.environ.get("PASU_OPENSANDBOX") == "1"
    and all(os.environ.get(name) for name in ("PASU_DAEMON_BIN", "PASU_ANALYZE_BIN"))
)
ENDPOINT = '{"endpoint": {"host": "%s", "port": 80}}'


@unittest.skipUnless(READY, "needs PASU_OPENSANDBOX=1, Docker, an OpenSandbox server and the guard")
class Lifetimes(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import measure

        cls.measure = measure
        cls.found = asyncio.run(measure.measure())

    def test_an_external_identifier_reaches_one_container_and_one_cgroup(self):
        a, b = self.found["two_sandboxes"]["table"]
        for row in (a, b):
            self.assertEqual(row["label"], row["sandbox"])
            self.assertTrue(row["cgroup"].endswith(f"docker-{row['container']}.scope"))
        self.assertNotEqual(a["container"], b["container"])
        self.assertNotEqual(a["cgroup"], b["cgroup"])
        self.assertEqual(a["boot"], b["boot"])
        # The guest cannot say which host cgroup it is in.
        self.assertEqual(self.found["two_sandboxes"]["inside_sees_cgroup"], "0::/")

    def test_two_sandboxes_and_one_destination_are_recorded_apart(self):
        m, recorded = self.measure, self.found["recorded"]
        # Each guard holds its own sandbox's attempt, once.
        self.assertIn(ENDPOINT % m.DESTINATION, recorded["a"]["destinations"])
        self.assertEqual(recorded["b"]["destinations"], [ENDPOINT % m.DESTINATION])
        self.assertEqual(recorded["a"]["verdicts"], ["deny"])
        self.assertEqual(recorded["b"]["verdicts"], ["deny"])

    def test_a_paused_and_resumed_sandbox_is_the_same_container_and_cgroup(self):
        found, m = self.found["pause_resume"], self.measure
        self.assertEqual(found["paused_state"], "paused")
        self.assertTrue(found["same_container"] and found["same_cgroup"])
        # What it tries after it resumes is recorded by the same guard, and
        # by no other.
        self.assertEqual(
            self.found["recorded"]["a"]["destinations"],
            sorted([ENDPOINT % m.DESTINATION, ENDPOINT % m.AFTER_RESUME]),
        )
        self.assertNotIn(ENDPOINT % m.AFTER_RESUME, self.found["recorded"]["b"]["destinations"])

    def test_a_recreated_sandbox_is_another_one_and_what_it_does_is_not_recorded(self):
        found = self.found["recreated"]
        self.assertFalse(found["old_container_still_there"] or found["old_cgroup_still_there"])
        self.assertFalse(found["same_sandbox_id"] or found["same_container"] or found["same_cgroup"])
        # The new sandbox tried the same destination with no guard on it.
        # The old sandbox's guard holds one attempt and not two: the second
        # is in no record, which is unknown and not "did not happen".
        self.assertEqual(found["attempt_without_a_guard"], ["rc=1"])
        self.assertEqual(self.found["recorded"]["b"]["rows"], [1])

    def test_a_sandbox_with_a_sidecar_is_two_containers_and_two_cgroups(self):
        sandbox, sidecar = self.found["sidecar"]["table"]
        self.assertEqual(sidecar["sidecar_for"], sandbox["sandbox"])
        self.assertIsNone(sidecar["label"])
        self.assertTrue(sandbox["shares_network_of_a_container"])
        self.assertNotEqual(sandbox["cgroup"], sidecar["cgroup"])
        # A connection the sandbox's own process tries is recorded on the
        # sandbox's cgroup, and the sidecar's guard holds nothing.
        recorded = self.found["recorded"]
        self.assertEqual(recorded["c"]["destinations"], [ENDPOINT % self.measure.WITH_SIDECAR])
        self.assertEqual(recorded["sidecar_of_c"]["destinations"], [])

    def test_no_credential_is_in_the_result(self):
        self.assertNotIn("token", json.dumps(self.found).lower())


if __name__ == "__main__":
    unittest.main()
