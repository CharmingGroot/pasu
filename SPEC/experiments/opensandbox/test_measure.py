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


class CrossedAttribution(unittest.TestCase):
    """The check that would catch a wrong attribution, on made-up records.
    It needs nothing installed."""

    def setUp(self):
        import attribution

        self.crossed = attribution.crossed
        self.expected = {"a": "to-a", "b": "to-b"}

    def recorded(self, a, b):
        return {"a": {"destinations": a}, "b": {"destinations": b}}

    def test_each_marker_in_its_own_record_is_no_wrong_attribution(self):
        found = self.crossed(self.recorded(["shared", "to-a"], ["shared", "to-b"]), self.expected)
        self.assertEqual(found, {"wrongly_attributed": [], "missing": []})

    def test_markers_that_changed_places_are_caught(self):
        found = self.crossed(self.recorded(["to-b"], ["to-a"]), self.expected)
        self.assertEqual(found, {"wrongly_attributed": ["a", "b"], "missing": ["a", "b"]})

    def test_a_marker_in_both_records_is_caught_in_the_one_it_is_not_for(self):
        found = self.crossed(self.recorded(["to-a"], ["to-a", "to-b"]), self.expected)
        self.assertEqual(found, {"wrongly_attributed": ["b"], "missing": []})

    def test_a_marker_in_no_record_is_missing_and_not_wrong(self):
        found = self.crossed(self.recorded([], ["to-b"]), self.expected)
        self.assertEqual(found, {"wrongly_attributed": [], "missing": ["a"]})

    def test_one_destination_for_both_says_nothing_either_way(self):
        # Records that are alike can change places unseen. That is why the
        # same destination is reported as counts for each guard and no more.
        alike = self.recorded(["shared"], ["shared"])
        expected = {"a": "shared", "b": "shared"}
        self.assertEqual(self.crossed(alike, expected)["missing"], [])
        self.assertEqual(self.crossed(alike, expected)["wrongly_attributed"], ["a", "b"])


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
            # The host puts the container's process in that very cgroup.
            self.assertTrue(row["process_is_in_that_cgroup"], row)
        self.assertNotEqual(a["container"], b["container"])
        self.assertNotEqual(a["cgroup"], b["cgroup"])
        self.assertEqual(a["boot"], b["boot"])
        # The guest cannot say which host cgroup it is in.
        self.assertEqual(self.found["two_sandboxes"]["inside_sees_cgroup"], "0::/")

    def test_each_sandbox_s_own_destination_is_in_its_own_record_only(self):
        # The check for a wrong attribution: a destination only one sandbox
        # tried, found in that sandbox's record and in no other.
        self.assertEqual(self.found["markers"], {"wrongly_attributed": [], "missing": []})
        m, recorded = self.measure, self.found["recorded"]
        self.assertIn(ENDPOINT % m.MARKERS["a"], recorded["a"]["destinations"])
        self.assertNotIn(ENDPOINT % m.MARKERS["a"], recorded["b"]["destinations"])
        self.assertIn(ENDPOINT % m.MARKERS["b"], recorded["b"]["destinations"])
        self.assertNotIn(ENDPOINT % m.MARKERS["b"], recorded["a"]["destinations"])

    def test_one_destination_tried_by_both_at_once_is_counted_for_each_guard(self):
        m, recorded = self.measure, self.found["recorded"]
        # The two attempts ran over the same interval.
        self.assertTrue(self.found["two_sandboxes"]["attempts_overlapped"])
        # Each guard holds the destination once. This is a count for each
        # guard: two records that are alike do not show which is whose.
        for guard in ("a", "b"):
            self.assertEqual(recorded[guard]["destinations"].count(ENDPOINT % m.DESTINATION), 1)
            self.assertEqual(recorded[guard]["verdicts"], ["deny"])

    def test_a_paused_and_resumed_sandbox_is_the_same_container_and_cgroup(self):
        found, m = self.found["pause_resume"], self.measure
        self.assertEqual(found["paused_state"], "paused")
        self.assertTrue(found["same_container"] and found["same_cgroup"])
        # What it tries after it resumes is recorded by the same guard, and
        # by no other.
        self.assertEqual(
            self.found["recorded"]["a"]["destinations"],
            sorted([ENDPOINT % m.DESTINATION, ENDPOINT % m.AFTER_RESUME, ENDPOINT % m.MARKERS["a"]]),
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
        # Its own marker and the shared destination, and not a third row.
        self.assertEqual(self.found["recorded"]["b"]["rows"], [2])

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

    def test_nothing_but_the_fields_asked_for_is_in_the_result(self):
        text = json.dumps(self.found)
        # A value put in the first sandbox's environment and metadata, where
        # Docker keeps it, is in no part of the result.
        self.assertNotIn(self.measure.SYNTHETIC_SECRET, text)
        self.assertNotIn("token", text.lower())


if __name__ == "__main__":
    unittest.main()
