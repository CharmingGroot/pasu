"""The shared-worker example keeps the properties the specification states."""

import json
import pathlib
import unittest

SPEC = pathlib.Path(__file__).parent
CALL = "gen_ai.tool.call"


class SharedWorkerTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.doc = json.loads((SPEC / "examples" / "shared-worker.json").read_text())
        cls.records = cls.doc["records"]

    def by_kind(self, kind):
        return [r for r in self.records if r["kind"] == kind]

    def test_answer_keys_share_one_set_of_records(self):
        keys = self.doc["answer_keys"]
        self.assertEqual(len(keys), 2)
        self.assertNotEqual(keys[0]["performed_for"], keys[1]["performed_for"])
        # The keys add nothing to the input: an analysis sees the records only.
        for key in keys:
            self.assertEqual(set(key), {"name", "performed_for"})

    def test_calls_differ_only_in_their_identifier(self):
        def shape(record):
            copy = json.loads(json.dumps(record))
            copy.pop("id"), copy.pop("evidence")
            copy["cause"]["id"] = "X"
            return copy

        for kind in ("tool_request", "decision"):
            first, second = self.by_kind(kind)
            self.assertNotEqual(first["cause"]["id"], second["cause"]["id"])
            self.assertEqual(shape(first), shape(second), kind)
            self.assertEqual(first["cause"]["source"], CALL)

    def test_the_action_names_no_call(self):
        source, _, record_id = self.doc["action"].partition("/")
        (action,) = [
            r for r in self.records if (r["source"], r["id"]) == (source, record_id)
        ]
        self.assertEqual(action["kind"], "file_access")
        self.assertNotIn("cause", action)
        self.assertNotIn("claimed_run", action)
        # One process serves both calls, so the process tells nothing either.
        self.assertEqual(len({json.dumps(r["process"]) for r in self.records if "process" in r}), 1)

    def test_expected_output_confirms_no_call(self):
        expected = self.doc["expected"]
        # A partial record is a candidate member under the lifetime rule.
        self.assertEqual(expected["run_membership"]["level"], "candidate")
        self.assertEqual(expected["cause"]["level"], "candidate")
        calls = sorted(key["performed_for"] for key in self.doc["answer_keys"])
        self.assertEqual(sorted(expected["cause"]["calls"]), calls)

    def test_host_records_sit_inside_the_run(self):
        start, end = self.by_kind("run_start")[0], self.by_kind("run_end")[0]
        for record in self.records:
            if record["source"] != "pasu.ebpf":
                continue
            self.assertEqual(record["scope"], start["scope"])
            self.assertEqual(record["occurred"]["clock"], "boot")
            self.assertTrue(start["occurred"]["ns"] <= record["occurred"]["ns"] < end["occurred"]["ns"])


class ReleasePlanTest(unittest.TestCase):
    def test_every_target_links_its_milestone_in_order(self):
        text = (SPEC / "releases.md").read_text()
        for number, target in enumerate(["v0.3", "v0.4", "v0.5", "v0.6", "v0.7", "v0.8"], 1):
            link = f"[{target}](https://github.com/CharmingGroot/pasu/milestone/{number})"
            self.assertIn(link, text, target)

    def test_relations_are_defined_once(self):
        lines = (SPEC / "observation.md").read_text().splitlines()
        for relation in (
            "| Run membership |",
            "| Call reference match |",
            "| Dedicated worker membership |",
            "| Cause of an action |",
        ):
            rows = [line for line in lines if line.startswith(relation)]
            self.assertEqual(len(rows), 1, relation)


if __name__ == "__main__":
    unittest.main()
