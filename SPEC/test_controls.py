"""Inputs and answer keys of the attribution controls agree with each other."""

import json
import pathlib
import re
import unittest

ROOT = pathlib.Path(__file__).parent / "controls"
CRATES = pathlib.Path(__file__).parent.parent / "crates"
LEVELS = {"run": {"confirmed", "candidate", "unknown"}, "cause": {"confirmed", "candidate", "unknown", "none"}}


def load(directory):
    return {p.stem: json.loads(p.read_text()) for p in sorted((ROOT / directory).glob("*.json"))}


class ControlsTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.inputs, cls.answers = load("inputs"), load("answers")

    def test_every_input_has_one_answer_file(self):
        self.assertEqual(set(self.inputs), set(self.answers))
        self.assertGreaterEqual(len(self.inputs), 11)

    def test_inputs_carry_no_answer(self):
        for name, control in self.inputs.items():
            self.assertEqual(set(control), {"description", "records"}, name)
            keys = [(r["source"], r["id"]) for r in control["records"]]
            self.assertEqual(len(keys), len(set(keys)), name)

    def test_answers_name_actions_of_the_input(self):
        for name, answer in self.answers.items():
            actions = {
                f'{r["source"]}/{r["id"]}'
                for r in self.inputs[name]["records"]
                if r["kind"] in ("file_access", "connect_attempt")
            }
            self.assertEqual(set(answer["actions"]), actions, name)
            for action, want in answer["actions"].items():
                self.assertIn(want["run"]["level"], LEVELS["run"], name)
                self.assertIn(want["cause"]["level"], LEVELS["cause"], name)
                self.assertEqual(want["cause"]["calls"], sorted(want["cause"]["calls"]), name)
                if want["cause"]["level"] in ("unknown", "none"):
                    self.assertEqual(want["cause"]["calls"], [], name)
            for key in answer["answer_keys"]:
                self.assertLessEqual(set(key["performed_for"]), actions, name)

    def test_keys_that_disagree_never_get_a_confirmed_cause(self):
        # When two keys name different actors for one action, the records are
        # the same under both, so the expected cause cannot be confirmed.
        for name, answer in self.answers.items():
            for action, want in answer["actions"].items():
                actors = {json.dumps(k["performed_for"].get(action)) for k in answer["answer_keys"]}
                if len(actors) > 1:
                    self.assertNotEqual(want["cause"]["level"], "confirmed", f"{name} {action}")

    def test_a_confirmed_cause_names_the_one_actor(self):
        for name, answer in self.answers.items():
            for action, want in answer["actions"].items():
                if want["cause"]["level"] != "confirmed":
                    continue
                self.assertTrue(name.startswith("positive-"), name)
                for key in answer["answer_keys"]:
                    self.assertEqual(want["cause"]["calls"], [key["performed_for"][action]], name)


class FixedResultsTest(unittest.TestCase):
    """The levels the v0.5 rules give are kept as they are. A later rule
    that gives another level states it in a file of its own rules, and does
    not edit an answer here: what was reported under the v0.5 rules stays
    reproducible."""

    V0_5_RULES = "pasu-correlation/2"

    @classmethod
    def setUpClass(cls):
        cls.fixed = json.loads((ROOT / "expected-v0.5.json").read_text())
        cls.inputs, cls.answers = load("inputs"), load("answers")

    def constant(self, crate, name):
        source = (CRATES / crate / "src" / "lib.rs").read_text()
        found = re.findall(rf"^pub const {name}: [^=]+= (.+);$", source, re.M)
        self.assertEqual(len(found), 1, f"{crate} {name}")
        return json.loads(found[0])

    def test_the_file_is_the_one_of_the_v0_5_rules(self):
        self.assertEqual(self.fixed["rules"], self.V0_5_RULES)

    def test_each_rules_identifier_of_the_analysis_has_one_file_of_levels(self):
        # The levels a set of rules gives are in a file of its own. The
        # analysis states which rules it applies to earlier records alone
        # and which once a record of version 4 is read, and each has
        # exactly one file. The v0.5 file is the one of the earlier rules.
        stated = {json.loads(path.read_text())["rules"]: path.name for path in sorted(ROOT.glob("expected-*.json"))}
        self.assertEqual(len(stated), len(list(ROOT.glob("expected-*.json"))), "two files for one rules identifier")
        legacy = self.constant("pasu-correlation", "LEGACY_RULES")
        current = self.constant("pasu-correlation", "RULES")
        self.assertNotEqual(legacy, current)
        self.assertEqual(set(stated), {legacy, current})
        self.assertEqual(stated[legacy], "expected-v0.5.json")

    def test_it_covers_every_control(self):
        self.assertEqual(set(self.fixed["controls"]), set(self.answers))

    def test_versions_read_and_versions_shown_by_the_controls_are_stated_apart(self):
        # What the v0.5 reader accepts, and what the control inputs hold.
        # The controls show the levels for the second only. A later reader
        # may accept more, and never less.
        readable = self.fixed["readable_contract_versions"]
        self.assertEqual(readable, [1, 2, 3])
        current = range(
            self.constant("pasu-events", "MIN_VERSION"),
            self.constant("pasu-events", "MAX_VERSION") + 1,
        )
        self.assertLessEqual(set(readable), set(current))
        held = sorted({r["version"] for c in self.inputs.values() for r in c["records"]})
        self.assertEqual(self.fixed["control_contract_versions"], held)
        self.assertLessEqual(set(held), set(readable))

    def test_no_answer_moved_from_the_level_fixed_for_v0_5(self):
        for name, answer in self.answers.items():
            now = {
                action: {
                    "run": want["run"]["level"],
                    "cause": want["cause"]["level"],
                    "calls": len(want["cause"].get("calls", [])),
                }
                for action, want in answer["actions"].items()
            }
            self.assertEqual(now, self.fixed["controls"][name], name)

    def test_a_record_with_a_partial_path_is_a_candidate_member_in_v0_5(self):
        # The rule a later version separates: one quality for the whole
        # record, so a path that was not resolved lowers the membership too.
        (action,) = self.fixed["controls"]["shared-worker"].values()
        self.assertEqual(action["run"], "candidate")


class VersionFourControlsTest(unittest.TestCase):
    """The controls of contract version 4 and the levels fixed for the rules
    a version 4 record selects. The replay itself is checked by
    `pasu-correlation`: this keeps the files in agreement."""

    @classmethod
    def setUpClass(cls):
        cls.fixed = json.loads((ROOT / "expected-v0.6.json").read_text())
        cls.inputs, cls.answers = load("v4/inputs"), load("v4/answers")

    def test_every_control_has_an_input_an_answer_and_its_levels(self):
        self.assertEqual(set(self.inputs), set(self.answers))
        self.assertEqual(set(self.inputs), set(self.fixed["controls"]))
        self.assertGreaterEqual(len(self.inputs), 8)

    def test_the_levels_are_those_of_the_answers(self):
        for name, answer in self.answers.items():
            actions = {
                f'{r["source"]}/{r["id"]}'
                for r in self.inputs[name]["records"]
                if r["kind"] in ("file_access", "connect_attempt")
            }
            self.assertEqual(set(answer["actions"]), actions, name)
            for action, want in answer["actions"].items():
                fixed = self.fixed["controls"][name][action]
                self.assertEqual(fixed["run"], want["run"]["level"], name)
                self.assertEqual(fixed["cause"], want["cause"]["level"], name)
                self.assertEqual(fixed["calls"], len(want["cause"]["calls"]), name)
                self.assertIn(fixed["reading"], ("axes", "quality"), name)

    def test_the_versions_the_controls_hold_are_stated(self):
        held = sorted({r["version"] for c in self.inputs.values() for r in c["records"]})
        self.assertEqual(self.fixed["control_contract_versions"], held)
        self.assertIn(4, held)
        self.assertEqual(self.fixed["readable_contract_versions"], [1, 2, 3, 4])
        # Every control holds a record of version 4: that selects the rules.
        for name, control in self.inputs.items():
            self.assertIn(4, {r["version"] for r in control["records"]}, name)

    def test_axes_are_read_only_where_the_record_allows_it(self):
        rank = {"unknown": 0, "partial": 1, "observed": 2}
        hosts = self.fixed["host_sources"]
        for name, control in self.inputs.items():
            for r in control["records"]:
                key = f'{r["source"]}/{r["id"]}'
                if key not in self.fixed["controls"][name]:
                    continue
                axes = r.get("evidence_quality")
                apart = (
                    r["version"] == 4
                    and axes is not None
                    and r["source"] in hosts
                    and rank[r["quality"]] == min(rank[axes["run"]], rank[axes["target"]])
                )
                reading = self.fixed["controls"][name][key]["reading"]
                self.assertEqual(reading, "axes" if apart else "quality", f"{name} {key}")
                # A record of version 4 from a source that was not named
                # confirms no membership, whatever it states.
                if r["version"] == 4 and r["source"] not in hosts:
                    self.assertNotEqual(self.fixed["controls"][name][key]["run"], "confirmed", f"{name} {key}")
                if axes is not None:
                    # No record claims more as a whole than its parts.
                    self.assertLessEqual(rank[r["quality"]], min(rank[axes["run"]], rank[axes["target"]]), name)

    def test_confirmed_membership_never_confirms_a_cause_on_its_own(self):
        # The shared worker: the run is confirmed and both calls stay
        # candidates.
        (action,) = self.fixed["controls"]["shared-worker-with-a-partial-path"].values()
        self.assertEqual((action["run"], action["cause"], action["calls"]), ("confirmed", "candidate", 2))


if __name__ == "__main__":
    unittest.main()
