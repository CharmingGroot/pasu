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

    def test_the_answers_are_compared_under_the_rules_the_analysis_uses(self):
        # The answer keys are checked against the file of the rules the
        # crate states. When the rules change, the levels they give go to a
        # file of their own, and this one is left as it is.
        current = self.constant("pasu-correlation", "RULES")
        files = [
            path.name
            for path in sorted(ROOT.glob("expected-*.json"))
            if json.loads(path.read_text())["rules"] == current
        ]
        self.assertEqual(files, ["expected-v0.5.json"], current)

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


if __name__ == "__main__":
    unittest.main()
