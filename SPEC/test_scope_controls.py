"""Synthetic policies and scope cases of the approval scope proposal.

`compare` is a reference for the expected results of `approval-scope.md`,
kept beside the data so that a case and the page cannot drift apart. It is
no reader of an event contract and no part of a guard."""

import hashlib
import json
import pathlib
import re
import unittest

ROOT = pathlib.Path(__file__).parent / "scope-controls"
DIMENSIONS = ["tool", "host", "path", "period", "program"]
STATES = {"not_specified", "unrestricted", "forbidden", "not_supported", "exact", "suffix", "prefix"}
RESULTS = {
    "inside",
    "outside",
    "not_comparable",
    "on_boundary",
    "unknown",
    "expired",
    "not_in_force",
    "withdrawn",
    "policy_changed",
    "not_executed",
}
RULE = re.compile(r"- name: (\S+)\n\s+match: \{ (\w+): \"?([^\" }]+)\"? \}\n\s+action: (\w+)")


def interval(time):
    return time["ns"], time["ns"] + time["precision_ns"]


def under(prefix, path):
    """A path is under a prefix by whole components, and never by letters."""
    want, have = prefix.strip("/").split("/"), path.strip("/").split("/")
    return have[: len(want)] == want


def compare(case):
    scope, run = case["scope"], case["execution"]
    if run is None:
        return "not_executed"
    # Which scope it is, and whose: no trusted tie, no comparison.
    if scope["run"] is None or scope["run"] != run["run"]:
        return "not_comparable"
    approval = case["approval"]
    if scope["asked"] and (scope["request_key"] is None or approval is None):
        return "not_comparable"
    if case["policy_in_force_at_execution"] != scope["policy"]["digest"]:
        return "policy_changed"
    valid = scope["valid"]
    began, ended = interval(run["occurred"])
    if valid is not None:
        if run["occurred"]["clock"] != valid["clock"]:
            return "unknown"
        if approval is not None:
            if approval["at"]["clock"] != valid["clock"]:
                return "unknown"
            asked, answered = interval(approval["at"])
            if asked < valid["from"] or answered > valid["until"]:
                return "not_in_force"
    for withdrawal in case["withdrawals"]:
        # Only the one who answered withdraws, in a record of its own.
        if approval is None or withdrawal["issuer"] != approval["issuer"]:
            continue
        if withdrawal["at"]["clock"] != run["occurred"]["clock"]:
            return "unknown"
        if interval(withdrawal["at"])[1] <= began:
            return "withdrawn"
    if valid is not None:
        if began >= valid["until"]:
            return "expired"
        if began < valid["from"] or ended > valid["until"]:
            return "on_boundary"
    conditions = scope["conditions"]
    if conditions["tool"]["state"] == "exact" and conditions["tool"]["value"] != run["tool"]:
        return "outside"
    stated = conditions["path"]
    if stated["state"] == "prefix":
        seen = run["path"]
        if seen is None or not seen["resolved"] or seen["view"] != stated["view"]:
            return "not_comparable"
        if not under(stated["value"], seen["value"]):
            return "outside"
    return "inside"


class PoliciesTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.expected = json.loads((ROOT / "policies.json").read_text())["policies"]

    def test_every_policy_file_has_its_expected_scope(self):
        files = {path.name for path in (ROOT / "policies").glob("*.yaml")}
        self.assertEqual(files, set(self.expected))
        # A file target and an address each come in two versions.
        self.assertLessEqual({"tool-v1.yaml", "tool-v2.yaml", "host-v1.yaml", "host-v2.yaml"}, files)

    def test_the_reference_is_the_digest_of_the_bytes_as_loaded(self):
        digests = set()
        for name, policy in self.expected.items():
            data = (ROOT / "policies" / name).read_bytes()
            self.assertEqual(policy["digest"], "sha256:" + hashlib.sha256(data).hexdigest(), name)
            digests.add(policy["digest"])
        # Two versions of a policy never share a reference.
        self.assertEqual(len(digests), len(self.expected))

    def test_the_expected_rules_are_the_rules_of_the_file(self):
        for name, policy in self.expected.items():
            text = (ROOT / "policies" / name).read_text()
            stated = [
                (index, rule, key, value, action)
                for index, (rule, key, value, action) in enumerate(RULE.findall(text))
            ]
            listed = [r for r in policy["rules"] if r["index"] is not None]
            self.assertEqual(len(stated), text.count("- name:"), name)
            self.assertEqual(len(stated), len(listed), name)
            for (index, rule, key, value, action), want in zip(stated, listed):
                self.assertEqual((want["index"], want["name"], want["action"]), (index, rule, action), name)
                self.assertEqual(want["conditions"][key]["value"], value, name)
            (fallback,) = [r for r in policy["rules"] if r["index"] is None]
            self.assertEqual(fallback["action"], re.search(r"^default: (\w+)$", text, re.M).group(1), name)

    def test_every_dimension_has_a_stated_state_and_nothing_is_guessed(self):
        for name, policy in self.expected.items():
            for rule in policy["rules"]:
                self.assertEqual(list(rule["conditions"]), DIMENSIONS, name)
                for dimension, condition in rule["conditions"].items():
                    self.assertIn(condition["state"], STATES, name)
                    # The syntax of today states a tool and a host only.
                    if dimension not in ("tool", "host"):
                        self.assertEqual(condition, {"state": "not_specified"}, name)
                # A tool rule says nothing of a path, whatever the tool is called.
                if rule["conditions"]["tool"]["state"] == "exact":
                    self.assertEqual(rule["conditions"]["path"]["state"], "not_specified")

    def test_a_rule_is_told_from_another_of_the_same_name(self):
        rules = self.expected["same-name.yaml"]["rules"]
        named = [r for r in rules if r["name"] == "allow-llm"]
        self.assertEqual(len(named), 2)
        self.assertNotEqual(named[0]["action"], named[1]["action"])
        for policy in self.expected.values():
            indexes = [r["index"] for r in policy["rules"]]
            self.assertEqual(len(indexes), len(set(indexes)))

    def test_a_default_is_a_rule_of_its_own_with_no_name(self):
        for name, policy in self.expected.items():
            (fallback,) = [r for r in policy["rules"] if r["index"] is None]
            self.assertIsNone(fallback["name"], name)
            want = "unrestricted" if fallback["action"] == "allow" else "forbidden"
            self.assertEqual(fallback["conditions"]["tool"]["state"], want, name)


class CasesTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.cases = json.loads((ROOT / "cases.json").read_text())["cases"]

    def test_names_are_unique_and_results_are_known(self):
        names = [case["name"] for case in self.cases]
        self.assertEqual(len(names), len(set(names)))
        for case in self.cases:
            self.assertIn(case["expected"], RESULTS, case["name"])

    def test_every_result_has_a_case(self):
        self.assertEqual({case["expected"] for case in self.cases}, RESULTS)

    def test_each_case_gives_its_expected_result(self):
        for case in self.cases:
            self.assertEqual(compare(case), case["expected"], case["name"])

    def test_a_rule_alone_needs_no_request_key(self):
        (case,) = [c for c in self.cases if c["name"] == "rule-allows-with-no-approval"]
        self.assertIsNone(case["scope"]["request_key"])
        self.assertIsNone(case["approval"])
        self.assertEqual(set(case["scope"]["decision"]), {"source", "id"})
        self.assertEqual(case["expected"], "inside")

    def test_no_case_holds_text_of_a_call(self):
        allowed = {"value", "resolved", "view"}
        for case in self.cases:
            text = json.dumps(case)
            for word in ("prompt", "argument", "credential", "token", "body"):
                self.assertNotIn(f'"{word}', text, case["name"])
            if case["execution"] and case["execution"]["path"]:
                self.assertEqual(set(case["execution"]["path"]), allowed, case["name"])


if __name__ == "__main__":
    unittest.main()
