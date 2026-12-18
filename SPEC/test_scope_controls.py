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


def order(first, then):
    """Whether `first` ended before `then` began, by their whole intervals."""
    if first["clock"] != then["clock"]:
        return "unknown"
    (began, ended), (next_began, next_ended) = interval(first), interval(then)
    if ended <= next_began:
        return "before"
    if next_ended <= began:
        return "after"
    return "overlap"


def within(time, valid):
    """Where an interval lies against the period `[from, until)`."""
    if time["clock"] != valid["clock"]:
        return "unknown"
    began, ended = interval(time)
    if ended <= valid["from"]:
        return "early"
    if began >= valid["until"]:
        return "late"
    if began < valid["from"] or ended > valid["until"]:
        return "across"
    return "inside"


def components(path):
    """The components of an absolute, resolved path, or nothing."""
    if not path.startswith("/"):
        return None
    parts = [part for part in path.split("/") if part]
    return None if {".", ".."} & set(parts) else parts


def same_view(stated, seen):
    """One host, boot, mount namespace lifetime and filesystem root, all
    recorded on both sides."""
    keys = ("host", "boot", "mount_namespace", "root")
    whole = lambda view: isinstance(view, dict) and all(view.get(key) is not None for key in keys)
    return whole(stated) and whole(seen) and all(stated[key] == seen[key] for key in keys)


def located(stated, seen):
    """A stated path against an observed one: both resolved, in one view."""
    if seen is None or not seen["resolved"] or not same_view(stated["view"], seen["view"]):
        return None, None
    want, have = components(stated["value"]), components(seen["value"])
    return (None, None) if want is None or have is None else (want, have)


def holds(dimension, stated, run):
    """One stated condition against what was observed: True, False, or None
    when the two cannot be compared."""
    state, seen = stated["state"], run[dimension]
    if state == "not_supported":
        return None
    if state in ("unrestricted", "forbidden"):
        # Nothing observed shows neither that it was done nor that it was not.
        return None if seen is None else state == "unrestricted"
    if dimension == "tool":
        return seen == stated["value"]
    if dimension == "host":
        if seen is None or not seen["named_by_guard"]:
            return None
        name, value = seen["value"], stated["value"]
        if state == "suffix":
            return name == value[1:] or name.endswith(value)
        return name == value
    want, have = located(stated, seen)
    if want is None:
        return None
    return have[: len(want)] == want if state == "prefix" else have == want


def compare(case):
    scope, run = case["scope"], case["execution"]
    if run is None:
        return "not_executed"
    # Which scope it is, and whose: no trusted tie, no comparison.
    if scope["run"] is None or scope["run"] != run["run"]:
        return "not_comparable"
    approval = case["approval"] if scope["asked"] else None
    if scope["asked"]:
        if scope["request_key"] is None or approval is None:
            return "not_comparable"
        if approval["issuer"] not in case["trusted_approvers"]:
            return "not_comparable"
        # The answer is a record of its own and says what it answers.
        if (approval["request_key"], approval["decision"]) != (scope["request_key"], scope["decision"]):
            return "not_comparable"
        tool = scope["conditions"]["tool"]
        if tool["state"] == "exact" and approval["target"]["tool"] != tool["value"]:
            return "not_comparable"
        if approval["answer"] != "approved":
            return "outside"
    policy = case["policy_at_execution"]
    if policy is None or policy["state"] != "verified":
        return "not_comparable"
    if policy["digest"] != scope["policy"]["digest"]:
        return "policy_changed"

    found = set()
    when, valid = run["occurred"], scope["valid"]
    if approval is not None:
        found.add({"before": "ok", "after": "not_in_force", "overlap": "on_boundary"}.get(order(approval["at"], when), "unknown"))
        if valid is not None:
            found.add({"inside": "ok", "across": "on_boundary", "unknown": "unknown"}.get(within(approval["at"], valid), "not_in_force"))
    if valid is not None:
        found.add({"inside": "ok", "early": "not_in_force", "late": "expired", "across": "on_boundary", "unknown": "unknown"}[within(when, valid)])
    # Only the one who gave the scope withdraws it, and by naming it.
    issuer = approval["issuer"] if approval is not None else scope["issuer"]
    for withdrawal in case["withdrawals"]:
        if withdrawal["issuer"] != issuer:
            continue
        if "scope" not in withdrawal:
            return "not_comparable"
        if withdrawal["scope"] != scope["ref"]:
            continue
        found.add({"before": "withdrawn", "after": "ok", "overlap": "on_boundary"}.get(order(withdrawal["at"], when), "unknown"))
    # What is known to end the scope comes before what is not known.
    for result in ("not_in_force", "expired", "withdrawn", "unknown", "on_boundary"):
        if result in found:
            return result

    # Inside only when every stated condition was compared and held.
    answers = [
        holds(dimension, stated, run)
        for dimension, stated in scope["conditions"].items()
        if dimension != "period" and stated["state"] != "not_specified"
    ]
    if False in answers:
        return "outside"
    if None in answers or scope["conditions"]["period"]["state"] != "not_specified":
        return "not_comparable"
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
                state = "suffix" if key == "host" and value.startswith(".") else "exact"
                self.assertEqual(want["conditions"][key], {"state": state, "value": value}, name)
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

    def named(self, name):
        (case,) = [c for c in self.cases if c["name"] == name]
        return case

    def changed(self, name, change):
        case = json.loads(json.dumps(self.named(name)))
        change(case)
        return compare(case)

    def test_inside_is_lost_when_one_thing_it_rests_on_is_taken_away(self):
        # Each change alone takes away one thing an approved and timely run
        # rests on. None of them leaves it inside.
        base = "approved-and-run-inside-the-period"
        self.assertEqual(compare(self.named(base)), "inside")

        def put(path, value):
            def change(case):
                *keys, last = path.split(".")
                for key in keys:
                    case = case[key]
                case[last] = value

            return change

        occurred = self.named(base)["execution"]["occurred"]
        issuer = self.named(base)["approval"]["issuer"]
        changes = {
            "run before the approval": (put("execution.occurred.ns", 12), "not_in_force"),
            "another request key in the scope": (put("scope.request_key", "k2"), "not_comparable"),
            "another request key in the answer": (put("approval.request_key", "k2"), "not_comparable"),
            "an issuer not trusted": (put("approval.issuer", "not-trusted"), "not_comparable"),
            "no approver trusted": (put("trusted_approvers", []), "not_comparable"),
            "a withdrawal over the run that names no scope": (
                put("withdrawals", [{"issuer": issuer, "at": dict(occurred)}]),
                "not_comparable",
            ),
            "a withdrawal over the run": (
                put("withdrawals", [{"issuer": issuer, "scope": self.named(base)["scope"]["ref"], "at": dict(occurred)}]),
                "on_boundary",
            ),
            "a forbidden tool": (put("scope.conditions.tool", {"state": "forbidden"}), "outside"),
            "a path condition not supported": (put("scope.conditions.path", {"state": "not_supported"}), "not_comparable"),
            "a host stated and none observed": (
                put("scope.conditions.host", {"state": "exact", "value": "api.example.test"}),
                "not_comparable",
            ),
            "a period condition with no period": (put("scope.conditions.period", {"state": "not_supported"}), "not_comparable"),
            "the end of the period": (put("execution.occurred.ns", 20), "expired"),
            "another generation": (put("execution.run", {"host": "host-1", "boot": "boot-1", "cgroup": 4101, "generation": 1001}), "not_comparable"),
            "no policy recorded at the run": (put("policy_at_execution", None), "not_comparable"),
        }
        for title, (change, want) in changes.items():
            self.assertEqual(self.changed(base, change), want, title)

    def test_a_scope_a_rule_gave_alone_is_not_tied_to_an_answer(self):
        # An answer beside a decision that asked no one is not read at all.
        name = "rule-allows-with-no-approval"

        def answered(case):
            case["approval"] = {"issuer": "nobody", "decision": {}, "request_key": "x", "target": {"tool": "x"}, "answer": "denied", "at": {"clock": "boot", "ns": 99, "precision_ns": 1}}

        self.assertEqual(self.changed(name, answered), "inside")

    def test_the_root_holds_every_resolved_path_of_its_view(self):
        self.assertEqual(components("/"), [])
        self.assertEqual(components("//srv//data/"), ["srv", "data"])
        self.assertIsNone(components("srv/data"))
        self.assertIsNone(components("/srv/../etc"))

    def test_every_case_states_who_is_trusted_and_what_the_policy_was(self):
        for case in self.cases:
            self.assertIn("trusted_approvers", case, case["name"])
            self.assertIn("policy_at_execution", case, case["name"])
            self.assertEqual(set(case["scope"]["ref"]), {"source", "id"}, case["name"])
            self.assertEqual(case["scope"]["policy"]["semantics_version"], 1, case["name"])
            for withdrawal in case["withdrawals"]:
                self.assertLessEqual(set(withdrawal), {"issuer", "scope", "at"}, case["name"])


if __name__ == "__main__":
    unittest.main()
