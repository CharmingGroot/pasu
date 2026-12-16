"""The responsibility table and the Cargo graph in README.md match the workspace."""

import json
import pathlib
import re
import subprocess
import unittest

SPEC = pathlib.Path(__file__).parent
README = (SPEC / "README.md").read_text(encoding="utf-8")


def section(title):
    start = README.index(f"## {title}\n")
    end = README.find("\n## ", start + 1)
    return README[start:end if end != -1 else None]


class ArchitectureTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.policy = json.loads((SPEC / "dependencies.json").read_text(encoding="utf-8"))
        cls.metadata = json.loads(subprocess.check_output(
            ["cargo", "metadata", "--locked", "--no-deps", "--format-version", "1"],
            cwd=SPEC.parent,
        ))

    def test_every_target_has_a_responsibility_row(self):
        rows = [
            [cell.strip() for cell in line.strip("|").split("|")]
            for line in section("Responsibilities").splitlines()
            if line.startswith("| ") and not line.startswith("| ---") and not line.startswith("| Role")
        ]
        listed = {}
        for row in rows:
            self.assertEqual(len(row), 7, row)
            listed.setdefault(row[1], []).append(row[2])
            for cell in row:
                self.assertTrue(cell, row)
        packages = {p["name"]: p for p in self.metadata["packages"]}
        self.assertEqual(set(listed), set(packages))
        for name, package in packages.items():
            targets = " ".join(listed[name])
            kinds = {kind for target in package["targets"] for kind in target["kind"]}
            if "lib" in kinds:
                self.assertIn("lib", targets, name)
            for target in package["targets"]:
                # The kernel object of pasu-ebpf is described, not named.
                if "bin" in target["kind"] and name != "pasu-ebpf":
                    self.assertIn(f"`{target['name']}`", targets, name)

    def test_the_graph_is_the_declared_dependency_policy(self):
        graph = re.search(r"```mermaid\n(.*?)```", section("Cargo dependencies"), re.S).group(1)
        names = dict(re.findall(r"^\s+(\w+)\[(pasu-[\w-]+)\]$", graph, re.M))
        self.assertEqual(set(names.values()), set(self.policy))
        drawn = set()
        for source, label, target in re.findall(
            r"^\s+(\w+) (?:-->|-\. (\w+) \.->) (\w+)$", graph, re.M
        ):
            drawn.add((names[source], label or "normal", names[target]))
        declared = {
            (name, kind, target)
            for name, rule in self.policy.items()
            for kind in ("normal", "optional", "build")
            for target in rule.get(kind, [])
        }
        self.assertEqual(drawn, declared)

    def test_the_contracts_and_the_analysis_side_stay_apart(self):
        edges = {
            (name, target)
            for name, rule in self.policy.items()
            for kind in ("normal", "optional", "build", "dev")
            for target in rule.get(kind, [])
        }
        self.assertNotIn(("pasu-core", "pasu-events"), edges)
        self.assertNotIn(("pasu-events", "pasu-core"), edges)
        analysis = {"pasu-correlation", "pasu-analyze"}
        guard = {
            "pasu-core", "pasu-rules", "pasu-audit", "pasu-ui", "pasu-proxy",
            "pasu-egress", "pasu-cli", "pasu-daemon", "pasu-ebpf", "pasu-ebpf-common",
            "pasu-inspect-pii-kr", "pasu-inspect-presidio", "pasu-pii-kr",
        }
        for source, target in edges:
            self.assertFalse(source in guard and target in analysis, (source, target))
            self.assertFalse(source in analysis and target in guard, (source, target))

    def test_development_dependencies_are_listed(self):
        text = section("Cargo dependencies")
        for name, rule in self.policy.items():
            for target in rule.get("dev", []):
                self.assertIn(f"| {name} | {target} |", text)


if __name__ == "__main__":
    unittest.main()
