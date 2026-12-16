"""Regression cases for the workspace composition specification."""
import copy
import subprocess
import unittest

from check_dependencies import SPEC, check, metadata


class WorkspaceTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.baseline = metadata()

    def setUp(self):
        self.data = copy.deepcopy(self.baseline)
        self.packages = {p["name"]: p for p in self.data["packages"]}

    def test_existing_combinations(self):
        self.assertEqual(check(self.data), [])

    def test_independent_contracts(self):
        for src, dst in [("pasu-core", "pasu-events"), ("pasu-events", "pasu-core")]:
            dep = {"name": dst, "kind": None, "optional": False, "target": None}
            self.packages[src]["dependencies"].append(dep)
            self.assertIn(src, " ".join(check(self.data)))
            self.packages[src]["dependencies"].pop()

    def test_reverse_edge(self):
        self.packages["pasu-core"]["dependencies"].append(
            {"name": "pasu-ui", "kind": None, "optional": False, "target": None}
        )
        self.assertIn("pasu-core", " ".join(check(self.data)))

    def test_optional_edge_under_alias(self):
        self.packages["pasu-rules"]["dependencies"].append(
            {"name": "pasu-audit", "rename": "log", "kind": None,
             "optional": True, "target": 'cfg(target_os = "linux")'}
        )
        self.assertIn("pasu-audit", " ".join(check(self.data)))

    def test_build_becomes_normal(self):
        for dep in self.packages["pasu-egress"]["dependencies"]:
            if dep["name"] == "pasu-ebpf":
                dep["kind"] = None
        self.assertIn("pasu-egress", " ".join(check(self.data)))

    def test_dev_becomes_normal(self):
        for dep in self.packages["pasu-proxy"]["dependencies"]:
            if dep["kind"] == "dev" and dep["name"] == "pasu-inspect-pii-kr":
                dep["kind"] = None
        self.assertIn("pasu-proxy", " ".join(check(self.data)))

    def test_default_feature_change(self):
        self.packages["pasu-audit"]["features"]["default"] = ["otel"]
        self.assertIn("pasu-audit", " ".join(check(self.data)))

    def test_kernel_member_in_portable_build(self):
        self.data["workspace_default_members"].append(self.packages["pasu-egress"]["id"])
        self.assertIn("pasu-egress", " ".join(check(self.data)))


class CompositionTest(unittest.TestCase):
    def test_selected_packages(self):
        proxy = {"pasu-proxy", "pasu-core", "pasu-rules", "pasu-ui"}
        kr = {"pasu-inspect-pii-kr", "pasu-pii-kr"}
        presidio = {"pasu-inspect-presidio"}
        audit = {"pasu-audit", "pasu-core"}
        linux = audit | {"pasu-egress", "pasu-rules", "pasu-ebpf", "pasu-ebpf-common"}
        cases = {
            "pasu-events": {"pasu-events"},
            "pasu-journal": {"pasu-journal", "pasu-events"},
            "pasu-observe": {"pasu-observe", "pasu-events"},
            "pasu-correlation": {"pasu-correlation", "pasu-events"},
            "pasu-analyze":
                {"pasu-analyze", "pasu-correlation", "pasu-journal", "pasu-events"},
            "pasu-proxy": proxy | kr | presidio,
            "pasu-proxy --no-default-features": proxy,
            "pasu-proxy --no-default-features --features pii-kr": proxy | kr,
            "pasu-proxy --no-default-features --features presidio": proxy | presidio,
            "pasu-audit": audit,
            "pasu-audit --features otel": audit | {"opentelemetry-otlp"},
            "pasu-audit --features journal": audit | {"pasu-journal", "pasu-events"},
            "pasu-proxy --no-default-features --features journal":
                proxy | audit | {"pasu-journal", "pasu-events"},
            "pasu-cli": linux | {"pasu-cli", "pasu-events", "pasu-observe"},
            "pasu-daemon": linux | {"pasu-daemon"},
            "pasu-pii-kr --no-default-features": {"pasu-pii-kr"},
        }
        for args, expected in cases.items():
            with self.subTest(args=args):
                tree = subprocess.check_output(
                    ["cargo", "tree", "--locked", "-e", "normal,build",
                     "--prefix", "none", "--format", "{p}", "-p", *args.split()],
                    cwd=SPEC.parent, text=True,
                )
                packages = {line.split()[0] for line in tree.splitlines() if line.strip()}
                selected = {p for p in packages if p.startswith("pasu-") or p == "opentelemetry-otlp"}
                self.assertEqual(selected, expected)


if __name__ == "__main__":
    unittest.main()
