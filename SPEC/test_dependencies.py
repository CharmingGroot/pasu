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
            if dep["kind"] == "dev" and dep["name"] == "pasu-pii-kr":
                dep["kind"] = None
        self.assertIn("pasu-proxy", " ".join(check(self.data)))

    def test_default_feature_change(self):
        self.packages["pasu-audit"]["features"]["default"] = ["otel"]
        self.assertIn("pasu-audit", " ".join(check(self.data)))

    def test_analysis_library_coupled_to_storage(self):
        self.packages["pasu-correlation"]["dependencies"].append(
            {"name": "pasu-journal", "kind": None, "optional": False, "target": None}
        )
        self.assertIn("pasu-correlation", " ".join(check(self.data)))

    def test_guard_depends_on_analysis(self):
        for guard in ("pasu-proxy", "pasu-audit", "pasu-cli"):
            dep = {"name": "pasu-correlation", "kind": None, "optional": False, "target": None}
            self.packages[guard]["dependencies"].append(dep)
            self.assertIn(guard, " ".join(check(self.data)))
            self.packages[guard]["dependencies"].pop()

    def test_guard_default_feature_enables_the_journal(self):
        for guard in ("pasu-proxy", "pasu-audit"):
            default = self.packages[guard]["features"].setdefault("default", [])
            default.append("journal")
            self.assertIn(guard, " ".join(check(self.data)))
            default.pop()

    def test_kernel_member_in_portable_build(self):
        self.data["workspace_default_members"].append(self.packages["pasu-egress"]["id"])
        self.assertIn("pasu-egress", " ".join(check(self.data)))


# External packages that mark what a selection pulls in besides pasu code.
STORAGE = {"sqlite", "sqlite3-sys", "sqlite3-src"}
NETWORK = {"tokio", "axum", "hyper", "tonic", "reqwest"}
KERNEL = {"aya", "aya-obj", "aya-build", "aya-log"}


def resolved(args):
    """Every package Cargo resolves for a selection, without dev dependencies."""
    tree = subprocess.check_output(
        ["cargo", "tree", "--locked", "-e", "normal,build",
         "--prefix", "none", "--format", "{p}", "-p", *args.split()],
        cwd=SPEC.parent, text=True,
    )
    return {line.split()[0] for line in tree.splitlines() if line.strip()}


def problems(args, packages, internal, storage=False, network=False, kernel=False):
    """Compare a resolved selection with what it is allowed to contain."""
    found = []
    selected = {p for p in packages if p.startswith("pasu-") or p in {"opentelemetry-otlp", "chainette", "moldette"}}
    if args.split()[0] not in packages:
        found.append(f"{args}: the selection is empty")
    if selected != internal:
        found.append(f"{args}: internal packages {sorted(selected)}, expected {sorted(internal)}")
    for name, marker, allowed in (
        ("SQLite", STORAGE, storage), ("a network runtime", NETWORK, network),
        ("the eBPF toolchain", KERNEL, kernel),
    ):
        present = sorted(packages & marker)
        if present and not allowed:
            found.append(f"{args}: resolves {name} through {present}")
        if allowed and not present:
            found.append(f"{args}: expected {name} and found none")
    return found


class CompositionTest(unittest.TestCase):
    proxy = {"pasu-proxy", "pasu-core", "pasu-rules", "pasu-ui"}
    kr = {"pasu-pii-kr"}
    presidio = {"pasu-inspect-presidio"}
    audit = {"pasu-audit", "pasu-core"}
    linux = audit | {"pasu-egress", "pasu-rules", "pasu-ebpf", "pasu-ebpf-common"}
    journal = {"pasu-journal", "pasu-events"}

    def cases(self):
        """Selection, internal packages, then what else it may resolve."""
        proxy, kr, presidio, audit = self.proxy, self.kr, self.presidio, self.audit
        net = {"network": True}
        return {
            # Contracts and the analysis side: no storage, network or kernel.
            "pasu-events": ({"pasu-events"}, {}),
            "pasu-core": ({"pasu-core"}, {}),
            "pasu-observe": ({"pasu-observe", "pasu-events"}, {}),
            "pasu-correlation": ({"pasu-correlation", "pasu-events"}, {}),
            # Bytes in, findings out: no other pasu package, no storage.
            "pasu-integrity": ({"pasu-integrity"}, {}),
            "pasu-journal": (self.journal, {"storage": True}),
            # The analysis program reads journals, so it always links SQLite,
            # also when it is only given run record files.
            "pasu-analyze":
                ({"pasu-analyze", "pasu-correlation", "pasu-observe", "pasu-integrity"}
                 | self.journal,
                 {"storage": True}),
            # The rule and classification engines add no storage, network
            # runtime or pasu package.
            "pasu-analyze --features rules":
                ({"pasu-analyze", "pasu-correlation", "pasu-observe", "pasu-integrity"}
                 | self.journal | {"chainette", "moldette"},
                 {"storage": True}),
            "pasu-rules": ({"pasu-rules", "pasu-core"}, {}),
            "pasu-proxy": (proxy | kr | presidio, net),
            "pasu-proxy --no-default-features": (proxy, net),
            "pasu-proxy --no-default-features --features pii-kr": (proxy | kr, net),
            "pasu-proxy --no-default-features --features presidio": (proxy | presidio, net),
            "pasu-audit": (audit, {}),
            "pasu-audit --features otel": (audit | {"opentelemetry-otlp"}, net),
            "pasu-audit --features journal": (audit | self.journal, {"storage": True}),
            "pasu-proxy --no-default-features --features journal":
                (proxy | audit | self.journal, {"storage": True, "network": True}),
            "pasu-cli":
                (self.linux | {"pasu-cli", "pasu-events", "pasu-observe", "pasu-integrity"},
                 {"network": True, "kernel": True}),
            # The scanner takes a pasu package only when the adapter is asked for.
            "pasu-pii-kr": ({"pasu-pii-kr"}, {}),
            "pasu-pii-kr --no-default-features": ({"pasu-pii-kr"}, {}),
            "pasu-pii-kr --no-default-features --features inspector":
                ({"pasu-pii-kr", "pasu-core"}, {}),
        }

    def test_selected_packages(self):
        for args, (internal, extra) in self.cases().items():
            with self.subTest(args=args):
                self.assertEqual(problems(args, resolved(args), internal, **extra), [])

    def test_every_library_member_has_a_selection(self):
        selections = {args.split()[0] for args in self.cases()}
        # Covered by the selection that builds them.
        through = {"pasu-ebpf", "pasu-ebpf-common", "pasu-egress", "pasu-ui",
                   "pasu-inspect-presidio"}
        members = {p["name"] for p in metadata()["packages"]}
        self.assertEqual(members - selections - through, set())

    def test_a_resolved_graph_that_gained_a_dependency_fails(self):
        correlation = resolved("pasu-correlation")
        internal = {"pasu-correlation", "pasu-events"}
        self.assertEqual(problems("pasu-correlation", correlation, internal), [])
        for gained, word in (
            ({"sqlite"}, "SQLite"), ({"tokio"}, "network"), ({"aya"}, "eBPF"),
            ({"pasu-journal"}, "internal"), ({"pasu-core"}, "internal"),
        ):
            found = problems("pasu-correlation", correlation | gained, internal)
            self.assertTrue(any(word in line for line in found), (gained, found))
        # A guard selection that resolved the analysis library.
        audit = resolved("pasu-audit")
        found = problems("pasu-audit", audit | {"pasu-correlation"}, self.audit)
        self.assertTrue(found)
        # Nothing selected is not a pass, and neither is a missing expectation.
        self.assertTrue(problems("pasu-correlation", set(), internal))
        self.assertTrue(problems("pasu-journal", resolved("pasu-events"), {"pasu-events"},
                                 storage=True))

    def test_the_journal_feature_is_what_brings_storage_to_a_guard(self):
        for package in ("pasu-audit", "pasu-proxy --no-default-features"):
            self.assertEqual(resolved(package) & STORAGE, set(), package)
            self.assertNotEqual(resolved(f"{package} --features journal") & STORAGE, set(), package)


if __name__ == "__main__":
    unittest.main()
