"""Registry eligibility tests. No network, tags or credentials required."""
import unittest
from pathlib import Path

from check_dependencies import metadata
from registry import PACKAGES, check_closed, check_tag, pending

ROOT = Path(__file__).resolve().parents[1]


class ReleaseTag(unittest.TestCase):
    versions = dict.fromkeys(PACKAGES, "0.3.1")

    def test_exact_stable_version(self):
        self.assertEqual(check_tag("v0.3.1", self.versions), "0.3.1")

    def test_invalid_and_mismatched_tags(self):
        for tag in ["v0.3.2", "0.3.1", "v0.3.1-rc.1", "v0.3.1\n", "v0.3.01", "v0x3x1"]:
            with self.subTest(tag=tag), self.assertRaises(ValueError):
                check_tag(tag, self.versions)

    def test_one_package_left_behind(self):
        for name in PACKAGES:
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, name):
                check_tag("v0.3.1", {**self.versions, name: "0.3.0"})
        with self.assertRaises(ValueError):
            check_tag("v0.3.1", {})


class Pending(unittest.TestCase):
    def test_a_stopped_release_resumes_with_the_rest(self):
        done = {"pasu-core", "pasu-events"}
        rest = pending("0.3.1", lambda n: {"0.3.0", "0.3.1"} if n in done else {"0.3.0"})
        self.assertEqual(rest, [n for n in PACKAGES if n not in done])

    def test_nothing_left(self):
        self.assertEqual(pending("0.3.1", lambda _: {"0.3.1"}), [])

    def test_a_new_package_needs_a_manual_first_version(self):
        with self.assertRaisesRegex(ValueError, "manually: pasu-ui"):
            pending("0.3.1", lambda n: None if n == "pasu-ui" else {"0.3.0"})

    def test_an_unreachable_registry_is_not_an_empty_one(self):
        def down(_):
            raise OSError("no route")

        with self.assertRaises(OSError):
            pending("0.3.1", down)


class Workspace(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data = metadata()
        cls.packages = {p["name"]: p for p in cls.data["packages"]}

    def test_the_list_is_every_publishable_portable_package(self):
        default = set(self.data["workspace_default_members"])
        expected = {
            p["name"] for p in self.data["packages"]
            if p["publish"] != [] and (p["id"] in default or p["name"] in ("pasu-events", "pasu-journal"))
        }
        self.assertEqual(set(PACKAGES), expected)

    def test_published_packages_need_only_published_packages(self):
        check_closed(self.packages)
        broken = {**self.packages, "pasu-core": {"dependencies": [{"name": "pasu-ebpf"}]}}
        with self.assertRaisesRegex(ValueError, "pasu-ebpf"):
            check_closed(broken)

    def test_dependencies_come_first(self):
        for name in PACKAGES:
            for dep in self.packages[name]["dependencies"]:
                if dep["name"] in PACKAGES:
                    self.assertLess(PACKAGES.index(dep["name"]), PACKAGES.index(name))


class WorkflowIdentity(unittest.TestCase):
    def test_trusted_filename_and_isolated_permissions(self):
        directory = ROOT / ".github" / "workflows"
        release = (directory / "release.yml").read_text()
        verify, publish = release.split("\n  publish:\n")
        self.assertIn("environment: crates-io", publish)
        self.assertIn("id-token: write", publish)
        self.assertIn("SPEC/registry.py pending", publish)
        self.assertNotIn("id-token", verify)
        self.assertNotIn("environment:", verify)
        self.assertIn("vars.CRATES_IO_TRUSTED == 'true'", verify)
        self.assertNotIn("cargo publish --workspace", release)
        self.assertNotIn("packages: write", release)
        images = (directory / "images.yml").read_text()
        self.assertIn("packages: write", images)
        self.assertNotIn("id-token: write", images)
        self.assertNotIn("cargo publish", images)
        self.assertFalse((directory / "crates.yml").exists())


if __name__ == "__main__":
    unittest.main()
