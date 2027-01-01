"""Registry eligibility tests. No network, tags or credentials required."""
import re
import unittest
from pathlib import Path

from check_dependencies import metadata
from registry import IMAGES, INTERNAL, PACKAGES, check_closed, check_tag, classify, pending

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

    def test_every_member_has_one_declared_class(self):
        self.assertEqual(classify(self.packages), [])
        self.assertEqual(
            set(PACKAGES) | set(IMAGES) | set(INTERNAL), set(self.packages)
        )

    def test_the_class_is_not_the_default_build(self):
        default = {
            p["name"] for p in self.data["packages"]
            if p["id"] in self.data["workspace_default_members"]
        }
        # Published and outside the default build, and the reverse never.
        self.assertTrue(set(PACKAGES) - default)
        self.assertEqual(default - set(PACKAGES), set())

    def test_an_unclassified_member_fails(self):
        added = {**self.packages, "pasu-new": {"publish": None, "dependencies": []}}
        self.assertIn("pasu-new has no distribution class", classify(added))

    def test_an_internal_package_in_the_registry_list_fails(self):
        for name in INTERNAL:
            with self.subTest(name=name):
                found = classify(self.packages, registry=PACKAGES + (name,))
                self.assertTrue(any("more than one class" in line for line in found), found)
                moved = tuple(n for n in INTERNAL if n != name)
                found = classify(self.packages, registry=PACKAGES + (name,), internal=moved)
                self.assertIn(
                    f"{name} is in the registry list, but its manifest forbids publishing", found
                )

    def test_an_internal_manifest_that_allows_publishing_fails(self):
        for name in INTERNAL:
            opened = {**self.packages, name: {**self.packages[name], "publish": None}}
            self.assertIn(
                f"{name} is internal, but its manifest allows publishing", classify(opened)
            )

    def test_a_listed_package_that_left_the_workspace_fails(self):
        rest = {n: p for n, p in self.packages.items() if n != "pasu-cli"}
        self.assertTrue(any("not a workspace member" in line for line in classify(rest)))

    def test_the_rollout_document_lists_every_member_in_its_class(self):
        text = (ROOT / "SPEC" / "crate-rollout.md").read_text(encoding="utf-8")
        sections = {
            "## Registry packages": PACKAGES,
            "## Container image packages": IMAGES,
            "## Internal packages": INTERNAL,
        }
        policy = __import__("json").loads(
            (ROOT / "SPEC" / "dependencies.json").read_text(encoding="utf-8")
        )
        for title, members in sections.items():
            start = text.index(title)
            end = text.find("\n## ", start + 1)
            body = text[start:end if end != -1 else None]
            rows = {
                cells[0].strip("` "): cells
                for cells in (
                    [c.strip() for c in line.strip("|").split("|")]
                    for line in body.splitlines() if line.startswith("| `pasu-")
                )
            }
            self.assertEqual(set(rows), set(members), title)
            if members is PACKAGES:
                continue
            for name, cells in rows.items():
                needs = {n.strip("` ") for n in cells[1].split(",") if n.strip("` ") != "None"}
                rule = policy[name]
                self.assertEqual(needs, set(rule.get("normal", [])) | set(rule.get("build", [])), name)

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

    def test_only_the_draft_of_the_app_may_write(self):
        text = (ROOT / ".github" / "workflows" / "app.yml").read_text()
        build, draft = text.split("\n  draft:\n")
        self.assertNotIn("write", build)
        self.assertIn("contents: write", draft)
        self.assertIn("github.ref_type == 'tag'", draft)
        self.assertIn("--draft", draft)
        self.assertNotIn("secrets.", text)
        # An action runs with what the job may do, so each is one exact commit.
        for action in re.findall(r"uses: (\S+)", text):
            self.assertRegex(action, r"@[0-9a-f]{40}$")

    def test_the_app_has_the_version_of_the_tag(self):
        versions = [re.search(r'^version = "(.+)"$', (ROOT / path).read_text(), re.M)[1]
                    for path in ("Cargo.toml", "app/Cargo.toml")]
        self.assertEqual(*versions)


if __name__ == "__main__":
    unittest.main()
