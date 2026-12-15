"""Registry eligibility tests. No network, tags or credentials required."""
import unittest
from pathlib import Path
from registry import check_tag


class ReleaseTag(unittest.TestCase):
    def test_exact_stable_version(self):
        check_tag("v0.3.1", "0.3.1")

    def test_invalid_and_mismatched_tags(self):
        for tag in ["v0.3.2", "0.3.1", "v0.3.1-rc.1", "v0.3.1\n", "v0.3.01", "v0x3x1"]:
            with self.subTest(tag=tag), self.assertRaises(ValueError):
                check_tag(tag, "0.3.1")


class WorkflowIdentity(unittest.TestCase):
    def test_trusted_filename_and_isolated_permissions(self):
        directory = Path(__file__).resolve().parents[1] / ".github" / "workflows"
        release = (directory / "release.yml").read_text()
        self.assertIn("environment: crates-io", release)
        self.assertIn("id-token: write", release)
        self.assertIn("cargo publish --locked --registry crates-io -p pasu-events", release)
        self.assertNotIn("packages: write", release)
        images = (directory / "images.yml").read_text()
        self.assertIn("packages: write", images)
        self.assertNotIn("id-token: write", images)
        self.assertNotIn("cargo publish", images)
        self.assertFalse((directory / "crates.yml").exists())


if __name__ == "__main__":
    unittest.main()
