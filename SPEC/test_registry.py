"""Registry eligibility tests. No network, tags or credentials required."""
import unittest
from registry import check_tag


class ReleaseTag(unittest.TestCase):
    def test_exact_stable_version(self):
        check_tag("v0.3.1", "0.3.1")

    def test_invalid_and_mismatched_tags(self):
        for tag in ["v0.3.2", "0.3.1", "v0.3.1-rc.1", "v0.3.1\n", "v0.3.01", "v0x3x1"]:
            with self.subTest(tag=tag), self.assertRaises(ValueError):
                check_tag(tag, "0.3.1")


if __name__ == "__main__":
    unittest.main()
