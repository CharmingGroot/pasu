"""Check the tag against the one approved package in Cargo metadata."""
import json
import os
import re
import subprocess


def check_tag(tag, version):
    number = r"(?:0|[1-9][0-9]*)"
    if not re.fullmatch(rf"v{number}\.{number}\.{number}", tag) or tag != f"v{version}":
        raise ValueError("Expected stable release tag matching pasu-events")


if __name__ == "__main__":
    data = json.loads(subprocess.check_output([
        "cargo", "metadata", "--locked", "--no-deps", "--format-version", "1"
    ]))
    package, = (item for item in data["packages"] if item["name"] == "pasu-events")
    check_tag(os.environ["GITHUB_REF_NAME"], package["version"])
