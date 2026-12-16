"""Select what one release tag may publish to crates.io.

Every package below shares the workspace version. Run `check` for the tag and
the manifests alone. Run `pending` to also ask the registry which packages
still lack this version, so a release that stopped halfway can be resumed.
"""
import json
import os
import re
import subprocess
import sys
import urllib.error
import urllib.request

PACKAGES = (
    "pasu-core",
    "pasu-events",
    "pasu-journal",
    "pasu-pii-kr",
    "pasu-rules",
    "pasu-audit",
    "pasu-ui",
    "pasu-inspect-pii-kr",
    "pasu-inspect-presidio",
    "pasu-proxy",
)
INDEX = "https://index.crates.io/{}/{}/{}"


def check_tag(tag, versions):
    """Return the version to publish. `versions` maps package names to versions."""
    number = r"(?:0|[1-9][0-9]*)"
    if not re.fullmatch(rf"v{number}\.{number}\.{number}", tag):
        raise ValueError("Expected a stable release tag such as v0.3.1")
    for name in PACKAGES:
        if versions.get(name) != tag[1:]:
            raise ValueError(f"{name} is {versions.get(name)}, but the tag is {tag}")
    return tag[1:]


def check_closed(packages):
    """A published package cannot depend on a pasu package that is not."""
    for name in PACKAGES:
        for dep in packages[name]["dependencies"]:
            if dep["name"] in packages and dep["name"] not in PACKAGES:
                raise ValueError(f"{name} needs {dep['name']}, which is not published")


def published(name):
    """Versions in the registry, yanked ones included. Raise if unknown."""
    url = INDEX.format(name[:2], name[2:4], name)
    try:
        with urllib.request.urlopen(url, timeout=30) as response:
            lines = response.read().decode().splitlines()
    except urllib.error.HTTPError as error:
        if error.code in (404, 410, 451):
            return None
        raise
    return {json.loads(line)["vers"] for line in lines if line}


def pending(version, lookup=published):
    """Packages that still need `version`, in an order cargo accepts."""
    found = {name: lookup(name) for name in PACKAGES}
    new = [name for name, versions in found.items() if versions is None]
    if new:
        # Trusted Publishing works only after a manual first version.
        raise ValueError(f"Publish the first version manually: {', '.join(new)}")
    return [name for name, versions in found.items() if version not in versions]


def main(command):
    data = json.loads(subprocess.check_output([
        "cargo", "metadata", "--locked", "--no-deps", "--format-version", "1"
    ]))
    packages = {item["name"]: item for item in data["packages"]}
    check_closed(packages)
    version = check_tag(
        os.environ["GITHUB_REF_NAME"],
        {name: item["version"] for name, item in packages.items()},
    )
    names = PACKAGES if command == "check" else pending(version)
    print(" ".join(f"-p {name}" for name in names))


if __name__ == "__main__":
    if sys.argv[1:] not in (["check"], ["pending"]):
        sys.exit("usage: registry.py check|pending")
    try:
        main(sys.argv[1])
    except ValueError as error:
        sys.exit(f"error: {error}")
