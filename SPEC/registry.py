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
# Members that are distributed another way or not at all. Every workspace
# member is in exactly one of PACKAGES, IMAGES and INTERNAL: see `classify`.
# Linux packages ship in the container images and stay out of the registry
# until the blockers in SPEC/crate-rollout.md are resolved.
IMAGES = (
    "pasu-ebpf-common",
    "pasu-ebpf",
    "pasu-egress",
    "pasu-cli",
    "pasu-daemon",
)
# Not distributed. Their manifests set `publish = false`.
INTERNAL = (
    "pasu-observe",
    "pasu-correlation",
    "pasu-analyze",
    "pasu-integrity",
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


def classify(packages, registry=PACKAGES, images=IMAGES, internal=INTERNAL):
    """Problems with how the workspace members are divided into classes.

    The class of a member is declared here. It is never derived from whether
    the member is in the default build.
    """
    classes = {"registry": registry, "images": images, "internal": internal}
    found = []
    for name in sorted(packages):
        homes = [title for title, members in classes.items() if name in members]
        if not homes:
            found.append(f"{name} has no distribution class")
        elif len(homes) > 1:
            found.append(f"{name} is in more than one class: {', '.join(homes)}")
    for title, members in classes.items():
        for name in members:
            if name not in packages:
                found.append(f"{name} is listed as {title} and is not a workspace member")
    for name in internal:
        if name in packages and packages[name].get("publish") != []:
            found.append(f"{name} is internal, but its manifest allows publishing")
    for name in registry:
        if name in packages and packages[name].get("publish") == []:
            found.append(f"{name} is in the registry list, but its manifest forbids publishing")
    return found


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
    problems = classify(packages)
    if problems:
        raise ValueError("; ".join(problems))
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
