"""Check declared workspace edges, including optional and inactive targets."""
import json
from pathlib import Path
import subprocess
import sys

SPEC = Path(__file__).resolve().parent


def metadata():
    return json.loads(subprocess.check_output(
        ["cargo", "metadata", "--locked", "--no-deps", "--format-version", "1"],
        cwd=SPEC.parent,
    ))


def check(data):
    policy = json.loads((SPEC / "dependencies.json").read_text(encoding="utf-8"))
    packages = {p["name"]: p for p in data["packages"]}
    errors = []
    for name in sorted(packages.keys() ^ policy.keys()):
        errors.append(f"{name}: workspace and SPEC package lists differ")
    for name in sorted(packages.keys() & policy.keys()):
        package, rule = packages[name], policy[name]
        default_member = package["id"] in data["workspace_default_members"]
        if default_member != rule.get("portable", True):
            errors.append(f"{name}: default workspace membership changed")
        actual = {"default": package["features"].get("default", [])}
        for dep in package["dependencies"]:
            target = dep["name"]
            if target not in packages and not target.startswith("pasu-"):
                continue
            kind = dep["kind"] or "normal"
            if dep["optional"]:
                kind = "optional" if kind == "normal" else f"optional-{kind}"
            if dep["target"]:
                target += f' [{dep["target"]}]'
            actual.setdefault(kind, []).append(target)
        for key in sorted((rule.keys() | actual.keys()) - {"portable"}):
            expected = sorted(rule.get(key, []))
            found = sorted(actual.get(key, []))
            if expected != found:
                errors.append(f"{name} {key}: expected {expected}, found {found}")
    return errors


if __name__ == "__main__":
    problems = check(metadata())
    if problems:
        sys.exit("\n".join(problems))
    print("Workspace dependency policy passed.")
