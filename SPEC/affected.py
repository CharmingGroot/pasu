"""Which CI jobs a pull request needs, from the paths it changes.

`select` is a pure function of the changed paths, the dependency graphs at the
base and the head, and the job table in `ci-jobs.json`. Whenever it cannot be
sure, it selects every job and says why. Run as a program it reads the paths
from Git and prints the selection; it never fails a build on what it selects.
"""
import argparse
from dataclasses import dataclass, field
import fnmatch
import json
from pathlib import Path
import subprocess
import sys

SPEC = Path(__file__).resolve().parent
ROOT = SPEC.parent
EDGES = ("normal", "optional", "build", "dev")
PULL_REQUEST = "pull_request"


@dataclass
class Selection:
    full: bool
    """Every reason for a full run. Empty when `full` is false."""
    reasons: list = field(default_factory=list)
    """Crates with a changed file."""
    changed: list = field(default_factory=list)
    """The changed crates and every crate that depends on one, however far."""
    affected: list = field(default_factory=list)
    """Job name to the reason it runs. Jobs left out are skipped by plan."""
    jobs: dict = field(default_factory=dict)


def load_table(path=SPEC / "ci-jobs.json"):
    return json.loads(Path(path).read_text(encoding="utf-8"))


def load_graph(path=SPEC / "dependencies.json"):
    return json.loads(Path(path).read_text(encoding="utf-8"))


def matches(path, patterns):
    """Whether `path` matches a pattern. `*` stays inside one directory and
    `dir/**` covers everything below `dir`."""
    for pattern in patterns:
        if pattern.endswith("/**"):
            if path.startswith(pattern[:-2]):
                return True
        elif path.count("/") == pattern.count("/") and fnmatch.fnmatchcase(path, pattern):
            return True
    return False


def target(edge):
    """The crate an edge names, without a target note such as `x [cfg(unix)]`."""
    return edge.split(" [", 1)[0]


def consumers(graph):
    """Crate to the crates that name it on any kind of edge."""
    reverse = {name: set() for name in graph}
    for name, rule in graph.items():
        for key, edges in rule.items():
            if key == "default" or not isinstance(edges, list):
                continue
            kind = key.removeprefix("optional-")
            if kind not in EDGES:
                continue
            for edge in edges:
                reverse.setdefault(target(edge), set()).add(name)
    return reverse


def closure(changed, graphs):
    """`changed` and every consumer, through the edges of all `graphs`."""
    reverse = {}
    for graph in graphs:
        for name, users in consumers(graph).items():
            reverse.setdefault(name, set()).update(users)
    seen, queue = set(changed), list(changed)
    for name in queue:
        for user in sorted(reverse.get(name, ())):
            if user not in seen:
                seen.add(user)
                queue.append(user)
    return seen


def table_problems(table, graph):
    """What makes the job table unusable for `graph`."""
    problems = []
    jobs = table.get("jobs")
    if not isinstance(jobs, dict) or not jobs:
        return ["the job table lists no job"]
    covered = set()
    for name, job in sorted(jobs.items()):
        for crate in job.get("crates", []):
            if crate not in graph:
                problems.append(f"job {name} names {crate}, which is no workspace member")
            covered.add(crate)
    # A crate no job builds is still checked when a consumer of it is.
    for crate in sorted(set(graph) - covered):
        if not closure({crate}, [graph]) & covered:
            problems.append(f"{crate} is reached by no job")
    for name in table.get("always", []):
        if name not in jobs:
            problems.append(f"always lists {name}, which is no job")
    return problems


def select(paths, base, head, table, event=PULL_REQUEST, graph_errors=()):
    """Decide the jobs for one change.

    `paths` holds every path the change touches, with both the old and the
    new path of a move, or None when they could not be read. `base` and `head`
    are the dependency graphs before and after, None when unreadable.
    `graph_errors` are differences between `head` and the real manifests.
    """
    jobs = table.get("jobs", {}) if isinstance(table, dict) else {}
    reasons = []
    if event != PULL_REQUEST:
        reasons.append(f"event {event}: only pull requests are narrowed")
    if paths is None:
        reasons.append("the changed paths could not be read")
    if base is None or head is None:
        reasons.append("a dependency graph could not be read")
    elif set(base) != set(head):
        moved = ", ".join(sorted(set(base) ^ set(head)))
        reasons.append(f"workspace members were added or removed: {moved}")
    reasons.extend(f"graph differs from the manifests: {error}" for error in graph_errors)
    if head is not None:
        reasons.extend(f"job table: {problem}" for problem in table_problems(table, head))

    changed, inputs = set(), {}
    for path in sorted(set(paths or ())):
        if matches(path, table.get("shared", [])):
            reasons.append(f"shared file changed: {path}")
            continue
        parts = path.split("/")
        if parts[0] == "crates" and len(parts) > 2:
            if head is not None and base is not None and parts[1] in head and parts[1] in base:
                changed.add(parts[1])
            else:
                reasons.append(f"file of an unknown crate: {path}")
            continue
        users = sorted(name for name, job in jobs.items() if matches(path, job.get("inputs", [])))
        if users:
            for name in users:
                inputs.setdefault(name, path)
        elif not matches(path, table.get("docs", [])):
            reasons.append(f"unknown input: {path}")

    graphs = [g for g in (base, head) if g is not None]
    affected = closure(changed, graphs)
    for crate in sorted(changed & set(table.get("conservative", []))):
        reasons.append(f"{crate} changed: every job runs by rule")

    if reasons:
        return Selection(
            full=True,
            reasons=reasons,
            changed=sorted(changed),
            affected=sorted(affected),
            jobs={name: "full run" for name in sorted(jobs)},
        )
    chosen = {}
    for name, job in sorted(jobs.items()):
        hit = sorted(affected & set(job.get("crates", [])))
        if name in table.get("always", []):
            chosen[name] = "always"
        elif hit:
            chosen[name] = "crates: " + ", ".join(hit)
        elif name in inputs:
            chosen[name] = f"input: {inputs[name]}"
    return Selection(
        full=False, changed=sorted(changed), affected=sorted(affected), jobs=chosen
    )


def parse_name_status(raw):
    """Paths from `git diff -z --name-status -M`, or None when the output is
    not in that form. A move or a copy yields both of its paths."""
    fields = raw.split("\0")
    if fields and fields[-1] == "":
        fields.pop()
    paths, index = [], 0
    while index < len(fields):
        status = fields[index]
        if not status or status[0] not in "ACDMRTUX":
            return None
        count = 2 if status[0] in "RC" else 1
        names = fields[index + 1 : index + 1 + count]
        if len(names) != count or any(not name for name in names):
            return None
        paths.extend(names)
        index += 1 + count
    return paths


def git(*args):
    return subprocess.run(
        ["git", *args], cwd=ROOT, capture_output=True, text=True, check=False
    )


def read_change(base, head):
    """`(paths, base graph)` between the common ancestor of the two commits
    and `head`. Either is None when Git could not supply it."""
    ancestor = git("merge-base", base, head)
    if ancestor.returncode != 0 or not ancestor.stdout.strip():
        return None, None
    start = ancestor.stdout.strip()
    diff = git("diff", "-z", "--name-status", "-M", start, head)
    paths = parse_name_status(diff.stdout) if diff.returncode == 0 else None
    shown = git("show", f"{start}:SPEC/dependencies.json")
    try:
        graph = json.loads(shown.stdout) if shown.returncode == 0 else None
    except json.JSONDecodeError:
        graph = None
    return paths, graph


def render(selection, table):
    lines = ["### Affected crates (report only: every job still runs)", ""]
    if selection.full:
        lines.append("**Full run.** Reasons:")
        lines.extend(f"- {reason}" for reason in selection.reasons)
    else:
        lines.append("**Narrowed run.**")
    lines += ["", f"- Changed: {', '.join(selection.changed) or 'none'}"]
    lines += [f"- Affected: {', '.join(selection.affected) or 'none'}", ""]
    lines += ["| Job | Planned | Reason |", "| --- | --- | --- |"]
    for name in sorted(table["jobs"]):
        reason = selection.jobs.get(name)
        part = table.get("partial", {}).get(name)
        if reason:
            lines.append(f"| {name} | run | {reason} |")
        elif part:
            lines.append(f"| {name} | in part | {part} |")
        else:
            lines.append(f"| {name} | skip | not affected |")
    return "\n".join(lines) + "\n"


def main(argv):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--event", default=PULL_REQUEST)
    parser.add_argument("--base", default="")
    parser.add_argument("--head", default="HEAD")
    parser.add_argument("--metadata", action="store_true",
                        help="compare the graph with the real manifests through cargo")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)

    table = load_table()
    try:
        head = load_graph()
    except (OSError, json.JSONDecodeError):
        head = None
    paths, base = (None, None)
    if args.event == PULL_REQUEST and args.base:
        paths, base = read_change(args.base, args.head)
    errors = []
    if args.metadata:
        sys.path.insert(0, str(SPEC))
        try:
            import check_dependencies
            errors = check_dependencies.check(check_dependencies.metadata())
        except (OSError, subprocess.CalledProcessError, json.JSONDecodeError) as error:
            errors = [f"cargo metadata failed: {error}"]
    selection = select(paths, base, head, table, event=args.event, graph_errors=errors)
    if args.json:
        print(json.dumps(selection.__dict__, indent=2, sort_keys=True))
    else:
        print(render(selection, table))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
