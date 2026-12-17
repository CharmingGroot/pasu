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
import re
import subprocess
import sys

SPEC = Path(__file__).resolve().parent
ROOT = SPEC.parent
EDGES = ("normal", "optional", "build", "dev")
PULL_REQUEST = "pull_request"
"""The job that prints the selection. It is in the workflow and not in the
table, which plans the others."""
REPORT_JOB = "affected"
WORKFLOW = ROOT / ".github" / "workflows" / "ci.yml"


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


UNSET = object()


MATRIX = "      matrix:"
GROUP = re.compile(r"        group: \[([^\]\n#]+)\]")


def matrix_groups(body):
    """The groups of a job's matrix: an empty list when the job has none,
    None when it has one this reader does not understand.

    `body` holds the job's lines without blank lines and comments. The one
    form accepted is a matrix under `strategy` whose whole content is a
    single `group: [a, b]` line. Anything else in it, such as another axis,
    `include`, `exclude` or a second `group`, changes which jobs run in ways
    that are not worked out here.
    """
    mentions = [i for i, line in enumerate(body) if re.match(r"\s*matrix\b", line)]
    if not mentions:
        return []
    if len(mentions) != 1 or body[mentions[0]] != MATRIX:
        return None
    start = mentions[0] + 1
    inside = []
    for line in body[start:]:
        if len(line) - len(line.lstrip(" ")) <= len(MATRIX) - len(MATRIX.lstrip(" ")):
            break
        inside.append(line)
    if len(inside) != 1:
        return None
    match = GROUP.fullmatch(inside[0])
    if not match:
        return None
    names = [group.strip() for group in match.group(1).split(",")]
    if len(set(names)) != len(names):
        return None
    if not all(re.fullmatch(r"[A-Za-z_][\w-]*", group) for group in names):
        return None
    return names


def workflow_jobs(text):
    """The jobs a workflow file defines, with one name per matrix group in
    the form the job table uses, or None when the text is not understood.

    This is not a YAML parser. It accepts the one plain form the workflow is
    written in and refuses everything else: a job it did not recognize would
    be a job left out of the comparison with the table, silently.
    """
    lines = text.split("\n")
    if lines.count("jobs:") != 1:
        return None
    blocks, name = {}, None
    for line in lines[lines.index("jobs:") + 1:]:
        if line.strip() == "" or line.lstrip().startswith("#"):
            continue
        indent = len(line) - len(line.lstrip(" "))
        if indent == 0:
            # A later top-level key ends the jobs. Anything else is unknown.
            if not re.fullmatch(r"[A-Za-z_][\w-]*:.*", line):
                return None
            break
        if indent == 2:
            # A job starts here. Quoted names, trailing comments, flow
            # mappings and anchors are valid YAML and are not read.
            head = re.fullmatch(r"  ([A-Za-z_][\w-]*):", line)
            if not head or head.group(1) in blocks:
                return None
            name = head.group(1)
            blocks[name] = []
        elif indent < 4 or name is None or line[indent] == "\t":
            # A job's content is indented by four. One or three spaces is
            # neither a job nor content this reader can place.
            return None
        else:
            blocks[name].append(line)
    found = set()
    for name, body in blocks.items():
        groups = matrix_groups(body)
        if groups is None:
            return None
        if groups:
            found.update(f"{name}:{group}" for group in groups)
        else:
            found.add(name)
    return found or None


def select(
    paths, base, head, table, event=PULL_REQUEST, graph_errors=(), tip=UNSET, workflow=UNSET
):
    """Decide the jobs for one change.

    `paths` holds every path the change touches, with both the old and the
    new path of a move, or None when they could not be read. `base` and `head`
    are the dependency graphs before and after, None when unreadable.
    `graph_errors` are differences between `head` and the real manifests.
    `tip` is the graph at the tip of the target branch, which the change is
    combined with when it is tested and merged. Left out, it is taken to be
    `base`.
    `workflow` is the set of jobs the workflow file defines, as
    `workflow_jobs` returns it. A table that does not list exactly those
    jobs cannot say which of them to leave out. Left out, the table is taken
    to match.
    """
    if tip is UNSET:
        tip = base
    jobs = table.get("jobs", {}) if isinstance(table, dict) else {}
    reasons = []
    if event != PULL_REQUEST:
        reasons.append(f"event {event}: only pull requests are narrowed")
    if paths is None:
        reasons.append("the changed paths could not be read")
    if base is None or head is None or tip is None:
        reasons.append("a dependency graph could not be read")
    elif set(base) != set(head) or set(tip) != set(head):
        moved = ", ".join(sorted((set(base) | set(tip)) ^ set(head)))
        reasons.append(f"workspace members were added or removed: {moved}")
    reasons.extend(f"graph differs from the manifests: {error}" for error in graph_errors)
    if head is not None:
        reasons.extend(f"job table: {problem}" for problem in table_problems(table, head))
    if workflow is not UNSET:
        # The reporting job itself is not one the table plans.
        listed = set(jobs) | {REPORT_JOB}
        if workflow is None:
            reasons.append("job table: the workflow could not be read")
        elif workflow != listed:
            differ = ", ".join(sorted(workflow ^ listed))
            reasons.append(f"job table: it and the workflow differ in {differ}")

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

    # An edge on any side counts: one the target branch gained since the
    # common ancestor joins this change when the two are combined.
    graphs = [g for g in (base, head, tip) if g is not None]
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
    if raw == "":
        return []
    # Every field ends with a NUL. Output that does not was cut short, and
    # what the missing part named is not known.
    if not raw.endswith("\0"):
        return None
    fields = raw.split("\0")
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
    """`(paths, graph at the common ancestor, graph at base)` for the change
    from the common ancestor of the two commits to `head`. Each is None when
    Git could not supply it."""
    ancestor = git("merge-base", base, head)
    if ancestor.returncode != 0 or not ancestor.stdout.strip():
        return None, None, None
    start = ancestor.stdout.strip()
    diff = git("diff", "-z", "--name-status", "-M", start, head)
    paths = parse_name_status(diff.stdout) if diff.returncode == 0 else None
    return paths, graph_at(start), graph_at(base)


def graph_at(commit):
    shown = git("show", f"{commit}:SPEC/dependencies.json")
    try:
        return json.loads(shown.stdout) if shown.returncode == 0 else None
    except json.JSONDecodeError:
        return None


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
    paths, base, tip = (None, None, None)
    if args.event == PULL_REQUEST and args.base:
        paths, base, tip = read_change(args.base, args.head)
    errors = []
    if args.metadata:
        sys.path.insert(0, str(SPEC))
        try:
            import check_dependencies
            errors = check_dependencies.check(check_dependencies.metadata())
        except (OSError, subprocess.CalledProcessError, json.JSONDecodeError) as error:
            errors = [f"cargo metadata failed: {error}"]
    try:
        workflow = workflow_jobs(WORKFLOW.read_text(encoding="utf-8"))
    except OSError:
        workflow = None
    selection = select(
        paths,
        base,
        head,
        table,
        event=args.event,
        graph_errors=errors,
        tip=tip,
        workflow=workflow,
    )
    if args.json:
        print(json.dumps(selection.__dict__, indent=2, sort_keys=True))
    else:
        print(render(selection, table))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
