# CI job selection

Decision [#192](https://github.com/CharmingGroot/pasu/issues/192) narrows a
pull request's CI to the jobs its change can reach. **The selection is
reported and not applied yet.** Every job runs on every pull request and every
push; the `affected` job prints what would have been selected, so the plan can
be compared with real runs before it decides anything.

[ci-jobs.json](ci-jobs.json) is the job table and [affected.py](affected.py)
the selector. `python3 -B SPEC/test_affected.py -v` checks both, and that the
table lists the jobs and crates of the [workflow](../.github/workflows/ci.yml).
Change the workflow and the table together.

## Rules

1. The changed paths are read from the common ancestor of the base and the
   head, with both ends of a move and every deleted path.
2. A file under `crates/<name>/` changes that crate. Its README and tests
   count: they are packaged or compiled.
3. The affected crates are the changed ones and every crate that names one of
   them on a normal, optional, build or dev edge of
   [dependencies.json](dependencies.json), followed to the end. The edges at
   the common ancestor, at the head and at the tip of the target branch are
   all followed: a pull request is tested combined with the target branch,
   and an edge that branch gained joins the change there.
4. A job runs when one of its crates is affected or one of its inputs changed.
   Jobs under `always` run regardless. `partial` names what a job keeps
   running when it is not selected.
5. Everything runs when the answer cannot be trusted:

   | Condition | Examples |
   | --- | --- |
   | A shared file changed | Root manifest and lock file, a crate manifest or build script, `.github/`, `SPEC/*.py`, `SPEC/dependencies.json`, `SPEC/ci-jobs.json`, `packaging/`, `deny.toml`, toolchain files, the root `LICENSE` every package ships, `deploy/rules.yaml` that the proxy's tests and package read through a link, and the fixtures under `SPEC/controls/`, `SPEC/examples/`, `SPEC/experiments/` and `SPEC/vectors/` |
   | A path nothing accounts for | Anything outside the crates, the job inputs and the listed documents |
   | The workspace changed shape | A member added or removed, a crate directory the graph does not list |
   | An input could not be read | No common ancestor, a failed diff, a diff whose last field is cut short, an unreadable graph |
   | The graph differs from the manifests | Any difference `check_dependencies.py` reports |
   | The table is incomplete | A member no job reaches, a job naming a stranger, a job the workflow has and the table lacks or the other way round, a workflow that cannot be read. The workflow is read in the one plain form it is written in: a job name in quotes or followed by a comment, a job named twice or an indentation it cannot place all make it unreadable. A matrix is read only when its whole content is one `group: [a, b]` line: another axis, `include`, `exclude`, a second `group` or a group named twice beside or in place of that line makes it unreadable, because each changes which jobs run |
   | A crate listed under `conservative` changed | `pasu-core` |
   | The event is not a pull request | Pushes to `main` and `release/**` |

6. The listed documents select nothing because no job reads them. A document
   a test reads or a package ships is not listed: the root `LICENSE` is
   compared with every package's copy, so it is a shared file.
7. A selection is applied only after `test_affected.py` passed in the same
   run. That check compares the table with the workflow; the selection
   function repeats the comparison of the job names and runs everything when
   they differ.

## Jobs

| Job | Crates it builds or tests | Other inputs |
| --- | --- | --- |
| `app` | None. A workspace of its own | `app/**` |
| `check` | The default members, and `pasu-events`, `pasu-journal`, `pasu-observe`, `pasu-correlation`, `pasu-analyze`, `pasu-integrity` | `SPEC/**` |
| `ebpf` | `pasu-egress`, `pasu-cli` | |
| `ebpf-e2e` | `pasu-egress`, `pasu-cli` | |
| `envoy-e2e` | `pasu-proxy` | `tests/e2e/envoy/**` |
| `msrv` | The default members, `pasu-events`, `pasu-journal`, `pasu-integrity` | |
| `package` | One group each: `plain`, `pii-kr`, `audit`, `proxy` | |
| `supply-chain` | None. Always runs | |

The feature combinations of each job are in the table file. No job produces
an artifact. The separate `pii.yml` workflow is outside this selection.
