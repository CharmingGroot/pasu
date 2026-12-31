"""Fixed cases for the selection of CI jobs in `affected.py`."""
import copy
import json
from pathlib import Path
import re
import unittest

import affected
from affected import select

SPEC = Path(__file__).resolve().parent
GRAPH = affected.load_graph()
TABLE = affected.load_table()
ALL = sorted(TABLE["jobs"])
LINUX = {"ebpf", "ebpf-e2e"}


def run(paths, base=GRAPH, head=GRAPH, table=TABLE, **more):
    return select(paths, base, head, table, **more)


class Narrowed(unittest.TestCase):
    def test_an_analysis_crate_reaches_only_the_job_that_tests_it(self):
        found = run(["crates/pasu-correlation/src/lib.rs"])
        self.assertFalse(found.full)
        self.assertEqual(found.changed, ["pasu-correlation"])
        self.assertEqual(found.affected, ["pasu-analyze", "pasu-correlation"])
        self.assertEqual(sorted(found.jobs), ["check", "supply-chain"])

    def test_egress_reaches_the_linux_jobs(self):
        found = run(["crates/pasu-egress/src/guard.rs"])
        self.assertFalse(found.full)
        self.assertEqual(found.affected, ["pasu-cli", "pasu-egress"])
        self.assertEqual(sorted(found.jobs), ["ebpf", "ebpf-e2e", "supply-chain"])

    def test_the_proxy_reaches_envoy_and_its_package(self):
        found = run(["crates/pasu-proxy/src/judge.rs"])
        self.assertFalse(found.full)
        self.assertEqual(found.affected, ["pasu-proxy"])
        self.assertEqual(
            sorted(found.jobs),
            ["check", "envoy-e2e", "msrv", "package:proxy", "supply-chain"],
        )

    def test_events_reach_the_guards_through_an_optional_edge_and_the_analysis(self):
        found = run(["crates/pasu-events/src/lib.rs"])
        self.assertFalse(found.full)
        # pasu-audit takes pasu-events only with its journal feature.
        for crate in ("pasu-audit", "pasu-proxy", "pasu-egress", "pasu-cli",
                      "pasu-journal", "pasu-observe", "pasu-correlation", "pasu-analyze"):
            self.assertIn(crate, found.affected)
        self.assertNotIn("pasu-core", found.affected)
        self.assertEqual(
            sorted(found.jobs),
            sorted(set(ALL) - {"app", "package:pii-kr"}),
        )

    def test_a_build_only_edge_is_followed(self):
        found = run(["crates/pasu-ebpf/src/main.rs"])
        self.assertFalse(found.full)
        # pasu-egress names pasu-ebpf as a build dependency only.
        self.assertIn("pasu-egress", found.affected)
        self.assertTrue(LINUX <= set(found.jobs))

    def test_a_dev_only_edge_is_followed(self):
        base = copy.deepcopy(GRAPH)
        for graph in (base,):
            graph["pasu-rules"] = {"normal": ["pasu-core"], "dev": ["pasu-pii-kr"]}
        found = run(["crates/pasu-pii-kr/src/lib.rs"], base=base, head=base)
        self.assertIn("pasu-rules", found.affected)

    def test_documents_nobody_reads_select_only_the_constant_jobs(self):
        found = run(["CHANGELOG.md", "docs/operations.md", "README.md"])
        self.assertFalse(found.full)
        self.assertEqual((found.changed, found.affected), ([], []))
        self.assertEqual(sorted(found.jobs), ["supply-chain"])

    def test_the_desktop_app_selects_its_own_job(self):
        found = run(["app/src/main.rs", "app/Cargo.lock"])
        self.assertFalse(found.full, found.reasons)
        self.assertEqual(sorted(found.jobs), ["app", "supply-chain"])

    def test_a_readme_inside_a_crate_is_a_change_to_that_crate(self):
        # It is packaged and its examples are compiled as tests.
        found = run(["crates/pasu-ui/README.md"])
        self.assertEqual(found.changed, ["pasu-ui"])
        self.assertIn("package:plain", found.jobs)
        self.assertIn("package:proxy", found.jobs)

    def test_a_job_input_outside_the_crates_selects_that_job(self):
        found = run(["tests/e2e/envoy/run.sh"])
        self.assertFalse(found.full)
        self.assertEqual(sorted(found.jobs), ["envoy-e2e", "supply-chain"])
        found = run(["SPEC/events.md", "SPEC/journal.md"])
        self.assertEqual(sorted(found.jobs), ["check", "supply-chain"])

    def test_a_move_counts_at_both_ends(self):
        found = run(["crates/pasu-egress/src/a.rs", "crates/pasu-ui/src/a.rs"])
        self.assertEqual(found.changed, ["pasu-egress", "pasu-ui"])
        self.assertTrue(LINUX <= set(found.jobs))
        self.assertIn("package:plain", found.jobs)

    def test_a_deleted_file_counts(self):
        found = run(["crates/pasu-cli/tests/gone.rs"])
        self.assertEqual(sorted(found.jobs), ["ebpf", "ebpf-e2e", "supply-chain"])

    def test_an_edge_present_only_before_the_change_is_followed(self):
        # The change removes the edge. What used the crate at the base is
        # still combined with it on the target branch.
        head = copy.deepcopy(GRAPH)
        head["pasu-analyze"]["normal"].remove("pasu-correlation")
        found = run(["crates/pasu-correlation/src/lib.rs"], head=head)
        self.assertIn("pasu-analyze", found.affected)


    def test_an_edge_only_the_common_ancestor_has_is_followed(self):
        # Both the change and the target branch dropped the edge since. A
        # file of the crate still changed against a tree that had it.
        without = copy.deepcopy(GRAPH)
        without["pasu-analyze"]["normal"].remove("pasu-correlation")
        found = run(["crates/pasu-correlation/src/lib.rs"], base=GRAPH, head=without, tip=without)
        self.assertIn("pasu-analyze", found.affected)
        # The same change with the ancestor's graph taken away loses it.
        lost = run(["crates/pasu-correlation/src/lib.rs"], base=without, head=without, tip=without)
        self.assertNotIn("pasu-analyze", lost.affected)

    def test_an_edge_the_target_branch_gained_is_followed(self):
        # Since the common ancestor the target branch made pasu-ui use
        # pasu-pii-kr. The change is tested and merged combined with that.
        tip = copy.deepcopy(GRAPH)
        tip["pasu-ui"]["normal"] = ["pasu-core", "pasu-pii-kr"]
        alone = run(["crates/pasu-pii-kr/src/lib.rs"])
        combined = run(["crates/pasu-pii-kr/src/lib.rs"], tip=tip)
        self.assertNotIn("pasu-ui", alone.affected)
        self.assertIn("pasu-ui", combined.affected)
        self.assertIn("package:plain", combined.jobs)


class Full(unittest.TestCase):
    def assert_full(self, found, needle):
        self.assertTrue(found.full)
        self.assertEqual(sorted(found.jobs), ALL)
        self.assertTrue(any(needle in reason for reason in found.reasons), found.reasons)

    def test_the_core_runs_everything_by_rule(self):
        self.assert_full(run(["crates/pasu-core/src/lib.rs"]), "pasu-core changed")

    def test_shared_files_run_everything(self):
        for path in ("Cargo.toml", "Cargo.lock", "deny.toml", ".github/workflows/ci.yml",
                     "SPEC/dependencies.json", "SPEC/affected.py", "SPEC/ci-jobs.json",
                     "packaging/check-crate.sh", "rust-toolchain.toml",
                     # Every package ships the licence, and the package check
                     # compares each copy with this one.
                     "LICENSE",
                     # The proxy's tests and its package read these rules
                     # through a link, and so does the Envoy job.
                     "deploy/rules.yaml",
                     # Fixtures several crates' tests read.
                     "SPEC/controls/scorer.rs", "SPEC/controls/inputs/shared-worker.json",
                     "SPEC/examples/replay-shared-worker.json",
                     "SPEC/experiments/genai-spans/fixtures/contrib-v2.json",
                     "SPEC/vectors/run-jsonl-chain.json",
                     "crates/pasu-ui/Cargo.toml", "crates/pasu-egress/build.rs"):
            with self.subTest(path=path):
                self.assert_full(run([path]), "shared file changed")

    def test_an_unknown_path_runs_everything(self):
        for path in ("deploy/Dockerfile", "integrations/envoy/README.md", "new-tool.sh",
                     "tests/e2e/other/run.sh"):
            with self.subTest(path=path):
                self.assert_full(run([path]), "unknown input")

    def test_one_unknown_path_among_known_ones_is_enough(self):
        self.assert_full(
            run(["docs/operations.md", "crates/pasu-ui/src/lib.rs", "deploy/helm/values.yaml"]),
            "unknown input",
        )

    def test_a_new_or_removed_member_runs_everything(self):
        head = copy.deepcopy(GRAPH)
        head["pasu-new"] = {"normal": ["pasu-events"]}
        self.assert_full(run(["crates/pasu-new/src/lib.rs"], head=head), "added or removed")
        base = copy.deepcopy(GRAPH)
        base["pasu-old"] = {}
        self.assert_full(run(["crates/pasu-old/src/lib.rs"], base=base), "added or removed")

    def test_a_crate_directory_the_graph_does_not_know_runs_everything(self):
        self.assert_full(run(["crates/pasu-stray/src/lib.rs"]), "unknown crate")

    def test_unreadable_inputs_run_everything(self):
        self.assert_full(run(None), "paths could not be read")
        self.assert_full(run([], base=None), "graph could not be read")
        self.assert_full(run([], head=None), "graph could not be read")
        self.assert_full(run([], tip=None), "graph could not be read")

    def test_a_member_the_target_branch_added_runs_everything(self):
        tip = copy.deepcopy(GRAPH)
        tip["pasu-new"] = {}
        self.assert_full(run(["docs/a.md"], tip=tip), "added or removed")

    def test_a_graph_that_differs_from_the_manifests_runs_everything(self):
        found = run(["docs/a.md"], graph_errors=["pasu-ui normal: expected [], found ['x']"])
        self.assert_full(found, "differs from the manifests")

    def test_other_events_run_everything(self):
        for event in ("push", "workflow_dispatch", "merge_group", ""):
            with self.subTest(event=event):
                self.assert_full(run(["docs/a.md"], event=event), "only pull requests")

    def test_a_member_no_job_reaches_runs_everything(self):
        table = copy.deepcopy(TABLE)
        for job in table["jobs"].values():
            job["crates"] = [c for c in job["crates"] if c != "pasu-analyze"]
        self.assert_full(run(["docs/a.md"], table=table), "pasu-analyze is reached by no job")

    def test_a_table_that_lacks_a_job_of_the_workflow_runs_everything(self):
        jobs = set(TABLE["jobs"]) | {affected.REPORT_JOB}
        narrowed = run(["crates/pasu-proxy/src/main.rs"], workflow=jobs)
        self.assertFalse(narrowed.full)
        for missing in ("envoy-e2e", "package:proxy", "check"):
            with self.subTest(missing=missing):
                table = copy.deepcopy(TABLE)
                del table["jobs"][missing]
                found = run(["crates/pasu-proxy/src/main.rs"], table=table, workflow=jobs)
                self.assertTrue(found.full)
                self.assertTrue(
                    any("workflow differ" in r and missing in r for r in found.reasons),
                    found.reasons,
                )
        # A job the workflow gained and the table does not know.
        self.assert_full(
            run(["docs/a.md"], workflow=jobs | {"new-job"}), "workflow differ in new-job"
        )
        self.assert_full(run(["docs/a.md"], workflow=None), "workflow could not be read")

    def test_a_table_that_names_a_stranger_or_nothing_runs_everything(self):
        table = copy.deepcopy(TABLE)
        table["jobs"]["check"]["crates"].append("pasu-gone")
        self.assert_full(run(["docs/a.md"], table=table), "no workspace member")
        empty = run(["docs/a.md"], table={})
        self.assertTrue(empty.full)
        self.assertTrue(any("lists no job" in reason for reason in empty.reasons))


class Controls(unittest.TestCase):
    """Copies with one rule broken must give a different, wrong answer."""

    def test_without_reverse_edges_consumers_are_missed(self):
        stripped = {name: {} for name in GRAPH}
        real = affected.closure({"pasu-events"}, [GRAPH])
        self.assertEqual(affected.closure({"pasu-events"}, [stripped]), {"pasu-events"})
        self.assertIn("pasu-egress", real)
        # A table checked against the stripped graph no longer reaches the
        # crates that only consumers' jobs build, and the run falls back.
        found = run(["crates/pasu-events/src/lib.rs"], base=stripped, head=stripped)
        self.assertTrue(found.full)
        self.assertTrue(any("reached by no job" in reason for reason in found.reasons))

    def test_one_direction_of_one_edge_kind_dropped_changes_the_answer(self):
        for kind, crate, consumer in (
            ("optional", "pasu-inspect-presidio", "pasu-proxy"),
            ("build", "pasu-ebpf", "pasu-egress"),
            ("normal", "pasu-correlation", "pasu-analyze"),
        ):
            with self.subTest(kind=kind):
                cut = copy.deepcopy(GRAPH)
                cut[consumer][kind] = [e for e in cut[consumer][kind] if e != crate]
                self.assertIn(consumer, affected.closure({crate}, [GRAPH]))
                self.assertNotIn(consumer, affected.closure({crate}, [cut]))

    def test_every_member_reaches_a_job_through_the_real_graph(self):
        self.assertEqual(affected.table_problems(TABLE, GRAPH), [])


class Parsing(unittest.TestCase):
    def test_names_are_read_between_nul_bytes(self):
        raw = "M\0crates/a b/x.rs\0R100\0old name.rs\0new\nname.rs\0D\0gone.rs\0"
        self.assertEqual(
            affected.parse_name_status(raw),
            ["crates/a b/x.rs", "old name.rs", "new\nname.rs", "gone.rs"],
        )
        self.assertEqual(affected.parse_name_status(""), [])

    def test_output_in_another_form_is_refused(self):
        cut = ("M\0README.md", "M\0a.rs\0D\0b.r", "R100\0old.rs\0new.rs", "M")
        for raw in ("M\0", "R100\0only-one\0", "crates/x.rs\0", "M\0\0", "?\0x\0") + cut:
            with self.subTest(raw=raw):
                self.assertIsNone(affected.parse_name_status(raw))

    def test_patterns_stay_inside_their_directory(self):
        self.assertTrue(affected.matches("SPEC/affected.py", ["SPEC/*.py"]))
        self.assertFalse(affected.matches("SPEC/experiments/x/test.py", ["SPEC/*.py"]))
        self.assertTrue(affected.matches("docs/a/b.md", ["docs/**"]))
        self.assertFalse(affected.matches("docs2/a.md", ["docs/**"]))
        self.assertFalse(affected.matches("crates/a/src/Cargo.toml", ["crates/*/Cargo.toml"]))


class WorkflowJobs(unittest.TestCase):
    def test_jobs_and_matrix_groups_are_read_from_the_workflow(self):
        text = affected.WORKFLOW.read_text(encoding="utf-8")
        self.assertEqual(
            affected.workflow_jobs(text), set(TABLE["jobs"]) | {affected.REPORT_JOB}
        )

    def test_a_workflow_that_is_not_understood_gives_nothing(self):
        self.assertIsNone(affected.workflow_jobs("name: ci\n"))
        self.assertIsNone(affected.workflow_jobs("name: ci\njobs:\n"))
        matrix = "jobs:\n  a:\n    strategy:\n      matrix:\n        os: [x, y]\n"
        self.assertIsNone(affected.workflow_jobs("name: ci\n" + matrix))

    def test_a_job_written_in_another_form_is_never_silently_left_out(self):
        """A job the reader does not recognize would drop out of the
        comparison with the table. Each form either names the job, which no
        table lists, or makes the workflow unreadable. Both run everything."""
        text = affected.WORKFLOW.read_text(encoding="utf-8")
        body = "\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo ok\n"
        headers = [
            "  sentinel:",
            "  sentinel: # optional",
            '  "sentinel":',
            "  'sentinel':",
            "  sentinel : ",
            "  sentinel: {runs-on: ubuntu-latest}",
            "  sentinel: &anchor",
            "  ? sentinel",
            "  sentinel.v2:",
            "   sentinel:",
            " sentinel:",
        ]
        for header in headers:
            with self.subTest(header=header):
                jobs = affected.workflow_jobs(text + "\n" + header + body)
                self.assertTrue(jobs is None or "sentinel" in jobs, jobs)
                found = run(["crates/pasu-proxy/src/main.rs"], workflow=jobs)
                self.assertTrue(found.full, header)
        # The same job twice, and a second jobs section.
        self.assertIsNone(affected.workflow_jobs(text + "\n  check:" + body))
        self.assertIsNone(affected.workflow_jobs(text + "\njobs:\n  other:" + body))
        self.assertIsNone(affected.workflow_jobs(text.replace("\njobs:\n", "\njobs: # all\n")))

    def test_a_matrix_in_another_form_is_not_understood(self):
        text = affected.WORKFLOW.read_text(encoding="utf-8")
        line = "        group: [plain, pii-kr, audit, proxy]"
        self.assertIn(line, text)
        for other in (
            "        group: [plain, pii-kr, audit, proxy] # four",
            '        group: ["plain", "pii-kr", "audit", "proxy"]',
            "        group:\n          - plain\n          - proxy",
            "        os: [plain, pii-kr]",
            "        include:\n          - group: plain",
        ):
            with self.subTest(other=other):
                self.assertIsNone(affected.workflow_jobs(text.replace(line, other)))

    def test_a_matrix_with_anything_beside_its_group_is_not_understood(self):
        """The group line stays as it is and something is added to the
        matrix. Reading the one line and ignoring the rest would keep the
        old jobs and miss whatever the addition creates."""
        text = affected.WORKFLOW.read_text(encoding="utf-8")
        group = "        group: [plain, pii-kr, audit, proxy]"
        self.assertEqual(text.count(group), 1)
        additions = (
            "        include:\n          - group: sentinel",
            "        exclude:\n          - group: plain",
            "        os: [linux, macos]",
            "        group: [sentinel]",
            "        group: [plain, pii-kr, audit, proxy]",
            "        include: [{group: sentinel}]",
            "          - sentinel",
        )
        for extra in additions:
            for changed in (group + "\n" + extra, extra + "\n" + group):
                with self.subTest(extra=extra, first=changed.splitlines()[0]):
                    jobs = affected.workflow_jobs(text.replace(group, changed))
                    self.assertIsNone(jobs)
                    found = run(["crates/pasu-proxy/src/main.rs"], workflow=jobs)
                    self.assertTrue(found.full)
        # One group named twice would be one job counted once.
        for changed in ("        group: [plain, plain, audit, proxy]", "        group: [plain, ]"):
            self.assertIsNone(affected.workflow_jobs(text.replace(group, changed)), changed)
        # A second matrix, and one that is not where a strategy puts it.
        strategy = "    strategy:\n      fail-fast: false\n      matrix:\n" + group
        self.assertIn(strategy, text)
        for changed in (
            strategy + "\n      matrix:\n        group: [sentinel]",
            strategy.replace("      matrix:", "       matrix:"),
            strategy.replace("      matrix:\n", "      matrix: # groups\n"),
            strategy.replace("      matrix:\n" + group, "      matrix: {group: [plain]}"),
            strategy.replace("      matrix:\n" + group, "      matrix:"),
        ):
            with self.subTest(changed=changed):
                self.assertIsNone(affected.workflow_jobs(text.replace(strategy, changed)))

    def test_comments_and_blank_lines_inside_a_matrix_change_nothing(self):
        text = affected.WORKFLOW.read_text(encoding="utf-8")
        group = "        group: [plain, pii-kr, audit, proxy]"
        jobs = affected.workflow_jobs(text)
        for changed in (
            "        # one job per group\n" + group,
            group + "\n\n        # end of the groups",
            "\n" + group + "\n",
        ):
            with self.subTest(changed=changed):
                self.assertEqual(affected.workflow_jobs(text.replace(group, changed)), jobs)
        self.assertFalse(run(["crates/pasu-correlation/src/lib.rs"], workflow=jobs).full)

    def test_comments_and_blank_lines_between_jobs_change_nothing(self):
        text = affected.WORKFLOW.read_text(encoding="utf-8")
        jobs = affected.workflow_jobs(text)
        padded = text.replace("\n  ebpf:\n", "\n\n  # the kernel stack\n\n  ebpf:\n")
        self.assertNotEqual(padded, text)
        self.assertEqual(affected.workflow_jobs(padded), jobs)
        self.assertEqual(affected.workflow_jobs(text + "\nenv:\n  A: b\n"), jobs)
        # With the workflow as it is, a source change still narrows.
        self.assertFalse(run(["crates/pasu-correlation/src/lib.rs"], workflow=jobs).full)

    def test_the_real_change_paths_of_a_document_only_pull_request_narrow(self):
        jobs = affected.workflow_jobs(affected.WORKFLOW.read_text(encoding="utf-8"))
        found = run(["docs/operations.md"], workflow=jobs)
        self.assertFalse(found.full, found.reasons)


class Workflow(unittest.TestCase):
    """The table describes the workflow that is checked in."""

    @classmethod
    def setUpClass(cls):
        text = (SPEC.parent / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
        body = text.split("\njobs:\n", 1)[1]
        cls.jobs = {}
        for block in re.split(r"\n(?=  [a-z][a-z0-9-]*:\n)", "\n" + body):
            head = re.match(r"\n?  ([a-z][a-z0-9-]*):\n", block)
            if head:
                lines = [l for l in block.splitlines() if not l.strip().startswith("#")]
                cls.jobs[head.group(1)] = "\n".join(lines)

    def table_crates(self, job):
        names = [n for n in TABLE["jobs"] if n.split(":")[0] == job]
        return set().union(*(TABLE["jobs"][n]["crates"] for n in names))

    def test_the_table_and_the_workflow_list_the_same_jobs(self):
        listed = {name.split(":")[0] for name in TABLE["jobs"]} | {"affected"}
        self.assertEqual(set(self.jobs), listed)

    def test_matrix_groups_match(self):
        groups = re.search(r"group: \[([^\]]+)\]", self.jobs["package"]).group(1)
        expected = {f"package:{g.strip()}" for g in groups.split(",")}
        self.assertEqual({n for n in TABLE["jobs"] if n.startswith("package:")}, expected)

    def test_every_crate_a_job_names_is_in_its_row(self):
        members = sorted(GRAPH, key=len, reverse=True)
        pattern = re.compile(r"(?<![\w-])(" + "|".join(map(re.escape, members)) + r")(?![\w-])")
        for job, text in self.jobs.items():
            if job == "affected":
                continue
            with self.subTest(job=job):
                named = set(pattern.findall(text))
                self.assertEqual(named - self.table_crates(job), set())

    def test_jobs_that_build_the_default_members_list_them(self):
        portable = {name for name, rule in GRAPH.items() if rule.get("portable", True)}
        for job in ("check", "msrv"):
            self.assertEqual(portable - self.table_crates(job), set(), job)


if __name__ == "__main__":
    unittest.main()
