"""factory/bin/job merge reruns its gate or CI once when only untouched test files fail."""

import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from test_factory_ci_gate import MergeFakes, ci_run, job

API_TEST = "rct-api/tests/test_allocations.py"
INTEGRATION_TEST = "rct-api/tests/integration/test_lost_commit.py"
WEB_TEST = "rct-web/src/hooks/useProjectRead.test.tsx"

PYTEST_LOG = """\
........F.................E...........
=========================== short test summary info ============================
FAILED tests/test_allocations.py::test_edit_keeps_a_teammates_change - AssertionError: assert 2 == 3
ERROR tests/integration/test_lost_commit.py::TestLostCommit::test_reply[slow - runner] - TimeoutError
1 failed, 3787 passed, 12 skipped, 1 error in 119.75s (0:01:59)
Required test coverage of 85% reached. Total coverage: 86.01%
"""

# The real block from job 041's merge-checks.log, ANSI and all.
VITEST_LOG = """\
 RUN  v5.0.3 /Users/someone/rct-cloud/rct-web
      Coverage enabled with v8

 ❯ src/hooks/useProjectRead.test.tsx (30 tests | 1 failed) 2364ms
   ❯ combined Project reads (10)
     × keeps a refused read combined through the query retry, asking nothing on its own 62ms

⎯⎯⎯⎯⎯⎯⎯ Failed Tests 1 ⎯⎯⎯⎯⎯⎯⎯

 \x1b[41m\x1b[1m FAIL \x1b[22m\x1b[49m src/hooks/useProjectRead.test.tsx > combined Project reads > keeps a refused read combined through the query retry, asking nothing on its own
AssertionError: expected [ …(3) ] to have a length of 2 but got 3

⎯⎯⎯⎯⎯⎯⎯⎯⎯⎯⎯⎯[1/1]⎯


 Test Files  1 failed | 146 passed (147)
      Tests  1 failed | 1797 passed (1798)
   Start at  21:09:42
   Duration  77.57s
"""


def github(log):
    """A log as GitHub serves a job's, with a timestamp on every line."""
    return "".join(f"2026-11-18T10:00:{i % 60:02d}.1234567Z {line}\n" for i, line in enumerate(log.splitlines()))


def make_worktree(test):
    folder = tempfile.TemporaryDirectory()
    test.addCleanup(folder.cleanup)
    for path in (API_TEST, INTEGRATION_TEST, WEB_TEST):
        (Path(folder.name) / path).parent.mkdir(parents=True, exist_ok=True)
        (Path(folder.name) / path).write_text("")
    return folder.name


class RerunDecisionTests(unittest.TestCase):
    FAILURES = [(WEB_TEST, "combined Project reads > keeps a refused read combined")]
    EXISTS = {WEB_TEST, API_TEST}.__contains__

    def decide(self, failures, touched=(), used=False, exists=EXISTS):
        return job.rerun_decision("ci", failures, set(touched), exists, used)

    def test_untouched_only_failures_allow_a_rerun(self):
        allowed, reason = self.decide(self.FAILURES, touched={API_TEST})
        self.assertTrue(allowed)
        self.assertIn(f"`{WEB_TEST}`", reason)

    def test_a_failure_in_a_touched_file_blocks_it(self):
        allowed, reason = self.decide(self.FAILURES + [(API_TEST, "test_x")], touched={API_TEST})
        self.assertFalse(allowed)
        self.assertEqual(reason, f"`{API_TEST}` is changed by this branch")

    def test_an_unreadable_result_blocks_it(self):
        allowed, reason = self.decide(job.Unreadable("the `repository` job failed without a named failing test"))
        self.assertFalse(allowed)
        self.assertEqual(reason, "the `repository` job failed without a named failing test")

    def test_no_failures_a_pass_blocks_it(self):
        allowed, reason = self.decide([])
        self.assertFalse(allowed)
        self.assertIn("without a named failing test", reason)

    def test_a_check_already_rerun_in_this_attempt_blocks_it(self):
        allowed, reason = self.decide(self.FAILURES, used=True)
        self.assertFalse(allowed)
        self.assertEqual(reason, "CI was already rerun once in this merge attempt")

    def test_a_file_missing_from_the_worktree_blocks_it(self):
        allowed, _ = self.decide(self.FAILURES, exists=lambda f: False)
        self.assertFalse(allowed)


class ParserTests(unittest.TestCase):
    def setUp(self):
        self.worktree = make_worktree(self)

    def pytest(self, log):
        return job.parse_pytest(log, "rct-api", self.worktree)

    def vitest(self, log):
        return job.parse_vitest(log, "rct-web", self.worktree)

    def assertUnreadable(self, result, why):
        self.assertIsInstance(result, job.Unreadable)
        self.assertIn(why, result.why)

    def test_pytest_failed_and_error_lines_name_their_files(self):
        self.assertEqual(
            self.pytest(PYTEST_LOG),
            [
                (API_TEST, "test_edit_keeps_a_teammates_change"),
                (INTEGRATION_TEST, "TestLostCommit::test_reply[slow"),
            ],
        )

    def test_a_timestamped_coloured_github_log_reads_the_same(self):
        coloured = PYTEST_LOG.replace("FAILED", "\x1b[31mFAILED\x1b[0m").replace(
            "1 failed,", "\x1b[31m==== 1 failed,"
        )
        self.assertEqual([f for f, _ in self.pytest(github(coloured))], [API_TEST, INTEGRATION_TEST])
        self.assertEqual(self.vitest(github(VITEST_LOG)), self.vitest(VITEST_LOG))

    def test_the_041_vitest_block_names_its_file(self):
        self.assertEqual(
            self.vitest(VITEST_LOG),
            [
                (
                    WEB_TEST,
                    "combined Project reads > keeps a refused read combined through the query "
                    "retry, asking nothing on its own",
                )
            ],
        )

    def test_a_pytest_collection_error_is_unreadable(self):
        log = (
            "=========================== short test summary info ============================\n"
            "ERROR tests/test_allocations.py - ImportError: cannot import name 'x'\n"
            "!!!!!!!!!!!!!!!!!!!! Interrupted: 1 error during collection !!!!!!!!!!!!!!!!!!!!\n"
            "1 error in 2.10s\n"
        )
        self.assertUnreadable(self.pytest(log), "interrupted")
        without_banner = log.replace("Interrupted", "Stopped")
        self.assertUnreadable(self.pytest(without_banner), "couldn't collect")

    def test_a_pytest_coverage_floor_miss_is_unreadable(self):
        log = PYTEST_LOG.replace(
            "Required test coverage of 85% reached. Total coverage: 86.01%",
            "FAIL Required test coverage of 85% not reached. Total coverage: 84.00%",
        )
        self.assertUnreadable(self.pytest(log), "coverage floor")

    def test_a_pytest_count_mismatch_is_unreadable(self):
        self.assertUnreadable(self.pytest(PYTEST_LOG.replace("1 failed,", "2 failed,")), "counts 3")
        self.assertUnreadable(self.pytest("..F..\n"), "no final summary")

    def test_a_vitest_failed_suites_block_is_unreadable(self):
        log = VITEST_LOG.replace(
            "⎯⎯⎯⎯⎯⎯⎯ Failed Tests 1",
            "⎯⎯⎯ Failed Suites 1 ⎯⎯⎯\n\n FAIL  src/x.test.tsx [ src/x.test.tsx ]\n"
            "⎯⎯⎯⎯⎯⎯⎯ Failed Tests 1",
        )
        self.assertUnreadable(self.vitest(log), "Failed Suites")

    def test_a_vitest_coverage_threshold_and_a_count_mismatch_are_unreadable(self):
        threshold = VITEST_LOG + "ERROR: Coverage for lines (79.5%) does not meet global threshold (80%)\n"
        self.assertUnreadable(self.vitest(threshold), "coverage threshold")
        self.assertUnreadable(self.vitest(VITEST_LOG.replace("Tests  1 failed", "Tests  2 failed")), "counts 2")
        self.assertUnreadable(self.vitest(VITEST_LOG + "      Errors  1 error\n"), "unhandled errors")

    def test_a_path_outside_or_missing_from_the_worktree_is_unreadable(self):
        for path in ("/etc/passwd", "../rct-api/tests/test_allocations.py", "src/missing.test.tsx"):
            with self.subTest(path=path):
                log = VITEST_LOG.replace("src/hooks/useProjectRead.test.tsx >", f"{path} >")
                self.assertUnreadable(self.vitest(log), "isn't in the worktree")


GATE_FAIL_MD = """GATE: FAIL
COMMIT: {commit}

## Summary
- checks.sh failed with exit {code} in 240s
- Protected paths: none changed

## Protected paths
{protected}

## checks.sh
Exit {code} in 240s.
"""

STEP_LOGS = {
    "vitest": "\n==> web: tsc\n\n==> web: component tests with the coverage floors\n" + VITEST_LOG,
    "pytest": "\n==> api: mypy\nSuccess\n\n==> api: pytest with the coverage floor\n" + PYTEST_LOG,
    "eslint": "\n==> web: eslint\n/x/src/a.tsx\n  1:1  error  no-unused-vars\n",
    "mypy": "\n==> api: mypy\napp/x.py:1: error: Incompatible types\n",
}


class MergeRerunFakes(MergeFakes):
    """MergeFakes with a gate that writes merge-checks files, a touched-file
    list, and a worktree holding the test files."""

    def setUp(self):
        super().setUp()
        self.worktree = self.job["worktree"]
        for path in (API_TEST, INTEGRATION_TEST, WEB_TEST):
            (Path(self.worktree) / path).parent.mkdir(parents=True, exist_ok=True)
            (Path(self.worktree) / path).write_text("")
        self.rd = job.JOBS / self.job["id"] / "round-1"
        self.rd.mkdir()
        self.touched = ["rct-api/app/services/allocations.py"]
        # Each gate run takes the next outcome: "pass", or a key of STEP_LOGS
        # with an optional ":<exit>" or ":protected".
        self.gates = ["pass"]
        self.gate_runs = 0
        self.retries = []
        self.retry_code = 0
        fake_git = job.git

        def git(_job, *args, check=True):
            if args[:2] == ("diff", "--name-only"):
                self.calls.append(("git", *args))
                return subprocess.CompletedProcess(args, 0, "\0".join(self.touched) + "\0", "")
            return fake_git(_job, *args, check=check)

        def gh_json(*args):
            if args[:2] == ("repo", "view"):
                return {"nameWithOwner": "owner/repo"}
            return self.gh_json(*args)

        def run(cmd, **kw):
            if any(str(c).endswith("retry_ci.py") for c in cmd):
                self.retries.append(cmd)
                return subprocess.CompletedProcess(cmd, self.retry_code, "", "CI retry blocked: boom")
            return subprocess.CompletedProcess(cmd, 0, "", "")

        self.gh_json = job.gh_json
        for name, value in {"git": git, "gh_json": gh_json, "run": run}.items():
            patcher = mock.patch.object(job, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)
        patcher = mock.patch.object(job.subprocess, "run", side_effect=self.fake_gate)
        patcher.start()
        self.addCleanup(patcher.stop)

    def fake_gate(self, cmd, **kw):
        self.assertEqual(cmd[1:], [self.job["id"], "--merge"])
        outcome = self.gates[min(self.gate_runs, len(self.gates) - 1)]
        self.gate_runs += 1
        if outcome == "pass":
            (self.rd / "merge-checks.md").write_text(f"GATE: PASS\nCOMMIT: {self.PUSHED}\n")
            (self.rd / "merge-checks.log").write_text("\n==> all checks passed\n")
            return subprocess.CompletedProcess(cmd, 0, "GATE: PASS", "")
        step, _, extra = outcome.partition(":")
        code = int(extra) if extra.isdigit() else 1
        log = STEP_LOGS[step]
        if code == job.CHECKS_TIMED_OUT:
            log += "\n\ngate: checks.sh was still running after 1800s (config.json checks_timeout_s)\n"
        protected = "- M factory/checks.sh" if extra == "protected" else "None changed."
        (self.rd / "merge-checks.md").write_text(
            GATE_FAIL_MD.format(commit=self.PUSHED, code=code, protected=protected)
        )
        (self.rd / "merge-checks.log").write_text(log)
        return subprocess.CompletedProcess(cmd, 1, "GATE: FAIL (checks.sh exit 1)", "")

    def comments(self):
        return [c[-1] for c in self.calls if c[:3] == ("gh", "pr", "comment")]

    def rerun_comments(self):
        return [body for body in self.comments() if "### Factory: rerun" in body]


class GateRerunTests(MergeRerunFakes):
    def setUp(self):
        super().setUp()
        self.ci_answers = [None]

        def fake_wait(_job, sha, touched):
            self.calls.append(("wait_for_ci", sha))
            return self.ci_answers.pop(0)

        patcher = mock.patch.object(job, "wait_for_ci", fake_wait)
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_a_failing_gate_in_an_untouched_test_file_is_rerun_once_then_merges(self):
        self.gates = ["vitest", "pass"]
        job.cmd_merge(self.job)
        self.assertEqual(self.gate_runs, 2)
        self.assertEqual(self.job["stage"], "merged")
        record = self.rd / "merge-rerun-gate-0.md"
        self.assertIn(WEB_TEST, record.read_text())
        self.assertIn(self.PUSHED, record.read_text())
        # The first run's files are kept beside the rerun's.
        self.assertIn("Failed Tests 1", (self.rd / "merge-checks-0-first.log").read_text())
        self.assertIn("GATE: FAIL", (self.rd / "merge-checks-0-first.md").read_text())
        self.assertIn("GATE: PASS", (self.rd / "merge-checks.md").read_text())
        self.assertEqual(len(self.rerun_comments()), 1)
        self.assertIn(WEB_TEST, self.rerun_comments()[0])

    def test_a_second_gate_failure_goes_to_a_human_without_a_third_run(self):
        self.gates = ["pytest", "pytest"]
        job.cmd_merge(self.job)
        self.assertEqual(self.gate_runs, 2)
        self.assertEqual(self.job["stage"], "needs-human")
        self.assertNotIn("merge_pr", self.names())
        decision = self.decision()
        self.assertIn("The gate failed again", decision)
        self.assertIn("didn't run it a third time", decision)
        self.assertIn("round-1/merge-rerun-gate-0.md", decision)
        self.assertTrue((self.rd / "merge-checks-0-first.md").exists())

    def test_non_test_steps_go_straight_to_a_human(self):
        cases = {
            "eslint": "checks.sh failed in `web: eslint`, which isn't a pytest or Vitest step",
            "mypy": "checks.sh failed in `api: mypy`",
            "vitest:protected": "the branch changes a protected path",
            "pytest:124": "checks.sh ran past checks_timeout_s",
        }
        for outcome, why in cases.items():
            with self.subTest(outcome=outcome):
                self.job["stage"] = "merging"
                self.gates, self.gate_runs = [outcome], 0
                job.cmd_merge(self.job)
                self.assertEqual(self.gate_runs, 1)
                self.assertEqual(self.job["stage"], "needs-human")
                self.assertIn(f"The factory didn't rerun it: {why}", self.decision())
                self.assertFalse((self.rd / "merge-rerun-gate-0.md").exists())
                self.assertEqual(self.rerun_comments(), [])

    def test_a_failure_in_a_touched_test_file_is_not_rerun(self):
        self.gates = ["vitest", "pass"]
        self.touched.append(WEB_TEST)
        job.cmd_merge(self.job)
        self.assertEqual(self.gate_runs, 1)
        self.assertEqual(self.job["stage"], "needs-human")
        self.assertIn(f"`{WEB_TEST}` is changed by this branch", self.decision())

    def test_a_record_already_present_for_this_attempt_means_no_rerun(self):
        # A resumed merge: the dead session wrote the record before its rerun.
        (self.rd / "merge-rerun-gate-0.md").write_text("# Factory: rerun\n")
        self.gates = ["vitest", "pass"]
        job.cmd_merge(self.job)
        self.assertEqual(self.gate_runs, 1)
        self.assertEqual(self.job["stage"], "needs-human")
        self.assertIn("already reran it once in this merge attempt", self.decision())
        self.assertIn("round-1/merge-rerun-gate-0.md", self.decision())

    def test_a_new_approval_starts_a_fresh_attempt(self):
        (self.rd / "merge-rerun-gate-0.md").write_text("# Factory: rerun\n")
        (job.JOBS / self.job["id"] / "approval-1.md").write_text("# Approval 1\n")
        self.gates = ["vitest", "pass"]
        job.cmd_merge(self.job)
        self.assertEqual(self.gate_runs, 2)
        self.assertTrue((self.rd / "merge-rerun-gate-1.md").exists())
        self.assertEqual(self.job["stage"], "merged")


def red_jobs(**failed):
    """A run's latest jobs: every job passed except those named, with ids."""
    names = ("repository", "api", "api-integration", "web-components (1)", "web-components (2)",
             "web-coverage", "web-e2e-db", "CI result")
    out = []
    for i, name in enumerate(names):
        conclusion = failed.get(name, "success")
        if failed and name in ("CI result", "web-e2e-db"):
            conclusion = "failure"
        if failed and name == "web-coverage":
            conclusion = "skipped"
        out.append({"id": 100 + i, "name": name, "conclusion": conclusion})
    return out


class CIRerunTests(MergeRerunFakes):
    """cmd_merge with the real CI wait, GitHub's run, jobs and logs faked."""

    def setUp(self):
        super().setUp()
        # Each poll takes the next (status, conclusion, run_attempt); the last repeats.
        self.polls = []
        self.failed = {"web-components (2)": "failure"}
        self.logs = {104: github(VITEST_LOG)}

        def fake_runs(sha):
            status, conclusion, attempt = self.polls.pop(0) if len(self.polls) > 1 else self.polls[0]
            self.attempt = attempt
            run = ci_run(9, status, conclusion)
            run["run_attempt"] = attempt
            return [run]

        def fake_jobs(run_id):
            return red_jobs(**self.failed) if self.attempt == 1 or self.second_red else red_jobs()

        def fake_log(job_id):
            if job_id not in self.logs:
                raise job.Refused("`gh api` failed: HTTP 404")
            return self.logs[job_id]

        self.second_red = False
        for name, value in {"ci_runs": fake_runs, "ci_jobs": fake_jobs, "ci_job_log": fake_log}.items():
            patcher = mock.patch.object(job, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)

    RED = ("completed", "failure", 1)

    def test_a_red_run_with_an_untouched_failing_test_is_rerun_once_and_merges(self):
        self.polls = [self.RED, self.RED, ("in_progress", None, 2), ("completed", "success", 2)]
        job.cmd_merge(self.job)
        self.assertEqual(self.job["stage"], "merged")
        self.assertEqual(len(self.retries), 1)
        cmd = self.retries[0]
        self.assertEqual(cmd[0], job.sys.executable)
        self.assertEqual(cmd[2:5], ["9", "--repo", "owner/repo"])
        self.assertEqual(cmd[5], "--reason")
        self.assertIn(WEB_TEST, cmd[6])
        self.assertIn("050-example", cmd[6])
        self.assertIn("doesn't touch", cmd[6])
        record = (self.rd / "merge-rerun-ci-0.md").read_text()
        self.assertIn("https://github.com/owner/repo/actions/runs/9, attempt 1 failed", record)
        self.assertEqual(len(self.rerun_comments()), 1)

    def test_an_unchanged_attempt_after_the_request_reads_as_pending(self):
        # Still completed, still failure, still attempt 1: GitHub hasn't started the rerun.
        self.polls = [self.RED] * 5 + [("completed", "success", 2)]
        job.cmd_merge(self.job)
        self.assertEqual(len(self.retries), 1)
        self.assertEqual(self.job["stage"], "merged")

    def test_a_second_red_run_goes_to_a_human(self):
        self.second_red = True
        self.polls = [self.RED, ("in_progress", None, 2), ("completed", "failure", 2)]
        job.cmd_merge(self.job)
        self.assertEqual(len(self.retries), 1)
        self.assertEqual(self.job["stage"], "needs-human")
        self.assertNotIn("merge_pr", self.names())
        decision = self.decision()
        self.assertIn("The run failed again after the factory reran its failed jobs once", decision)
        self.assertIn("round-1/merge-rerun-ci-0.md", decision)

    def test_a_touched_test_file_goes_to_a_human_without_a_rerun(self):
        self.touched.append(WEB_TEST)
        self.polls = [self.RED]
        job.cmd_merge(self.job)
        self.assertEqual(self.retries, [])
        self.assertEqual(self.job["stage"], "needs-human")
        decision = self.decision()
        self.assertIn(f"The factory didn't rerun it: `{WEB_TEST}` is changed by this branch", decision)
        self.assertIn("gh run rerun 9 --failed", decision)

    def test_a_failed_repository_job_goes_to_a_human_without_a_rerun(self):
        self.failed = {"repository": "failure", "web-components (2)": "failure"}
        self.polls = [self.RED]
        job.cmd_merge(self.job)
        self.assertEqual(self.retries, [])
        self.assertEqual(self.job["stage"], "needs-human")
        self.assertIn("the `repository` job failed without a named failing test", self.decision())

    def test_other_unreadable_runs_are_not_rerun(self):
        cases = {
            "cancelled shard beside a failed job": (
                {"web-components (2)": "cancelled", "repository": "failure"},
                "without a named failing test",
            ),
            "only the verdict": ({"CI result": "failure"}, "without a named failing test"),
            "no log": ({"api": "failure"}, "couldn't fetch the `api` job's log"),
        }
        for label, (failed, why) in cases.items():
            with self.subTest(label):
                self.job["stage"] = "merging"
                self.failed, self.polls = failed, [self.RED]
                job.cmd_merge(self.job)
                self.assertEqual(self.retries, [])
                self.assertEqual(self.job["stage"], "needs-human")
                self.assertIn(why, self.decision())

    def test_a_failed_job_whose_log_names_no_failing_test_is_not_rerun(self):
        # The job failed but its tests all passed, beside a shard with an untouched failing test.
        clean = {
            "api": (101, github("3788 passed, 12 skipped in 119.75s (0:01:59)\n")),
            "web-components (1)": (103, " Test Files  147 passed (147)\n      Tests  1798 passed (1798)\n"),
        }
        for name, (job_id, log) in clean.items():
            with self.subTest(name):
                self.job["stage"] = "merging"
                # Each case starts with no rerun spent, so it fails alone without the fix.
                self.retries.clear()
                (self.rd / "merge-rerun-ci-0.md").unlink(missing_ok=True)
                self.failed, self.polls = {name: "failure", "web-components (2)": "failure"}, [self.RED]
                self.logs = {job_id: log, 104: github(VITEST_LOG)}
                job.cmd_merge(self.job)
                self.assertEqual(self.retries, [])
                self.assertEqual(self.job["stage"], "needs-human")
                self.assertFalse((self.rd / "merge-rerun-ci-0.md").exists())
                self.assertIn(f"The factory didn't rerun it: the `{name}` job failed without a named failing test",
                              self.decision())

    def test_a_refused_retry_goes_to_a_human_and_spends_the_rerun(self):
        self.retry_code = 1
        self.polls = [self.RED]
        job.cmd_merge(self.job)
        self.assertEqual(len(self.retries), 1)
        self.assertEqual(self.job["stage"], "needs-human")
        decision = self.decision()
        self.assertIn("CI failed on fffffff", decision)
        self.assertIn("`scripts/retry_ci.py` failed: CI retry blocked: boom", decision)
        self.assertTrue((self.rd / "merge-rerun-ci-0.md").exists())

    def test_a_record_already_present_for_this_attempt_means_no_rerun(self):
        (self.rd / "merge-rerun-ci-0.md").write_text("# Factory: rerun\n")
        self.polls = [self.RED]
        job.cmd_merge(self.job)
        self.assertEqual(self.retries, [])
        self.assertEqual(self.job["stage"], "needs-human")
        self.assertIn("round-1/merge-rerun-ci-0.md", self.decision())

    def test_gate_and_ci_both_rerun_then_pass_and_merge(self):
        self.gates = ["vitest", "pass"]
        self.polls = [self.RED, ("completed", "success", 2)]
        job.cmd_merge(self.job)
        self.assertEqual(self.job["stage"], "merged")
        self.assertEqual(self.gate_runs, 2)
        self.assertEqual(len(self.retries), 1)
        self.assertTrue((self.rd / "merge-rerun-gate-0.md").exists())
        self.assertTrue((self.rd / "merge-rerun-ci-0.md").exists())
        self.assertEqual(len(self.rerun_comments()), 2)


if __name__ == "__main__":
    unittest.main()
