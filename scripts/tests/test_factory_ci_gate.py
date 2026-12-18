"""factory/bin/job merges a PR only after its CI passed on the head commit."""

import importlib.machinery
import importlib.util
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]


def load_job():
    path = ROOT / "factory/bin/job"
    loader = importlib.machinery.SourceFileLoader("factory_job", str(path))
    spec = importlib.util.spec_from_loader("factory_job", loader)
    module = importlib.util.module_from_spec(spec)
    loader.exec_module(module)
    return module


def use_fixture_ci(module):
    """Give `module` the CI these tests were written against: a verdict job named
    "CI result", an aggregator, and pytest and Vitest tiers the merge can rerun.
    AltiwardCITests checks the shape Altiward's own config.json gives."""
    module.CI_VERDICT = "CI result"
    module.CI_AGGREGATORS = {"CI result", "web-e2e-db"}
    module.GATE_TEST_STEPS = {
        "api: pytest with the coverage floor": ("rct-api", module.parse_pytest),
        "web: component tests with the coverage floors": ("rct-web", module.parse_vitest),
    }
    module.CI_TEST_JOBS = [
        {"name": "api", "dir": "rct-api", "runner": "pytest"},
        {"name": "api-integration", "dir": "rct-api", "runner": "pytest"},
        {"prefix": "web-components (", "dir": "rct-web", "runner": "vitest"},
    ]
    return module


job = use_fixture_ci(load_job())


def ci_run(run_id, status="completed", conclusion="success", minute=0):
    return {
        "id": run_id,
        "status": status,
        "conclusion": conclusion,
        "created_at": f"2026-11-17T10:{minute:02d}:00Z",
        "html_url": f"https://github.com/owner/repo/actions/runs/{run_id}",
    }


def ci_jobs(conclusion="success", **overrides):
    names = (
        "repository",
        "security / dependencies",
        "security / source",
        "api",
        "web-e2e-shards (database-2, database, 2/3)",
        "web-e2e-db",
        "CI result",
    )
    return [{"name": n, "conclusion": overrides.get(n, conclusion)} for n in names]


# Every job of a run started while the PR was a draft skips.
DRAFT_JOBS = [
    {"name": n, "conclusion": "skipped"} for n in ("security", "repository", "CI result")
]


class CIVerdictTests(unittest.TestCase):
    def verdict(self, runs, jobs):
        return job.ci_verdict(runs, lambda run_id: jobs[run_id])

    def test_nothing_started_is_unjudged_and_unfinished_is_pending(self):
        self.assertEqual(self.verdict([], {})[0], "unjudged")
        state, _, url = self.verdict([ci_run(2, "in_progress", None)], {})
        self.assertEqual(state, "pending")
        self.assertTrue(url.endswith("/runs/2"))

    def test_a_draft_run_is_never_evidence_whatever_its_conclusion(self):
        for conclusion in ("skipped", "success"):
            with self.subTest(conclusion=conclusion):
                runs = [ci_run(1, conclusion=conclusion)]
                self.assertEqual(self.verdict(runs, {1: DRAFT_JOBS})[0], "unjudged")

    def test_the_newest_run_that_ran_its_checks_decides(self):
        runs = [ci_run(3, minute=2), ci_run(2, conclusion="failure", minute=1)]
        jobs = {3: ci_jobs(), 2: ci_jobs("failure")}
        self.assertEqual(self.verdict(runs, jobs)[0], "passed")
        # A later draft run is passed over for the run that judged the commit.
        runs = [ci_run(4, conclusion="skipped", minute=3), runs[1]]
        self.assertEqual(self.verdict(runs, {4: DRAFT_JOBS, **jobs})[0], "failed")

    def test_a_run_cancelled_under_a_newer_draft_run_is_unjudged(self):
        cancelled = ci_run(1, conclusion="cancelled", minute=0)
        jobs = {1: ci_jobs("cancelled"), 2: DRAFT_JOBS}
        runs = [ci_run(2, conclusion="skipped", minute=1), cancelled]
        state, _, url = self.verdict(runs, jobs)
        self.assertEqual(state, "unjudged")
        self.assertTrue(url.endswith("/runs/1"))
        # Without a newer draft run, or under an older one, a cancelled run is cancelled.
        state, detail, url = self.verdict([cancelled], jobs)
        self.assertEqual((state, detail), ("cancelled", "run 1 was cancelled"))
        self.assertTrue(url.endswith("/runs/1"))
        older_draft = ci_run(2, conclusion="skipped", minute=0)
        cancelled_later = ci_run(1, conclusion="cancelled", minute=1)
        self.assertEqual(self.verdict([cancelled_later, older_draft], jobs)[0], "cancelled")

    def test_a_run_whose_only_red_jobs_are_cancelled_ones_and_aggregators_is_cancelled(self):
        shard = "web-e2e-shards (database-2, database, 2/3)"
        jobs = ci_jobs(**{shard: "cancelled", "web-e2e-db": "failure", "CI result": "failure"})
        state, detail, url = self.verdict([ci_run(5, conclusion="failure")], {5: jobs})
        self.assertEqual((state, detail), ("cancelled", "run 5 was cancelled"))
        self.assertTrue(url.endswith("/runs/5"))
        # One more job that failed on its own makes it a failure again.
        jobs = ci_jobs(**{shard: "cancelled", "web-e2e-db": "failure", "CI result": "failure", "api": "failure"})
        state, detail, _ = self.verdict([ci_run(5, conclusion="failure")], {5: jobs})
        self.assertEqual(state, "failed")
        self.assertIn("api", detail)
        # A run that was cancelled after a job failed on its own is a failure too.
        state, detail, _ = self.verdict([ci_run(5, conclusion="cancelled")], {5: jobs})
        self.assertEqual(state, "failed")
        self.assertIn("api", detail)
        # Aggregators alone, with no cancelled job, stay a failure.
        jobs = ci_jobs(**{"CI result": "failure"})
        self.assertEqual(self.verdict([ci_run(5, conclusion="failure")], {5: jobs})[0], "failed")

    def test_a_failure_names_only_the_failing_checks(self):
        jobs = ci_jobs(
            **{
                "security / dependencies": "failure",
                "web-e2e-shards (database-2, database, 2/3)": "cancelled",
                "web-e2e-db": "failure",
                "CI result": "failure",
            }
        )
        state, detail, url = self.verdict([ci_run(5, conclusion="failure")], {5: jobs})
        self.assertEqual(state, "failed")
        self.assertEqual(
            detail,
            "security / dependencies, web-e2e-shards (database-2, database, 2/3), "
            "web-e2e-db, CI result",
        )
        self.assertTrue(url.endswith("/runs/5"))

    def test_success_without_a_passing_verdict_job_is_not_a_pass(self):
        for jobs in (
            ci_jobs(**{"CI result": "skipped"}),
            [j for j in ci_jobs() if j["name"] != "CI result"],
        ):
            with self.subTest(jobs=[j["name"] for j in jobs][-1]):
                state, detail, _ = self.verdict([ci_run(6)], {6: jobs})
                self.assertEqual(state, "failed")
                self.assertIn("CI result", detail)

    def test_runs_are_read_for_the_commit_newest_first(self):
        payload = {"workflow_runs": [ci_run(1, minute=0), ci_run(3, minute=5)]}
        with mock.patch.object(job, "gh_json", return_value=payload) as gh_json:
            runs = job.ci_runs("abc123")
        self.assertEqual([r["id"] for r in runs], [3, 1])
        endpoint = gh_json.call_args.args[1]
        self.assertIn("actions/workflows/ci.yml/runs?head_sha=abc123", endpoint)
        self.assertIn("event=pull_request", endpoint)


class WaitForCITests(unittest.TestCase):
    JOB = {"id": "050-example", "pr": 7, "round": 1}

    HEAD = "a" * 40
    MERGEABLE = {"mergeable": "MERGEABLE", "headRefOid": HEAD}
    CONFLICTING = {"mergeable": "CONFLICTING", "headRefOid": HEAD}

    def wait(self, answers, jobs, timeout=60, gh=None, mergeable=None):
        """Poll through `answers` (run lists, or exceptions to raise), one poll
        every 30 seconds. `mergeable` is what the PR's mergeable lookup answers
        on each poll (an answer, or an exception to raise; the last repeats),
        by default no conflict. `self.toggles` records the `gh` calls and
        `self.lookups` counts the mergeable lookups."""
        clock = iter(range(0, 10_000, 30))
        self.toggles = []
        self.lookups = 0
        mergeable = list(mergeable or [self.MERGEABLE])

        def fake_gh(*args):
            self.toggles.append(args)
            if gh:
                gh(*args)

        def fake_gh_json(*args):
            self.assertEqual(args, ("pr", "view", "7", "--json", "mergeable,headRefOid"))
            self.lookups += 1
            answer = mergeable.pop(0) if len(mergeable) > 1 else mergeable[0]
            if isinstance(answer, Exception):
                raise answer
            return answer

        with (
            mock.patch.object(job, "ci_runs", side_effect=answers) as ci_runs,
            mock.patch.object(job, "ci_jobs", side_effect=lambda r: jobs[r]),
            mock.patch.object(job, "release_validation_run", return_value=None),
            mock.patch.object(job, "gh", fake_gh),
            mock.patch.object(job, "gh_json", fake_gh_json),
            mock.patch.object(job.time, "sleep"),
            mock.patch.object(job.time, "monotonic", side_effect=lambda: next(clock)),
            mock.patch.object(job, "CI_TIMEOUT_S", timeout),
            mock.patch("builtins.print"),
        ):
            return job.wait_for_ci(self.JOB, self.HEAD, set()), ci_runs.call_count

    def test_waits_through_a_late_start_and_a_draft_run_for_the_ready_run(self):
        draft = ci_run(1, conclusion="skipped")
        why, polls = self.wait(
            [
                [],
                [draft],
                job.Refused("`gh api` failed: HTTP 502"),
                [ci_run(2, "queued", None, minute=1), draft],
                [ci_run(2, minute=1), draft],
            ],
            {1: DRAFT_JOBS, 2: ci_jobs()},
            timeout=600,
        )
        self.assertIsNone(why)
        self.assertEqual(polls, 5)

    def test_a_red_run_returns_its_checks_and_url(self):
        jobs = ci_jobs(**{"security / dependencies": "failure", "CI result": "failure"})
        why, _ = self.wait([[ci_run(7, conclusion="failure")]], {7: jobs})
        self.assertIn("CI failed on aaaaaaa: security / dependencies, CI result.", why)
        self.assertIn("https://github.com/owner/repo/actions/runs/7", why)

    def test_a_run_that_outlasts_the_timeout_is_not_merged(self):
        # Polls at 30, 60, 90 and 120 seconds; the last reaches the deadline.
        why, polls = self.wait(
            [[ci_run(8, "in_progress", None)]] * 4, {}, timeout=120
        )
        self.assertIn("CI had not finished on aaaaaaa after 2 minutes", why)
        self.assertIn("https://github.com/owner/repo/actions/runs/8", why)
        self.assertEqual(polls, 4)

    TOGGLE = [("pr", "ready", "7", "--undo"), ("pr", "ready", "7")]

    def test_a_head_nothing_judges_is_restarted_at_most_twice(self):
        # Restarts at 120 and 240 seconds; the bound holds until the deadline.
        draft = [ci_run(1, conclusion="skipped")]
        why, polls = self.wait([draft] * 20, {1: DRAFT_JOBS}, timeout=600)
        self.assertEqual(job.MAX_CI_RESTARTS, 2)
        self.assertEqual(self.toggles, self.TOGGLE * job.MAX_CI_RESTARTS)
        self.assertIn("CI had not finished on aaaaaaa after 10 minutes (ci_timeout_s)", why)
        self.assertIn("Approve the job again to wait once more", why)
        self.assertEqual(polls, 20)

    def test_a_refused_restart_counts_against_the_bound(self):
        def refuse_first(*args):
            if len(self.toggles) == 1:
                raise job.Refused("`gh pr ready 7 --undo` failed: HTTP 502")

        why, _ = self.wait([[]] * 20, {}, timeout=600, gh=refuse_first)
        self.assertEqual(self.toggles, self.TOGGLE[:1] + self.TOGGLE)
        self.assertIn("CI had not finished", why)

    def test_a_queued_or_running_run_is_never_restarted(self):
        for status in ("queued", "in_progress"):
            with self.subTest(status=status):
                why, _ = self.wait([[ci_run(8, status, None)]] * 10, {}, timeout=300)
                self.assertEqual(self.toggles, [])
                self.assertIn("CI had not finished on aaaaaaa after 5 minutes", why)

    def test_a_run_cancelled_under_a_draft_run_is_restarted_and_passes(self):
        cancelled = [ci_run(2, conclusion="skipped", minute=1), ci_run(1, conclusion="cancelled")]
        jobs = {1: ci_jobs("cancelled"), 2: DRAFT_JOBS, 3: ci_jobs()}
        why, polls = self.wait(
            [cancelled] * 4 + [[ci_run(3, minute=2)] + cancelled],
            jobs,
            timeout=600,
        )
        self.assertIsNone(why)
        self.assertEqual(self.toggles, self.TOGGLE)
        self.assertEqual(polls, 5)

    def test_a_cancelled_run_is_restarted_at_once_without_a_rerun(self):
        cancelled = [ci_run(1, conclusion="cancelled")]
        jobs = {1: ci_jobs("cancelled"), 2: ci_jobs()}
        with mock.patch.object(job, "rerun_ci") as rerun_ci:
            why, polls = self.wait([cancelled, [ci_run(2, minute=1)] + cancelled], jobs, timeout=600)
        self.assertIsNone(why)
        self.assertEqual(self.toggles, self.TOGGLE)
        self.assertEqual(polls, 2)
        rerun_ci.assert_not_called()

    def test_the_cancelled_run_seen_again_is_not_a_second_cancellation(self):
        cancelled = [ci_run(1, conclusion="cancelled")]
        jobs = {1: ci_jobs("cancelled"), 2: ci_jobs()}
        why, polls = self.wait([cancelled] * 3 + [[ci_run(2, minute=1)] + cancelled], jobs, timeout=600)
        self.assertIsNone(why)
        self.assertEqual(self.toggles, self.TOGGLE)
        self.assertEqual(polls, 4)

    def test_a_second_cancellation_goes_to_a_human_at_once(self):
        runs = [[ci_run(1, conclusion="cancelled")], [ci_run(2, conclusion="cancelled", minute=1)]]
        jobs = {1: ci_jobs("cancelled"), 2: ci_jobs("cancelled")}
        why, polls = self.wait(runs, jobs, timeout=2700)
        self.assertTrue(why.startswith("CI was cancelled on aaaaaaa, not failed: run 2 was cancelled."))
        self.assertIn("Run: https://github.com/owner/repo/actions/runs/2", why)
        self.assertIn("already restarted CI once", why)
        self.assertIn("gh run rerun 2", why)
        self.assertNotIn("CI failed", why)
        self.assertEqual(self.toggles, self.TOGGLE)
        self.assertEqual(polls, 2)

    def test_a_cancellation_with_no_restart_left_goes_to_a_human(self):
        draft = [ci_run(1, conclusion="skipped")]
        cancelled = [ci_run(2, conclusion="cancelled", minute=1)]
        # Two timed restarts at 120 and 240 seconds, then a cancelled run.
        why, polls = self.wait([draft] * 10 + [cancelled], {1: DRAFT_JOBS, 2: ci_jobs("cancelled")}, timeout=2700)
        self.assertIn("CI was cancelled on aaaaaaa, not failed", why)
        self.assertIn("no CI restart left", why)
        self.assertEqual(self.toggles, self.TOGGLE * job.MAX_CI_RESTARTS)
        self.assertEqual(polls, 11)

    def test_a_conflict_on_the_head_ends_the_wait_at_once_whatever_ci_says(self):
        failed = ci_jobs(**{"api": "failure", "CI result": "failure"})
        for name, runs in (
            ("unjudged", [ci_run(1, conclusion="skipped")]),
            ("in progress", [ci_run(2, "in_progress", None)]),
            ("failed", [ci_run(3, conclusion="failure")]),
            ("passed", [ci_run(4)]),
        ):
            with self.subTest(ci=name), mock.patch.object(job, "rerun_ci") as rerun_ci:
                why, polls = self.wait(
                    [runs] * 20,
                    {1: DRAFT_JOBS, 3: failed, 4: ci_jobs()},
                    timeout=600,
                    mergeable=[self.CONFLICTING],
                )
                self.assertIs(why, job.CI_CONFLICT)
                self.assertEqual(self.lookups, 1)
                self.assertEqual(polls, 0)
                self.assertNotIn(("pr", "ready", "7", "--undo"), self.toggles)
                rerun_ci.assert_not_called()

    def test_a_conflict_reported_later_in_the_wait_ends_it_on_that_poll(self):
        # Unjudged until 150 seconds, past the first restart at 120.
        draft = [ci_run(1, conclusion="skipped")]
        why, polls = self.wait(
            [draft] * 20,
            {1: DRAFT_JOBS},
            timeout=600,
            mergeable=[self.MERGEABLE] * 4 + [self.CONFLICTING],
        )
        self.assertIs(why, job.CI_CONFLICT)
        self.assertEqual(self.lookups, 5)
        self.assertEqual(polls, 4)
        self.assertEqual(self.toggles, self.TOGGLE)

    UNCERTAIN = {
        "unknown": {"mergeable": "UNKNOWN", "headRefOid": "a" * 40},
        "mergeable": {"mergeable": "MERGEABLE", "headRefOid": "a" * 40},
        "refused": job.Refused("`gh pr view 7` failed: HTTP 502"),
        "unparsable": ValueError("Expecting value: line 1 column 1 (char 0)"),
        "missing mergeable": {"headRefOid": "a" * 40},
        "not an object": [],
        "another head": {"mergeable": "CONFLICTING", "headRefOid": "e" * 40},
    }

    def test_an_uncertain_answer_is_never_a_conflict(self):
        for name, answer in self.UNCERTAIN.items():
            with self.subTest(answer=name):
                why, _ = self.wait([[ci_run(5)]], {5: ci_jobs()}, mergeable=[answer])
                self.assertIsNone(why)
                jobs = ci_jobs(**{"security / dependencies": "failure", "CI result": "failure"})
                why, _ = self.wait([[ci_run(7, conclusion="failure")]], {7: jobs}, mergeable=[answer])
                self.assertIn("CI failed on aaaaaaa: security / dependencies, CI result.", why)
                draft = [ci_run(1, conclusion="skipped")]
                why, polls = self.wait([draft] * 20, {1: DRAFT_JOBS}, timeout=600, mergeable=[answer])
                self.assertIn("CI had not finished on aaaaaaa after 10 minutes (ci_timeout_s)", why)
                self.assertEqual(self.toggles, self.TOGGLE * job.MAX_CI_RESTARTS)
                self.assertEqual(polls, 20)


class MergeFakes(unittest.TestCase):
    """cmd_merge with git, GitHub, the gate and the clock replaced by fakes."""

    PUSHED = "f" * 40

    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.calls = []
        self.bases = ["base1"]
        self.job = {
            "id": "050-example",
            "pr": 7,
            "branch": "factory/050-example",
            "stage": "merging",
            "round": 1,
            "worktree": folder.name,
        }
        jobs = Path(folder.name) / "jobs"
        (jobs / self.job["id"]).mkdir(parents=True)
        self.draft = True
        # What `gh pr view --json headRefOid` answers, in turn; the last repeats.
        self.heads = [self.PUSHED]
        self.now = 0

        def fake_git(_job, *args, check=True):
            self.calls.append(("git", *args))
            out = ""
            if args == ("rev-parse", "origin/main"):
                out = self.bases.pop(0) if len(self.bases) > 1 else self.bases[0]
            elif args == ("rev-parse", "HEAD"):
                out = self.PUSHED
            return subprocess.CompletedProcess(args, 0, out, "")

        def fake_gh_json(*args):
            if "headRefOid" in args:
                head = self.heads.pop(0) if len(self.heads) > 1 else self.heads[0]
                if isinstance(head, Exception):
                    raise head
                if head is None:
                    return {}
                self.calls.append(("head", head))
                return {"headRefOid": head}
            return {"isDraft": self.draft}

        def fake_sleep(seconds):
            self.now += seconds

        def fake_advance(j, stage, resync=False):
            self.calls.append(("advance", stage))
            j["stage"] = stage
            return j

        gate = subprocess.CompletedProcess([], 0, "GATE: PASS", "")
        patches = {
            "JOBS": jobs,
            "sync": lambda j: j,
            "save": lambda j: None,
            "advance": fake_advance,
            "unmet_dependencies": lambda j, only=None: [],
            "pr_state": lambda j: "OPEN",
            "git": fake_git,
            "gh_json": fake_gh_json,
            "gh": self.fake_gh,
            "run": lambda cmd, **kw: subprocess.CompletedProcess(cmd, 0, "", ""),
            "merge_pr": lambda j, base: self.calls.append(("merge_pr", base)),
            "merge_commit": lambda j: "m" * 40,
            "print_dependents": lambda j: None,
            "release_validation_run": lambda: None,
        }
        for name, value in patches.items():
            patcher = mock.patch.object(job, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)
        for patcher in (
            mock.patch.object(job.subprocess, "run", return_value=gate),
            mock.patch.object(job.time, "sleep", fake_sleep),
            mock.patch.object(job.time, "monotonic", lambda: self.now),
            mock.patch("builtins.print"),
        ):
            patcher.start()
            self.addCleanup(patcher.stop)

    def fake_gh(self, *args):
        self.calls.append(("gh", *args))

    def names(self):
        return [c[0] if c[0] != "gh" else " ".join(c[:3]) for c in self.calls]

    def decision(self):
        return (job.JOBS / self.job["id"] / "decision.md").read_text()


class MergeWaitsForCITests(MergeFakes):
    def setUp(self):
        super().setUp()
        self.ci_answers = [None]

        def fake_wait(_job, sha, touched):
            self.calls.append(("wait_for_ci", sha))
            return self.ci_answers.pop(0)

        patcher = mock.patch.object(job, "wait_for_ci", fake_wait)
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_ready_then_wait_then_merge(self):
        job.cmd_merge(self.job)
        names = self.names()
        self.assertLess(names.index("gh pr ready"), names.index("wait_for_ci"))
        self.assertLess(names.index("wait_for_ci"), names.index("merge_pr"))
        self.assertIn(("wait_for_ci", "f" * 40), self.calls)
        self.assertEqual(self.job["stage"], "merged")

    def test_red_ci_goes_to_a_human_without_merging(self):
        self.ci_answers = ["CI failed on fffffff: security / dependencies.\n\nRun: url"]
        job.cmd_merge(self.job)
        self.assertNotIn("merge_pr", self.names())
        self.assertEqual(self.job["stage"], "needs-human")
        decision = self.decision()
        self.assertTrue(decision.startswith("ESCALATE\n"))
        self.assertIn("The factory didn't merge PR #7. CI failed on fffffff", decision)

    def test_the_pr_is_marked_ready_only_once_github_shows_the_pushed_head(self):
        self.heads = ["e" * 40, job.Refused("`gh pr view 7` failed: HTTP 502"), None, self.PUSHED]
        job.cmd_merge(self.job)
        names = self.names()
        self.assertLess(names.index("git"), names.index("head"))
        self.assertNotIn("gh pr ready", names[: self.calls.index(("head", self.PUSHED))])
        self.assertLess(self.calls.index(("head", self.PUSHED)), names.index("gh pr ready"))
        self.assertEqual(self.job["stage"], "merged")

    def test_a_head_that_never_moves_goes_to_a_human_unready_and_unmerged(self):
        self.heads = ["e" * 40]
        job.cmd_merge(self.job)
        names = self.names()
        for step in ("gh pr ready", "wait_for_ci", "merge_pr"):
            with self.subTest(step=step):
                self.assertNotIn(step, names)
        self.assertEqual(self.job["stage"], "needs-human")
        self.assertIn(
            "GitHub didn't show the pushed commit fffffff as PR #7's head within 60 seconds, "
            "so the factory didn't mark it ready or merge it. Approve the job again",
            self.decision(),
        )
        self.assertGreaterEqual(self.now, job.HEAD_WAIT_S)

    def test_a_pr_already_ready_still_waits(self):
        self.draft = False
        job.cmd_merge(self.job)
        self.assertNotIn("gh pr ready", self.names())
        self.assertLess(self.names().index("wait_for_ci"), self.names().index("merge_pr"))

    def test_a_base_that_moves_during_ci_is_synced_and_judged_again(self):
        # After the gate, then after CI; the second pass sees it settle.
        self.bases = ["base1", "base2", "base2", "base2"]
        self.ci_answers = [None, None]
        job.cmd_merge(self.job)
        self.assertEqual(self.names().count("wait_for_ci"), 2)
        self.assertIn(("merge_pr", "base2"), self.calls)
        self.assertEqual(self.job["stage"], "merged")

    def test_a_base_that_keeps_moving_goes_to_a_human(self):
        self.bases = ["base1", "base2", "base2", "base3", "base3"]
        self.ci_answers = [None, None]
        job.cmd_merge(self.job)
        self.assertNotIn("merge_pr", self.names())
        self.assertEqual(self.job["stage"], "needs-human")


class IssueSequenceTests(MergeFakes):
    """Issue #344 end to end: the merge pushes, GitHub moves the head late, and
    the only run on the new head is a skipped draft run until CI restarts."""

    OLD = "e" * 40

    def setUp(self):
        super().setUp()
        self.heads = [self.OLD, self.PUSHED]
        self.restarted = self.undone = False
        self.ci_heads = []
        draft = ci_run(2, conclusion="skipped", minute=1)

        def fake_ci_runs(sha):
            self.ci_heads.append(sha)
            if sha == self.OLD:
                return [ci_run(1, conclusion="cancelled")]
            return [ci_run(3, minute=2), draft] if self.restarted else [draft]

        jobs = {1: ci_jobs("cancelled"), 2: DRAFT_JOBS, 3: ci_jobs()}
        for patcher in (
            mock.patch.object(job, "ci_runs", fake_ci_runs),
            mock.patch.object(job, "ci_jobs", lambda run_id: jobs[run_id]),
            # Small, so the code before the fix escalates rather than waits.
            mock.patch.object(job, "CI_TIMEOUT_S", 600),
        ):
            patcher.start()
            self.addCleanup(patcher.stop)

    def fake_gh(self, *args):
        super().fake_gh(*args)
        if args[:2] == ("pr", "ready"):
            # Ready again straight after a draft toggle starts a run that judges the head.
            undo = "--undo" in args
            self.restarted = self.restarted or (self.undone and not undo)
            self.undone = undo

    def test_the_merge_waits_for_the_head_restarts_ci_once_and_merges(self):
        job.cmd_merge(self.job)
        self.assertEqual(self.job["stage"], "merged")
        self.assertIn("merge_pr", self.names())
        readies = [c[1:] for c in self.calls if c[:3] == ("gh", "pr", "ready")]
        self.assertEqual(
            readies,
            [("pr", "ready", "7"), ("pr", "ready", "7", "--undo"), ("pr", "ready", "7")],
        )
        self.assertLess(
            self.calls.index(("head", self.PUSHED)),
            self.calls.index(("gh", "pr", "ready", "7")),
        )
        self.assertNotIn(self.OLD, self.ci_heads)


class CancelledRunTests(MergeFakes):
    """Issue #749 end to end: a cancelled CI run restarts CI rather than failing the merge."""

    def setUp(self):
        super().setUp()
        self.restarts = 0
        self.runs = []
        self.rerunning = []
        self.events = []
        jobs = {1: ci_jobs("cancelled", **{"CI result": "failure"}), 2: ci_jobs("cancelled"), 3: ci_jobs()}
        for patcher in (
            mock.patch.object(job, "ci_runs", lambda sha: self.runs[min(self.restarts, len(self.runs) - 1)]),
            mock.patch.object(job, "ci_jobs", lambda run_id: jobs[run_id]),
            mock.patch.object(job, "rerun_ci", lambda *a: self.rerunning.append(a)),
            mock.patch.object(job, "record_event", lambda j, kind, make: self.events.append((kind, make()))),
            mock.patch.object(job, "CI_TIMEOUT_S", 2700),
        ):
            patcher.start()
            self.addCleanup(patcher.stop)

    def fake_gh(self, *args):
        super().fake_gh(*args)
        if args[:2] == ("pr", "ready") and "--undo" not in args and self.names().count("gh pr ready") > 1:
            self.restarts += 1

    def test_a_cancelled_run_is_restarted_once_and_the_merge_goes_on(self):
        self.runs = [[ci_run(1, conclusion="cancelled")], [ci_run(3, minute=1), ci_run(1, conclusion="cancelled")]]
        job.cmd_merge(self.job)
        self.assertEqual(self.job["stage"], "merged")
        self.assertEqual(self.calls.count(("gh", "pr", "ready", "7", "--undo")), 1)
        self.assertEqual(self.rerunning, [])
        self.assertEqual(list(job.JOBS.glob("*/round-*/merge-rerun-ci-*.md")), [])
        printed = " ".join(str(c.args[0]) for c in print.call_args_list)
        self.assertIn("was cancelled", printed)

    def test_two_cancelled_runs_in_turn_go_to_a_human_saying_so(self):
        self.runs = [[ci_run(1, conclusion="cancelled")], [ci_run(2, conclusion="cancelled", minute=1)]]
        job.cmd_merge(self.job)
        self.assertEqual(self.job["stage"], "needs-human")
        self.assertNotIn("merge_pr", self.names())
        decision = self.decision()
        self.assertIn("was cancelled", decision)
        self.assertIn("https://github.com/owner/repo/actions/runs/2", decision)
        self.assertNotIn("CI failed", decision)
        self.assertEqual(self.calls.count(("gh", "pr", "ready", "7", "--undo")), 1)
        self.assertIn(("ci-ended", {"head_sha": self.PUSHED, "outcome": "cancelled", "run_id": 2,
                                    "conclusion": "cancelled"}), self.events)
        self.assertLess(self.now, job.CI_TIMEOUT_S)


class ConflictDuringCITests(MergeFakes):
    """Issue #416 end to end: GitHub reports the PR conflicting with the base
    while the merge waits for CI, which starts no run on a conflicting PR."""

    def setUp(self):
        super().setUp()
        # Per pass of the merge (counted by its `git merge` of the base): what
        # CI shows on the head, and whether GitHub reports the PR conflicting.
        self.passes = [("pending", True), ("passed", False)]
        # The passes whose `git merge` of the base stops on a conflict.
        self.merge_conflicts = set()
        self.resyncs = []
        pending = [ci_run(1, "in_progress", None)]
        passed = [ci_run(2, minute=1)]
        jobs = {2: ci_jobs()}
        fake_git, fake_gh_json = job.git, job.gh_json

        def merges():
            return sum(1 for c in self.calls if c[:2] == ("git", "merge") and "--abort" not in c)

        def this_pass():
            return self.passes[min(merges(), len(self.passes)) - 1]

        def git(j, *args, check=True):
            done = fake_git(j, *args, check=check)
            if args[:1] == ("merge",) and "--abort" not in args and merges() in self.merge_conflicts:
                out = "CONFLICT (content): Merge conflict in factory/bin/job"
                return subprocess.CompletedProcess(args, 1, out, "")
            return done

        def gh_json(*args):
            if args[-1] == "mergeable,headRefOid":
                self.calls.append(("mergeable", merges()))
                state = "CONFLICTING" if this_pass()[1] else "MERGEABLE"
                return {"mergeable": state, "headRefOid": self.PUSHED}
            return fake_gh_json(*args)

        def cmd_resync(j, why=None):
            self.resyncs.append(why)

        for patcher in (
            mock.patch.object(job, "git", git),
            mock.patch.object(job, "gh_json", gh_json),
            mock.patch.object(job, "ci_runs", lambda sha: passed if this_pass()[0] == "passed" else pending),
            mock.patch.object(job, "ci_jobs", lambda run_id: jobs[run_id]),
            mock.patch.object(job, "cmd_resync", cmd_resync),
            mock.patch.object(job, "base_conflicts", lambda j: ["factory/bin/job"]),
            mock.patch.object(job, "union_resolve", lambda j: None),
            # Small, so the code before the fix escalates rather than waits.
            mock.patch.object(job, "CI_TIMEOUT_S", 600),
        ):
            patcher.start()
            self.addCleanup(patcher.stop)

    def test_a_pr_that_conflicts_during_ci_is_synced_and_merged(self):
        job.cmd_merge(self.job)
        self.assertEqual(self.job["stage"], "merged")
        self.assertEqual(self.names().count("merge_pr"), 1)
        # The first wait ends on its first poll; the second judges the new merge.
        self.assertEqual([c[1] for c in self.calls if c[0] == "mergeable"], [1, 2])
        self.assertEqual(self.names().count("gh pr ready"), 2)
        self.assertNotIn(("gh", "pr", "ready", "7", "--undo"), self.calls)
        self.assertLess(self.now, job.CI_TIMEOUT_S // 4)

    def test_a_conflict_after_a_base_moved_sync_goes_to_a_human(self):
        # The base moves while the first pass's CI passes; the second pass conflicts.
        self.passes = [("passed", False), ("pending", True)]
        self.bases = ["base1", "base2", "base2"]
        job.cmd_merge(self.job)
        self.assertNotIn("merge_pr", self.names())
        self.assertEqual(self.job["stage"], "needs-human")
        decision = self.decision()
        self.assertIn("The factory didn't merge PR #7.", decision)
        self.assertIn("conflicted with origin/main while CI ran", decision)
        self.assertIn("had already synced once in this merge", decision)
        self.assertIn("Approve the job again to sync and wait once more, or merge the PR by hand.", decision)
        self.assertNotIn("ci_timeout_s", decision)
        self.assertLess(self.now, job.CI_TIMEOUT_S // 4)

    def test_a_base_move_after_a_conflict_sync_goes_to_a_human(self):
        self.bases = ["base1", "base1", "base2"]
        job.cmd_merge(self.job)
        self.assertNotIn("merge_pr", self.names())
        self.assertEqual(self.job["stage"], "needs-human")
        self.assertIn("origin/main moved while CI ran on PR #7", self.decision())

    def test_a_remerge_that_conflicts_outside_union_paths_is_resynced(self):
        self.merge_conflicts = {2}
        job.cmd_merge(self.job)
        self.assertNotIn("merge_pr", self.names())
        self.assertEqual(
            self.resyncs,
            ["The merge stopped: the branch conflicts with origin/main in factory/bin/job."],
        )
        self.assertIn(("git", "merge", "--abort"), self.calls)
        self.assertEqual(self.names().count("gh pr ready"), 1)


class FeedbackDraftsThePRAgainTests(unittest.TestCase):
    """Feedback on an escalated job makes its PR a draft, so pushes run no CI."""

    def feedback(self, is_draft, ready_fails=False):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        record = {"id": "050-example", "pr": 7, "stage": "needs-human", "round": 2}
        (Path(folder.name) / record["id"]).mkdir()
        calls = []

        def fake_gh(*args):
            calls.append(args)
            if ready_fails:
                raise job.Refused("`gh pr ready 7 --undo` failed: HTTP 502")

        def fake_advance(j, stage, resync=False):
            calls.append(("advance", stage))
            j["stage"] = stage
            return j

        with (
            mock.patch.object(job, "JOBS", Path(folder.name)),
            mock.patch.object(job, "operator", lambda: "owner"),
            mock.patch.object(job, "sync", lambda j: j),
            mock.patch.object(job, "save", lambda j: None),
            mock.patch.object(job, "advance", fake_advance),
            mock.patch.object(job, "gh_json", lambda *a: {"isDraft": is_draft}),
            mock.patch.object(job, "gh", fake_gh),
            mock.patch("builtins.print"),
        ):
            job.cmd_feedback(record, "Use the shared tooltip.")
        return record, calls

    def test_a_ready_pr_goes_back_to_draft_after_the_round_starts(self):
        record, calls = self.feedback(is_draft=False)
        self.assertEqual(record["stage"], "build")
        self.assertEqual(calls, [("advance", "build"), ("pr", "ready", "7", "--undo")])

    def test_a_pr_already_a_draft_is_left_alone(self):
        _, calls = self.feedback(is_draft=True)
        self.assertNotIn(("pr", "ready", "7", "--undo"), calls)

    def test_a_failed_undo_still_starts_the_round(self):
        record, _ = self.feedback(is_draft=False, ready_fails=True)
        self.assertEqual(record["stage"], "build")



class AltiwardCITests(unittest.TestCase):
    """The CI shape Altiward's config.json gives: ci.yml runs on drafts too and has
    no verdict job, so the run's own conclusion decides, and only the console's
    Vitest tests can be rerun."""

    def setUp(self):
        self.job = load_job()

    def test_the_run_conclusion_is_the_verdict(self):
        self.assertIsNone(self.job.CI_VERDICT)
        names = ["What the change touches", "Backend and integrations (Go)", "Console (TypeScript)"]
        jobs = [{"name": n, "conclusion": "success"} for n in names]
        jobs.append({"name": "Mac agent (Swift)", "conclusion": "skipped"})
        verdict = self.job.ci_verdict([ci_run(1)], lambda _: jobs)
        self.assertEqual(verdict[0], "passed")

    def test_a_failed_job_fails_the_run_and_is_named(self):
        jobs = [{"name": "Backend and integrations (Go)", "conclusion": "failure"},
                {"name": "Console (TypeScript)", "conclusion": "success"}]
        verdict = self.job.ci_verdict([ci_run(1, conclusion="failure")], lambda _: jobs)
        self.assertEqual(verdict[:2], ("failed", "Backend and integrations (Go)"))

    def test_a_run_that_skipped_everything_judges_nothing(self):
        jobs = [{"name": "Console (TypeScript)", "conclusion": "skipped"}]
        verdict = self.job.ci_verdict([ci_run(1)], lambda _: jobs)
        self.assertEqual(verdict[0], "unjudged")

    def test_only_the_console_vitest_tests_can_be_rerun(self):
        self.assertEqual(self.job.ci_runner("Console (TypeScript)"), ("console", self.job.parse_vitest))
        self.assertIsNone(self.job.ci_runner("Backend and integrations (Go)"))
        self.assertIsNone(self.job.ci_runner("Mac agent (Swift)"))
        checks = (ROOT / "factory/checks.sh").read_text()
        for step, (folder, parser) in self.job.GATE_TEST_STEPS.items():
            self.assertIn(f'step "{step}"', checks)
            self.assertEqual((folder, parser), ("console", self.job.parse_vitest))
        self.assertEqual(len(self.job.GATE_TEST_STEPS), 1)

    def test_no_env_files_and_no_union_merge_paths(self):
        self.assertEqual(self.job.ENV_FILES, ())
        self.assertEqual(self.job.CONFIG["union_merge_paths"], [])


if __name__ == "__main__":
    unittest.main()
