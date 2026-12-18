"""factory/bin/job merge and queue hold while a ci.yml release validation run is unfinished."""

import contextlib
import io
import json
import os
import tempfile
from pathlib import Path
import subprocess
import unittest
from unittest import mock

from test_factory_ci_gate import MergeFakes, ci_jobs, ci_run, job
from test_factory_merge_rerun import MergeRerunFakes, github, red_jobs, VITEST_LOG

REAL_WAIT = job.wait_for_ci
REAL_LOOKUP = job.release_validation_run
RUN = ci_run(77, "in_progress", None, minute=9)


class Scripted:
    """Stands in for release_validation_run: each lookup takes the next answer
    (a run, None, or an exception to raise); the last repeats."""

    def __init__(self, answers):
        self.answers = list(answers)
        self.calls = 0

    def __call__(self):
        self.calls += 1
        answer = self.answers.pop(0) if len(self.answers) > 1 else self.answers[0]
        if isinstance(answer, Exception):
            raise answer
        return answer


class HoldFakes(MergeFakes):
    """MergeFakes with a scripted lookup and the printed lines kept."""

    def setUp(self):
        super().setUp()
        self.printed = []
        patcher = mock.patch("builtins.print", lambda *a, **kw: self.printed.append(" ".join(str(x) for x in a)))
        patcher.start()
        self.addCleanup(patcher.stop)

    def script(self, *answers):
        scripted = Scripted(answers)
        patcher = mock.patch.object(job, "release_validation_run", scripted)
        patcher.start()
        self.addCleanup(patcher.stop)
        return scripted



class MergeHoldTests(HoldFakes):
    def setUp(self):
        super().setUp()
        self.recorded = []
        for patcher in (
            mock.patch.object(job, "record_event", self.record),
            mock.patch.object(job, "wait_for_ci", lambda j, sha, touched: None),
        ):
            patcher.start()
            self.addCleanup(patcher.stop)

    def record(self, j, event, fields=None, n=None):
        self.recorded.append((event, fields() if fields else {}))

    def test_a_run_in_progress_holds_the_push_and_ready_until_it_clears(self):
        self.script(RUN, RUN, None)
        job.cmd_merge(self.job)
        self.assertEqual(self.job["stage"], "merged")
        names = self.names()
        self.assertEqual(self.printed.count(
            f"050-example: holding marking PR #7 ready for release validation: {RUN['html_url']}"), 1)
        self.assertEqual(self.printed.count(
            "050-example: release validation finished; carrying on with marking PR #7 ready"), 1)
        self.assertEqual([e for e, _ in self.recorded if e.startswith("release-hold")],
                         ["release-hold-started", "release-hold-ended"])
        started = dict(self.recorded)["release-hold-started"]
        ended = dict(self.recorded)["release-hold-ended"]
        self.assertEqual(started, {"step": "marking PR #7 ready", "run_id": 77, "run_url": RUN["html_url"]})
        self.assertEqual((ended["outcome"], ended["held_s"]), ("finished", 2 * job.CI_POLL_S))
        self.assertLess(names.index("gh pr ready"), names.index("merge_pr"))

    def test_nothing_is_pushed_or_marked_ready_while_the_run_is_unfinished(self):
        seen = []

        def lookup():
            seen.append([c for c in self.calls if c[0] == "gh" or c[:2] == ("git", "push")])
            return RUN if len(seen) < 3 else None

        self.script(RUN)
        with mock.patch.object(job, "release_validation_run", lookup):
            job.cmd_merge(self.job)
        self.assertEqual(seen[0], [])
        self.assertEqual(seen[1], [])
        self.assertEqual(self.job["stage"], "merged")

    def test_no_run_means_no_hold_and_no_event(self):
        scripted = self.script(None)
        job.cmd_merge(self.job)
        self.assertEqual(scripted.calls, 1)
        self.assertEqual([e for e, _ in self.recorded if e.startswith("release-hold")], [])
        self.assertFalse(any("holding" in p for p in self.printed))

    def test_a_hold_longer_than_ci_timeout_does_not_use_up_the_ci_wait(self):
        self.script(*([RUN] * 6 + [None]))
        runs = [[], [ci_run(5)]]
        with mock.patch.object(job, "wait_for_ci", REAL_WAIT), \
                mock.patch.object(job, "CI_TIMEOUT_S", 100), \
                mock.patch.object(job, "ci_runs", side_effect=lambda sha: runs.pop(0) if len(runs) > 1 else runs[0]), \
                mock.patch.object(job, "ci_jobs", lambda r: ci_jobs()):
            job.cmd_merge(self.job)
        self.assertGreater(6 * job.CI_POLL_S, 100)
        self.assertEqual(self.job["stage"], "merged")

    def test_the_limit_sends_the_job_to_a_human_without_ready_or_push(self):
        self.script(RUN)
        with mock.patch.dict(job.CONFIG, {"release_hold_timeout_s": 90}):
            job.cmd_merge(self.job)
        self.assertEqual(self.job["stage"], "needs-human")
        self.assertNotIn("gh pr ready", self.names())
        self.assertNotIn(("git", "push", "origin", "factory/050-example"), self.calls)
        decision = self.decision()
        for text in ("release_hold_timeout_s", RUN["html_url"],
                     "Approve the job again to wait once more, or merge the PR by hand."):
            self.assertIn(text, decision)
        self.assertEqual(dict(self.recorded)["release-hold-ended"]["outcome"], "limit")

    def test_a_failed_lookup_does_not_hold(self):
        for answer in (job.Refused("`gh api` failed: HTTP 502"), KeyError("workflow_runs")):
            with self.subTest(answer=answer):
                self.setUp()
                self.script(answer)
                job.cmd_merge(self.job)
                self.assertEqual(self.job["stage"], "merged")
                self.assertEqual(self.now, 0)
                self.assertTrue(any("couldn't check for release validation" in p and "not holding" in p
                                    for p in self.printed))

    def test_a_malformed_payload_does_not_hold(self):
        with mock.patch.object(job, "release_validation_run", REAL_LOOKUP), \
                mock.patch.object(job, "gh_json", return_value={"unexpected": []}):
            self.assertEqual(job.hold_for_release(self.job, "x"), (0, None))
        self.assertTrue(any("couldn't check" in p for p in self.printed))

    def test_a_base_that_moves_during_the_hold_syncs_again_without_spending_a_ci_sync(self):
        self.bases = ["base1", "base2", "base2", "base3", "base3"]
        self.script(RUN, None)
        job.cmd_merge(self.job)
        merges = [c for c in self.calls if c[:3] == ("git", "merge", "--no-edit")]
        self.assertEqual(len(merges), 3)
        self.assertTrue(any("moved during the hold; syncing again" in p for p in self.printed))
        # base3 after CI is the one later move the two CI syncs still allow.
        self.assertEqual(self.job["stage"], "merged")
        self.assertEqual([e for e, _ in self.recorded].count("merge-started"), 1)

    def test_a_base_that_stays_put_during_the_hold_pushes_and_continues(self):
        self.script(RUN, None)
        job.cmd_merge(self.job)
        self.assertEqual(len([c for c in self.calls if c[:3] == ("git", "merge", "--no-edit")]), 1)
        self.assertFalse(any("moved during the hold" in p for p in self.printed))


class RestartHoldTests(MergeFakes):
    """The real wait_for_ci with a fake clock; the head never gets a real run until CI restarts."""

    HEAD = "a" * 40

    def wait(self, lookups, timeout=300):
        self.now = 0
        self.undone = self.restarted = False
        self.log = []
        scripted = Scripted(lookups)
        draft = ci_run(2, conclusion="skipped", minute=1)

        def fake_gh(*args):
            self.log.append((self.now, args))
            if args == ("pr", "ready", "7"):
                self.restarted = True

        def runs(sha):
            return [ci_run(3, minute=2), draft] if self.restarted else [draft]

        jobs = {2: [{"name": "CI result", "conclusion": "skipped"}], 3: ci_jobs()}
        with mock.patch.object(job, "release_validation_run", scripted), \
                mock.patch.object(job, "ci_runs", runs), \
                mock.patch.object(job, "ci_jobs", lambda r: jobs[r]), \
                mock.patch.object(job, "gh", fake_gh), \
                mock.patch.object(job, "CI_TIMEOUT_S", timeout):
            return job.wait_for_ci({"id": "050-example", "pr": 7, "round": 1}, self.HEAD, set())

    def test_a_restart_waits_for_the_run_and_the_wait_does_not_time_out(self):
        # The first lookup comes at the restart, 120 s in; it holds 10 polls (300 s), the timeout.
        why = self.wait([RUN] * 10 + [None])
        self.assertIsNone(why)
        undo = [t for t, args in self.log if args == ("pr", "ready", "7", "--undo")]
        self.assertEqual(len(undo), 1)
        self.assertGreaterEqual(undo[0], 120 + 10 * job.CI_POLL_S)

    def test_the_limit_ends_the_wait_with_its_reason(self):
        with mock.patch.dict(job.CONFIG, {"release_hold_timeout_s": 60}):
            why = self.wait([RUN])
        self.assertIn("release_hold_timeout_s", why)
        self.assertEqual(self.log, [])


class RerunHoldTests(MergeRerunFakes):
    def setUp(self):
        super().setUp()
        # Each poll takes the next (status, conclusion, run_attempt); the last repeats.
        self.polls = [("completed", "failure", 1), ("completed", "failure", 1),
                      ("in_progress", None, 2), ("completed", "success", 2)]

        def fake_runs(sha):
            status, conclusion, attempt = self.polls.pop(0) if len(self.polls) > 1 else self.polls[0]
            self.attempt = attempt
            run = ci_run(9, status, conclusion)
            run["run_attempt"] = attempt
            return [run]

        logs = {104: github(VITEST_LOG)}
        patches = {"ci_runs": fake_runs,
                   "ci_jobs": lambda r: red_jobs(**{"web-components (2)": "failure"}) if self.attempt == 1 else red_jobs(),
                   "ci_job_log": lambda i: logs[i]}
        for name, value in patches.items():
            patcher = mock.patch.object(job, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)

    def test_the_rerun_waits_for_the_run_and_nothing_is_spent_meanwhile(self):
        states = []

        def lookup():
            states.append((list(self.retries), list(self.rd.glob("merge-rerun-ci-*.md"))))
            return RUN if 2 <= len(states) < 5 else None

        with mock.patch.object(job, "release_validation_run", lookup):
            job.cmd_merge(self.job)
        # Lookups 2 to 4 are inside the hold before the rerun; none has spent it.
        self.assertTrue(all(r == [] and f == [] for r, f in states[1:4]))
        self.assertEqual(len(self.retries), 1)
        self.assertEqual(len(list(self.rd.glob("merge-rerun-ci-*.md"))), 1)
        self.assertEqual(self.job["stage"], "merged")


class QueueHoldTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.jobs = Path(folder.name) / "jobs"
        self.jobs.mkdir()
        patcher = mock.patch.object(job, "JOBS", self.jobs)
        patcher.start()
        self.addCleanup(patcher.stop)

    def make(self, issue, stage, decision, decided_at, pr):
        j = {"id": f"{issue:03d}-job-{stage}", "issue": issue, "stage": stage,
             "round": 1, "pr": pr, "worktree": str(self.jobs / "none")}
        d = self.jobs / j["id"]
        (d / "round-1").mkdir(parents=True)
        (d / "job.json").write_text(json.dumps(j))
        review = d / "round-1" / "review-code.md"
        review.write_text("VERDICT: PASS\n")
        os.utime(review, (1000, 1000))
        (d / "decision.md").write_text(decision + "\n\nReasons.\n")
        os.utime(d / "decision.md", (decided_at, decided_at))
        return j

    def queue(self, lookup):
        j = self.make(11, "approve", "APPROVE", 2000, 111)
        issues = [{"number": 11, "title": "Approved", "labels": []}]
        out = io.StringIO()
        with mock.patch.object(job, "gh_json", lambda *a: issues), \
                mock.patch.object(job, "pr_state", lambda x: "OPEN"), \
                mock.patch.object(job, "release_validation_run", lookup), \
                mock.patch.object(job, "run", lambda cmd, **kw: subprocess.CompletedProcess(cmd, 0, "", "")), \
                mock.patch.dict(job.CONFIG), \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            job.CONFIG.pop("merge_order", None)
            job.cmd_queue()
        return j, out.getvalue().splitlines()

    def test_the_head_merge_holds_during_release_validation(self):
        j, rows = self.queue(lambda: RUN)
        self.assertEqual(rows, [
            f"hold\t11\t{j['id']}\tapprove\tmerge 1 of 1, no priority label; "
            f"waiting for release validation {RUN['html_url']}"])

    def test_a_failed_lookup_leaves_the_rows_as_they_are(self):
        def broken():
            raise job.Refused("down")

        j, rows = self.queue(broken)
        self.assertEqual(rows, [f"resume\t11\t{j['id']}\tapprove\tmerge 1 of 1, no priority label"])

    def test_no_approved_job_makes_no_lookup(self):
        lookup = mock.Mock(return_value=RUN)
        out = io.StringIO()
        with mock.patch.object(job, "gh_json", lambda *a: []), \
                mock.patch.object(job, "release_validation_run", lookup), \
                mock.patch.object(job, "run", lambda cmd, **kw: subprocess.CompletedProcess(cmd, 0, "", "")), \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            job.cmd_queue()
        lookup.assert_not_called()


class LookupTests(unittest.TestCase):
    def test_the_newest_unfinished_dispatch_run_is_returned(self):
        runs = [ci_run(1, "completed", minute=5)]
        for n, status in enumerate(("queued", "in_progress", "waiting", "pending", "requested"), 2):
            runs.append(ci_run(n, status, None, minute=n))
        with mock.patch.object(job, "gh_json", return_value={"workflow_runs": runs}) as gh_json:
            found = job.release_validation_run()
        self.assertEqual(found["id"], 6)
        endpoint = gh_json.call_args.args[1]
        self.assertIn("actions/workflows/ci.yml/runs", endpoint)
        self.assertIn("event=workflow_dispatch", endpoint)

    def test_finished_runs_are_ignored(self):
        with mock.patch.object(job, "gh_json", return_value={"workflow_runs": [ci_run(1)]}):
            self.assertIsNone(job.release_validation_run())

    def test_each_status_counts_as_unfinished(self):
        for status in ("queued", "in_progress", "waiting", "pending", "requested"):
            with self.subTest(status=status), \
                    mock.patch.object(job, "gh_json", return_value={"workflow_runs": [ci_run(1, status, None)]}):
                self.assertEqual(job.release_validation_run()["id"], 1)


if __name__ == "__main__":
    unittest.main()
