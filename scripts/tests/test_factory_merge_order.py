"""factory/bin/job queue shows approved jobs in one merge order."""

import contextlib
import importlib.machinery
import importlib.util
import io
import json
import os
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


job = load_job()


def candidate(issue, stage="approve"):
    return {"id": f"{issue:03d}-example", "issue": issue, "stage": stage}


def ordered(jobs, labels):
    return [(j["issue"], reason) for j, reason in job.merge_order(jobs, labels)]


class MergeOrderTests(unittest.TestCase):
    def setUp(self):
        patcher = mock.patch.dict(job.CONFIG)
        patcher.start()
        self.addCleanup(patcher.stop)
        job.CONFIG.pop("merge_order", None)

    def test_the_release_label_goes_ahead_of_a_higher_priority(self):
        labels = {1: ["priority: high"], 2: ["release: next", "priority: low"]}
        self.assertEqual(
            ordered([candidate(1), candidate(2)], labels),
            [(2, "release: next"), (1, "priority: high")],
        )

    def test_priority_high_then_medium_then_low(self):
        labels = {1: ["priority: low"], 2: ["priority: medium"], 3: ["priority: high"]}
        self.assertEqual(
            ordered([candidate(1), candidate(2), candidate(3)], labels),
            [(3, "priority: high"), (2, "priority: medium"), (1, "priority: low")],
        )

    def test_an_issue_with_several_priorities_ranks_by_its_highest(self):
        labels = {1: ["priority: medium"], 2: ["priority: low", "priority: high"]}
        self.assertEqual(
            ordered([candidate(1), candidate(2)], labels),
            [(2, "priority: high"), (1, "priority: medium")],
        )

    def test_no_recognised_priority_comes_after_every_recognised_one(self):
        labels = {1: [], 2: ["priority: urgent", "bug"], 3: ["priority: low"]}
        self.assertEqual(
            ordered([candidate(1), candidate(2), candidate(3)], labels),
            [(3, "priority: low"), (1, "no priority label"), (2, "no priority label")],
        )

    def test_ties_go_to_the_lowest_issue_number(self):
        labels = {9: ["priority: medium"], 4: ["priority: medium"], 6: ["priority: medium"]}
        jobs = [candidate(9), candidate(4), candidate(6)]
        self.assertEqual([n for n, _ in ordered(jobs, labels)], [4, 6, 9])
        # An issue missing from the label map ranks as unlabelled.
        self.assertEqual(ordered([candidate(8), candidate(3)], {}),
                         [(3, "no priority label"), (8, "no priority label")])

    def test_a_merge_under_way_goes_ahead_of_a_release_labelled_job(self):
        labels = {1: ["release: next"], 2: []}
        self.assertEqual(
            ordered([candidate(1), candidate(2, "merging")], labels),
            [(2, "merge under way"), (1, "release: next")],
        )

    def test_several_merges_under_way_keep_the_other_keys(self):
        labels = {1: ["priority: low"], 2: ["priority: high"], 3: ["release: next"]}
        jobs = [candidate(1, "merging"), candidate(2, "merging"), candidate(3)]
        self.assertEqual(
            ordered(jobs, labels),
            [(2, "merge under way"), (1, "merge under way"), (3, "release: next")],
        )

    def test_labels_match_ignoring_case_and_surrounding_space(self):
        labels = {1: ["Priority: High"], 2: ["  RELEASE: Next "], 3: ["priority: MEDIUM"]}
        self.assertEqual(
            ordered([candidate(1), candidate(2), candidate(3)], labels),
            [(2, "release: next"), (1, "priority: high"), (3, "priority: medium")],
        )

    def test_merge_order_in_config_overrides_the_defaults(self):
        job.CONFIG["merge_order"] = {
            "release_label": "ship: now",
            "priority_labels": ["p1", "p2"],
        }
        labels = {1: ["priority: high"], 2: ["p2"], 3: ["p1"], 4: ["release: next"], 5: ["Ship: Now"]}
        jobs = [candidate(n) for n in (1, 2, 3, 4, 5)]
        self.assertEqual(
            ordered(jobs, labels),
            [(5, "ship: now"), (3, "p1"), (2, "p2"),
             (1, "no priority label"), (4, "no priority label")],
        )

    def test_either_override_can_be_given_on_its_own(self):
        labels = {1: ["priority: high"], 2: ["p1"], 3: ["release: next"]}
        jobs = [candidate(1), candidate(2), candidate(3)]
        job.CONFIG["merge_order"] = {"priority_labels": ["p1"]}
        self.assertEqual(ordered(jobs, labels),
                         [(3, "release: next"), (2, "p1"), (1, "no priority label")])
        job.CONFIG["merge_order"] = {"release_label": "ship: now"}
        self.assertEqual(ordered(jobs, labels),
                         [(1, "priority: high"), (2, "no priority label"),
                          (3, "no priority label")])


class JobsFolder(unittest.TestCase):
    """A temporary JOBS folder with real job files."""

    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.jobs = Path(folder.name) / "jobs"
        self.jobs.mkdir()
        patcher = mock.patch.object(job, "JOBS", self.jobs)
        patcher.start()
        self.addCleanup(patcher.stop)

    def make(self, issue, stage, round_=1, decision=None, decided_at=None, pr=None):
        """A job with one file in its current round folder written at time 1000.
        decision.md, when given, is stamped `decided_at`."""
        j = {"id": f"{issue:03d}-job-{stage}", "issue": issue, "stage": stage,
             "round": round_, "pr": pr, "worktree": str(self.jobs / "none")}
        d = self.jobs / j["id"]
        (d / f"round-{round_}").mkdir(parents=True)
        (d / "job.json").write_text(json.dumps(j))
        review = d / f"round-{round_}" / "review-code.md"
        review.write_text("VERDICT: PASS\n")
        os.utime(review, (1000, 1000))
        if decision is not None:
            path = d / "decision.md"
            path.write_text(decision + "\n\nReasons.\n")
            os.utime(path, (decided_at, decided_at))
        return j


class ApprovedThisRoundTests(JobsFolder):
    def test_an_approve_newer_than_the_round_counts(self):
        self.assertTrue(job.approved_this_round(self.make(1, "approve", decision="APPROVE", decided_at=2000)))

    def test_an_escalate_is_left_out(self):
        self.assertFalse(job.approved_this_round(self.make(1, "approve", decision="ESCALATE", decided_at=2000)))

    def test_a_missing_decision_is_left_out(self):
        self.assertFalse(job.approved_this_round(self.make(1, "approve")))

    def test_an_approve_older_than_a_file_in_the_current_round_is_left_out(self):
        # Round 2 (a resync) has a review written after the round-1 approval.
        j = self.make(1, "approve", round_=2, decision="APPROVE", decided_at=500)
        self.assertFalse(job.approved_this_round(j))

    def test_a_newer_file_deeper_in_the_round_folder_also_counts(self):
        j = self.make(1, "approve", decision="APPROVE", decided_at=2000)
        nested = self.jobs / j["id"] / "round-1" / "notes" / "later.md"
        nested.parent.mkdir()
        nested.write_text("x")
        os.utime(nested, (3000, 3000))
        self.assertFalse(job.approved_this_round(j))


class QueueShowsTheMergeOrderTests(JobsFolder):
    def test_rows_for_approved_merging_undecided_and_build_jobs(self):
        approved = self.make(11, "approve", decision="APPROVE", decided_at=2000, pr=111)
        merging = self.make(12, "merging", decision="APPROVE", decided_at=2000, pr=112)
        undecided = self.make(13, "approve", round_=2, decision="APPROVE", decided_at=500, pr=113)
        build = self.make(14, "build", round_=3, pr=114)
        issues = [
            {"number": 14, "title": "Build", "labels": [{"name": "priority: high"}]},
            {"number": 13, "title": "Undecided", "labels": [{"name": "release: next"}]},
            {"number": 12, "title": "Merging", "labels": []},
            {"number": 11, "title": "Approved", "labels": [{"name": "Priority: Medium"}]},
        ]
        calls = []

        def fake_gh_json(*args):
            calls.append(args)
            return issues

        out = io.StringIO()
        with mock.patch.object(job, "gh_json", fake_gh_json), \
                mock.patch.object(job, "pr_state", lambda j: "OPEN"), \
                mock.patch.object(job, "release_validation_run", lambda: None), \
                mock.patch.object(job, "run", lambda cmd, **kw: subprocess.CompletedProcess(cmd, 0, "", "")), \
                mock.patch.dict(job.CONFIG), \
                contextlib.redirect_stdout(out):
            job.CONFIG.pop("merge_order", None)
            job.cmd_queue()

        self.assertEqual(len(calls), 1)
        self.assertIn("number,title,labels", calls[0])
        self.assertEqual(out.getvalue().splitlines(), [
            f"resume\t13\t{undecided['id']}\tapprove\tround 2",
            f"resume\t14\t{build['id']}\tbuild\tround 3",
            f"resume\t12\t{merging['id']}\tmerging\tmerge 1 of 2, merge under way",
            f"hold\t11\t{approved['id']}\tapprove\tmerge 2 of 2, priority: medium; waits behind {merging['id']}",
        ])


if __name__ == "__main__":
    unittest.main()
