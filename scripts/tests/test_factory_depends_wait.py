"""factory/bin/job parks a job whose spec waits on an unmerged job, without a slot."""

import contextlib
import importlib.machinery
import importlib.util
import io
import json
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

DEP = "062-test-whether-large-reads"
WAITER = "070-don-t-hold-a"
NEW_ISSUE = 400


def done(args, returncode=0, stdout=""):
    return subprocess.CompletedProcess(args, returncode, stdout, "")


class DependsFakes(unittest.TestCase):
    """A temporary jobs folder of real job.json and spec.md files, with GitHub,
    git and the worktree faked."""

    concurrency = 3

    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.issues = []
        self.calls = []

        def fake_gh_json(*args):
            if args[:2] == ("issue", "list"):
                return [{"number": n, "title": f"Issue {n}"} for n in self.issues]
            if args[:2] == ("api", "graphql"):
                # No issue is blocked by another.
                return {"data": {"repository": {}}}
            raise AssertionError(f"unexpected gh_json {args}")

        def fake_git(j, *args, check=True):
            self.calls.append(("git",) + args)
            # No dependency's merge is on a parked branch yet.
            return done(args, 1 if args[0] == "merge-base" else 0)

        fakes = {
            "JOBS": self.root / "jobs",
            "CONCURRENCY": self.concurrency,
            "gh": lambda *a: self.calls.append(("gh",) + a) or "",
            "gh_json": fake_gh_json,
            "label": lambda *a, **k: self.calls.append(("label", a, k)),
            "comment": lambda *a: self.calls.append(("comment",) + a),
            "ensure_worktree": lambda j: self.calls.append(("ensure_worktree", j["id"])),
            "run": lambda cmd, cwd=None, check=True: done(cmd),
            "git": fake_git,
            "pr_state": lambda j: "OPEN",
            "fetch_issue": lambda n: {"comments": [], "author": {"login": "owner"}},
            "operator": lambda: "owner",
            "cost_usd": lambda j: 0.0,
        }
        for name, value in fakes.items():
            patcher = mock.patch.object(job, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)
        locks = mock.patch.dict(job._locks, {}, clear=True)
        locks.start()
        self.addCleanup(locks.stop)
        self.addCleanup(lambda: [f.close() for f in job._locks.values()])
        (self.root / "jobs").mkdir()

    def make(self, job_id, stage, depends=(), issue=None, worktree=False, **extra):
        d = self.root / "jobs" / job_id
        d.mkdir()
        record = {
            "id": job_id, "issue": issue or int(job_id[:3]) + 300, "title": job_id,
            "issue_url": "", "pr": None, "pr_url": None,
            "branch": f"factory/{job_id}", "worktree": str(self.root / "worktrees" / job_id),
            "stage": stage, "round": 0, "round_limit": 3, "intake": None,
            "agents": {"reviewers": ["code"]}, "gate": None, "reviews": {},
            "cost_usd": 0.0, "started": "2026-11-18T09:00:00Z", "ended": None,
        }
        record.update(extra)
        (d / "job.json").write_text(json.dumps(record))
        bullets = "".join(f"- `{dep}`: use what {dep} adds.\n" for dep in depends)
        (d / "spec.md").write_text("# Spec\n\n## Requirements\n1. Build it.\n"
                                   + (f"\n## Depends on\n{bullets}" if depends else ""))
        if worktree:
            Path(record["worktree"]).mkdir(parents=True)
        return record

    def set_stage(self, job_id, stage, **extra):
        path = self.root / "jobs" / job_id / "job.json"
        record = json.loads(path.read_text())
        record.update(stage=stage, **extra)
        path.write_text(json.dumps(record))

    def advance(self, job_id, stage):
        """What `job advance <job> <stage>` does."""
        j = job.advance(job.sync(job.load(job_id)), stage)
        job.save(job.sync(j))
        return j

    def peek(self, job_id):
        return job.peek(job_id)

    def queue(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            job.cmd_queue()
        return [line for line in out.getvalue().splitlines() if line]


class SpecToBuildTests(DependsFakes):
    def test_spec_to_build_refuses_while_a_named_job_is_in_approve(self):
        self.make(DEP, "approve")
        self.make(WAITER, "spec", depends=[DEP])
        with self.assertRaises(job.Refused) as caught:
            self.advance(WAITER, "build")
        self.assertIn(f"{DEP} (approve)", str(caught.exception))
        self.assertIn(f"factory/bin/job advance {WAITER} depends", str(caught.exception))
        record = self.peek(WAITER)
        self.assertEqual(record["stage"], "spec")
        self.assertEqual(record["round"], 0)
        self.assertFalse((self.root / "jobs" / WAITER / "round-1").exists())

    def test_spec_to_build_without_a_hold_starts_round_one(self):
        self.make(WAITER, "spec")
        self.advance(WAITER, "build")
        self.assertEqual((self.peek(WAITER)["stage"], self.peek(WAITER)["round"]), ("build", 1))
        self.assertTrue((self.root / "jobs" / WAITER / "round-1").is_dir())


class SpecToDependsTests(DependsFakes):
    def test_spec_to_depends_records_waiting_on_and_posts_nothing(self):
        self.make(DEP, "approve")
        self.make("063-other-open-job", "build")
        self.make(WAITER, "spec", depends=[DEP, "063-other-open-job"])
        self.advance(WAITER, "depends")
        record = self.peek(WAITER)
        self.assertEqual(record["stage"], "depends")
        self.assertEqual(record["waiting_on"], [DEP, "063-other-open-job"])
        self.assertEqual(record["round"], 0)
        self.assertIsNone(record["ended"])
        self.assertFalse((self.root / "jobs" / WAITER / "round-1").exists())
        self.assertEqual(self.calls, [])

    def test_spec_to_depends_refuses_when_nothing_holds_the_job(self):
        self.make(DEP, "merged")
        self.make(WAITER, "spec", depends=[DEP])
        with self.assertRaisesRegex(job.Refused, "nothing to wait for"):
            self.advance(WAITER, "depends")
        self.assertEqual(self.peek(WAITER)["stage"], "spec")


class SlotTests(DependsFakes):
    concurrency = 2

    def test_running_counts_before_during_and_after_the_wait(self):
        self.make(DEP, "approve")
        self.make(WAITER, "spec", depends=[DEP])
        before = len(job.running(job.all_jobs()))
        self.advance(WAITER, "depends")
        during = len(job.running(job.all_jobs()))
        self.assertEqual((before, during), (2, 1))
        self.set_stage(DEP, "merged")
        self.advance(WAITER, "build")
        self.assertEqual([j["id"] for j in job.running(job.all_jobs())], [WAITER])

    def test_parking_frees_the_slot_for_a_new_issue(self):
        self.make(DEP, "approve")
        self.make(WAITER, "spec", depends=[DEP])
        self.issues = [362, 370, NEW_ISSUE]
        with self.assertRaisesRegex(job.Refused, "concurrency 2 reached"):
            job.require_slot(None)
        self.assertIn(f"hold\t{NEW_ISSUE}\t-\t-\tconcurrency 2 reached", self.queue())
        self.advance(WAITER, "depends")
        job.require_slot(None)  # `job create` for the new issue no longer refuses
        rows = self.queue()
        self.assertIn(f"new\t{NEW_ISSUE}\t-\t-\tIssue {NEW_ISSUE}", rows)
        self.assertFalse([r for r in rows if r.startswith("hold")])


class QueueRowTests(DependsFakes):
    concurrency = 1

    def test_held_job_is_a_wait_row_naming_the_job_and_its_stage(self):
        self.make(DEP, "approve")
        self.make(WAITER, "depends", depends=[DEP], issue=373, waiting_on=[DEP])
        self.issues = [362, 373]
        self.assertIn(f"wait\t373\t{WAITER}\tdepends\twaiting on {DEP} (approve) to merge", self.queue())

    def test_a_hold_in_needs_human_or_needs_info_names_who_is_waited_on(self):
        self.make(DEP, "needs-human")
        self.make("063-asked-its-author", "needs-info")
        self.make(WAITER, "depends", depends=[DEP, "063-asked-its-author"], issue=373)
        self.issues = [373]
        self.assertIn(f"wait\t373\t{WAITER}\tdepends\twaiting on {DEP} (needs-human, waiting on a person) "
                      f"to merge; waiting on 063-asked-its-author (needs-info, waiting on its author) to merge",
                      self.queue())

    def test_released_job_resumes_ahead_of_a_new_issue(self):
        self.make(DEP, "merged")
        self.make(WAITER, "depends", depends=[DEP], issue=373, waiting_on=[DEP])
        self.issues = [373, NEW_ISSUE]
        self.assertEqual(self.queue(), [
            f"resume\t373\t{WAITER}\tdepends\treleased: `factory/bin/job advance {WAITER} build`",
            f"hold\t{NEW_ISSUE}\t-\t-\tconcurrency 1 reached",
        ])
        # The queue keeps waiting_on current for the dashboard.
        self.assertEqual(self.peek(WAITER)["waiting_on"], [])

    def test_released_job_holds_when_no_slot_is_free(self):
        self.make(DEP, "merged")
        self.make("080-busy-job", "build", issue=380)
        self.make(WAITER, "depends", depends=[DEP], issue=373)
        self.issues = [373, 380]
        self.assertEqual(self.queue(), [
            "resume\t380\t080-busy-job\tbuild\tround 0",
            f"hold\t373\t{WAITER}\tdepends\tconcurrency 1 reached",
        ])

    def test_a_parked_job_with_a_closed_issue_is_not_said_to_hold_a_slot(self):
        self.make(DEP, "approve")
        self.make(WAITER, "depends", depends=[DEP], issue=373)
        self.issues = [362]
        rows = [r for r in self.queue() if r.startswith("skip\t373")]
        self.assertEqual(len(rows), 1)
        self.assertNotIn("holds a slot", rows[0])


class ReleaseTests(DependsFakes):
    def test_the_dependency_merging_releases_the_job_into_round_one(self):
        self.make(DEP, "approve")
        self.make(WAITER, "spec", depends=[DEP])
        self.advance(WAITER, "depends")
        with self.assertRaisesRegex(job.Refused, f"still waiting on {DEP} \\(approve\\)"):
            self.advance(WAITER, "build")
        self.assertEqual(self.calls, [])
        self.set_stage(DEP, "merged")
        self.assertEqual(job.holding_jobs(self.peek(WAITER)), [])
        self.advance(WAITER, "build")
        record = self.peek(WAITER)
        self.assertEqual(self.calls, [("ensure_worktree", WAITER)])
        self.assertEqual((record["stage"], record["round"]), ("build", 1))
        self.assertIsNone(record["waiting_on"])
        self.assertTrue((self.root / "jobs" / WAITER / "round-1").is_dir())

    def test_depends_to_build_refuses_when_no_slot_is_free(self):
        self.make(DEP, "merged")
        self.make("080-a", "build")
        self.make("081-b", "gate")
        self.make("082-c", "review")
        self.make(WAITER, "depends", depends=[DEP], waiting_on=[DEP])
        with self.assertRaisesRegex(job.Refused, "concurrency 3 reached"):
            self.advance(WAITER, "build")
        record = self.peek(WAITER)
        self.assertEqual((record["stage"], record["round"]), ("depends", 0))
        self.assertNotIn(("ensure_worktree", WAITER), self.calls)

    def test_a_parked_job_whose_pr_merged_moves_to_merged(self):
        self.make(WAITER, "depends", depends=[DEP], pr=9)
        with mock.patch.object(job, "pr_state", lambda j: "MERGED"):
            self.advance(WAITER, "merged")
        self.assertEqual(self.peek(WAITER)["stage"], "merged")


class PrintDependentsTests(DependsFakes):
    def dependents(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            job.print_dependents(self.peek(DEP))
        return out.getvalue()

    def test_print_dependents_says_a_released_job_can_build(self):
        self.make(DEP, "merged", merge_commit="abc123")
        self.make(WAITER, "depends", depends=[DEP], worktree=True)
        self.assertIn(f"depends: {WAITER} (depends) owes a change to {DEP}", self.dependents())
        self.assertIn(f"released: `factory/bin/job advance {WAITER} build` when a slot is free, "
                      f"then start its builder", self.dependents())

    def test_print_dependents_names_what_still_holds_a_parked_job(self):
        self.make(DEP, "merged", merge_commit="abc123")
        self.make("063-still-open", "review")
        self.make(WAITER, "depends", depends=[DEP, "063-still-open"], worktree=True)
        self.assertIn("still waiting on 063-still-open", self.dependents())


class CycleTests(DependsFakes):
    def test_a_two_way_pair_holds_neither_job(self):
        self.make(WAITER, "spec", depends=["071-names-it-back"])
        self.make("071-names-it-back", "spec", depends=[WAITER])
        self.assertEqual(job.holding_jobs(self.peek(WAITER)), [])
        self.assertEqual(job.holding_jobs(self.peek("071-names-it-back")), [])
        self.advance(WAITER, "build")
        self.assertEqual(self.peek(WAITER)["stage"], "build")

    def test_a_three_job_chain_that_loops_back_holds_none_of_them(self):
        self.make(WAITER, "spec", depends=["071-b"])
        self.make("071-b", "approve", depends=["072-c"])
        self.make("072-c", "spec", depends=[WAITER])
        for job_id in (WAITER, "071-b", "072-c"):
            self.assertEqual(job.holding_jobs(self.peek(job_id)), [], job_id)
        self.advance(WAITER, "build")
        self.assertEqual(self.peek(WAITER)["stage"], "build")

    def test_a_chain_that_does_not_loop_back_still_holds(self):
        self.make(WAITER, "spec", depends=["071-b"])
        self.make("071-b", "approve", depends=["072-c"])
        self.make("072-c", "build")
        self.assertEqual([h["id"] for h in job.holding_jobs(self.peek(WAITER))], ["071-b"])

    def test_a_loop_through_a_merged_job_does_not_count(self):
        self.make(WAITER, "spec", depends=["071-b"])
        self.make("071-b", "approve", depends=["072-c"])
        self.make("072-c", "merged", depends=[WAITER])
        self.assertEqual([h["id"] for h in job.holding_jobs(self.peek(WAITER))], ["071-b"])


class SkippedBulletTests(DependsFakes):
    def test_a_rejected_or_missing_job_does_not_hold(self):
        self.make("063-rejected-job", "rejected")
        self.make(WAITER, "spec", depends=["063-rejected-job", "099-no-such-job", WAITER])
        self.assertEqual(job.holding_jobs(self.peek(WAITER)), [])
        with self.assertRaisesRegex(job.Refused, "nothing to wait for"):
            self.advance(WAITER, "depends")
        self.advance(WAITER, "build")
        self.assertEqual(self.peek(WAITER)["stage"], "build")


class RejectTests(DependsFakes):
    def test_job_reject_stops_a_parked_job(self):
        self.make(DEP, "approve")
        self.make(WAITER, "depends", depends=[DEP], waiting_on=[DEP])
        with contextlib.redirect_stdout(io.StringIO()):
            job.cmd_reject(job.load(WAITER), "Not needed after all.")
        record = self.peek(WAITER)
        self.assertEqual(record["stage"], "rejected")
        self.assertTrue(record["ended"])
        posted = [c[3] for c in self.calls if c[:2] == ("comment", "issue")]
        self.assertEqual(len(posted), 1)
        self.assertTrue(posted[0].startswith("### Factory: rejected"))
        self.assertIn("Not needed after all.", posted[0])
        removed = [c[2]["remove"] for c in self.calls if c[0] == "label"]
        self.assertEqual(len(removed), 1)
        self.assertIn(job.LABELS["queue"], removed[0])

    def test_a_parked_job_can_still_be_rerouted(self):
        self.assertIn("depends", job.ROUTABLE)
        self.assertIn("rejected", job.TRANSITIONS["depends"])


if __name__ == "__main__":
    unittest.main()
