"""factory/bin/job and factory/bin/gate append approval, merge and checks-slot events as they happen."""

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from test_factory_ci_gate import MergeFakes, ci_jobs, ci_run, job

ROOT = Path(__file__).resolve().parents[2]
REAL_ADVANCE = job.advance
AT = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
COMMON = {"at", "event", "job", "round", "attempt"}


def read_events(path):
    return [json.loads(line) for line in path.read_text().splitlines()] if path.is_file() else []


class EventFakes(MergeFakes):
    """MergeFakes with the real advance, cmd_resync and wait_for_ci, so whatever
    writes the events runs; only git, GitHub, the gate and the clock are faked."""

    def setUp(self):
        super().setUp()
        self.job.update(issue=675, stage="approve", round_limit=3, gate=None, reviews={},
                        agents=None, ended=None)
        self.conflict = False
        self.merged = False
        self.ci = ["success"]
        self.printed = []
        fake_git = job.git

        def git(j, *args, check=True):
            if args == ("merge", "--no-edit", "origin/main") and self.conflict:
                self.calls.append(("git", *args))
                return subprocess.CompletedProcess(args, 1, "CONFLICT (content): x", "")
            return fake_git(j, *args, check=check)

        def advance(j, stage, resync=False):
            self.calls.append(("advance", stage))
            return REAL_ADVANCE(j, stage, resync)

        def merge_pr(j, base):
            self.calls.append(("merge_pr", base))
            self.merged = True

        self.runs = {}

        def ci_runs(sha):
            conclusion = self.ci.pop(0) if len(self.ci) > 1 else self.ci[0]
            run = ci_run(900 + len(self.runs), conclusion=conclusion)
            self.runs[run["id"]] = conclusion
            return [run]

        patches = {
            "git": git,
            "advance": advance,
            "merge_pr": merge_pr,
            "pr_state": lambda j: "MERGED" if self.merged else "OPEN",
            "copy_env_files": lambda j: None,
            "operator": lambda: "someone",
            "ci_runs": ci_runs,
            "ci_jobs": lambda run_id: ci_jobs(self.runs[run_id]),
            "pr_conflicts": lambda j, sha: False,
            "rerun_ci": lambda j, sha, red, touched: "The factory didn't rerun it: a test.",
        }
        for name, value in patches.items():
            patcher = mock.patch.object(job, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)
        patcher = mock.patch("builtins.print", lambda *a, **k: self.printed.append(" ".join(map(str, a))))
        patcher.start()
        self.addCleanup(patcher.stop)

    def folder(self):
        return job.JOBS / self.job["id"]

    def events(self):
        return read_events(self.folder() / "events.jsonl")

    def approve(self):
        """What the approver leaves behind: decision.md saying APPROVE, in stage approve."""
        (self.folder() / "decision.md").write_text("APPROVE\n\nLooks good.\n")
        self.job["stage"] = "approve"

    def full_sequence(self):
        """Approve, merge into a conflict and resync, then approve and merge again."""
        self.approve()
        self.conflict = True
        job.cmd_merge(self.job)
        self.conflict = False
        self.approve()
        job.cmd_merge(self.job)

    def assert_events(self, events, expected):
        self.assertEqual([(e["event"], e["round"], e["attempt"]) for e in events], expected)
        for e in events:
            self.assertLessEqual(COMMON, set(e))
            self.assertRegex(e["at"], AT)
            self.assertEqual(e["job"], self.job["id"])


class JobEventTests(EventFakes):
    def test_approve_merge_resync_and_a_second_merge_are_logged_once_in_order(self):
        self.full_sequence()
        events = self.events()
        self.assert_events(events, [
            ("approved", 1, 1), ("merge-started", 1, 1), ("resync", 1, 1),
            ("approved", 2, 1), ("merge-started", 2, 1), ("synced", 2, 1), ("pr-ready", 2, 1),
            ("ci-ended", 2, 1), ("merged", 2, 1),
        ])
        by = {(e["event"], e["round"]): e for e in events}
        self.assertEqual(by["approved", 1]["source"], "approver")
        self.assertRegex(by["approved", 1]["decision_at"], AT)
        self.assertEqual(by["merge-started", 1]["command"], "merge")
        self.assertEqual(by["resync", 1]["file"], "resync-1.md")
        self.assertEqual(by["resync", 1]["reason"], "The merge stopped: the branch conflicts with origin/main.")
        self.assertEqual(by["synced", 2]["base_sha"], "base1")
        self.assertEqual(by["synced", 2]["head_sha"], self.PUSHED)
        self.assertEqual(by["pr-ready", 2]["head_sha"], self.PUSHED)
        self.assertIs(by["pr-ready", 2]["already_ready"], False)
        ci = by["ci-ended", 2]
        self.assertEqual((ci["outcome"], ci["conclusion"], ci["head_sha"]), ("passed", "success", self.PUSHED))
        self.assertIsInstance(ci["run_id"], int)
        self.assertEqual(by["merged", 2]["merge_commit"], "m" * 40)
        self.assertEqual(self.job["stage"], "merged")

    def test_a_second_attempt_in_the_same_round_keeps_the_first(self):
        self.approve()
        self.ci = ["failure", "success"]
        job.cmd_merge(self.job)
        self.assertEqual(self.job["stage"], "needs-human")
        first = (self.folder() / "events.jsonl").read_text()
        os.utime(self.folder() / "decision.md", (1, 1))
        job.cmd_approve(self.job, "Merge it, the red job was flaky.")
        text = (self.folder() / "events.jsonl").read_text()
        self.assertTrue(text.startswith(first))
        events = self.events()
        self.assert_events(events, [
            ("approved", 1, 1), ("merge-started", 1, 1), ("synced", 1, 1), ("pr-ready", 1, 1),
            ("ci-ended", 1, 1), ("needs-human", 1, 1),
            ("approved", 1, 2), ("merge-started", 1, 2), ("synced", 1, 2), ("pr-ready", 1, 2),
            ("ci-ended", 1, 2), ("merged", 1, 2),
        ])
        self.assertEqual(events[1]["command"], "merge")
        self.assertEqual((events[4]["outcome"], events[4]["conclusion"]), ("failed", "failure"))
        self.assertIsInstance(events[4]["run_id"], int)
        self.assertEqual(events[5]["reason"], "The factory didn't merge PR #7. CI failed on fffffff: "
                                              "repository, security / dependencies, security / source, api, "
                                              "web-e2e-shards (database-2, database, 2/3), web-e2e-db, CI result.")
        self.assertEqual((events[6]["source"], events[6]["file"]), ("user", "approval-1.md"))
        self.assertEqual(events[7]["command"], "approve")
        self.assertEqual(events[10]["outcome"], "passed")

    def test_a_base_that_moves_during_ci_logs_each_sync_inside_one_attempt(self):
        self.approve()
        self.bases = ["base1", "base2"]
        job.cmd_merge(self.job)
        events = self.events()
        self.assert_events(events, [
            ("approved", 1, 1), ("merge-started", 1, 1),
            ("synced", 1, 1), ("pr-ready", 1, 1), ("ci-ended", 1, 1),
            ("synced", 1, 1), ("pr-ready", 1, 1), ("ci-ended", 1, 1), ("merged", 1, 1),
        ])
        self.assertEqual([e["base_sha"] for e in events if e["event"] == "synced"], ["base1", "base2"])

    def test_an_unwritable_log_changes_nothing(self):
        def run(broken):
            self.calls, self.printed, self.merged, self.runs = [], [], False, {}
            self.job.update(stage="approve", round=1, round_limit=3)
            folder = tempfile.TemporaryDirectory()
            self.addCleanup(folder.cleanup)
            jobs = Path(folder.name) / "jobs"
            (jobs / self.job["id"]).mkdir(parents=True)
            if broken:
                (jobs / self.job["id"] / "events.jsonl").mkdir()
            with mock.patch.object(job, "JOBS", jobs):
                self.full_sequence()
                self.assertEqual(bool(self.events()), not broken)
            return [c for c in self.calls if c[0] == "advance"], self.printed, self.job["stage"]

        writable, broken = run(False), run(True)
        self.assertEqual(broken, writable)
        self.assertEqual(broken[2], "merged")
        self.assertIn(("advance", "build"), broken[0])


JOB = "675-test-events"


def git(cwd, *args):
    return subprocess.run(["git", "-c", "core.hooksPath=/dev/null", *args], cwd=cwd, check=True,
                          capture_output=True, text=True).stdout


class GateEventTests(unittest.TestCase):
    """A temporary copy of the gate with its own config.json, fake checks.sh and
    job folder, so it never touches the real factory/jobs or slot locks."""

    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name).resolve()
        self.factory = self.root / "factory"
        (self.factory / "bin").mkdir(parents=True)
        self.gate = self.factory / "bin" / "gate"
        shutil.copy(ROOT / "factory/bin/gate", self.gate)
        (self.factory / "config.json").write_text(json.dumps({
            "base_branch": "main", "protected_paths": ["factory/checks.sh"], "checks_concurrency": 1}))
        self.job = self.factory / "jobs" / JOB
        (self.job / "round-1").mkdir(parents=True)
        self.worktree = self.root / "worktree"
        self.worktree.mkdir()
        git(self.worktree, "init", "-q")
        git(self.worktree, "-c", "user.name=t", "-c", "user.email=t@example.com",
            "commit", "-q", "--allow-empty", "-m", "first")
        self.head = git(self.worktree, "rev-parse", "HEAD").strip()
        git(self.worktree, "update-ref", "refs/remotes/origin/main", self.head)
        (self.job / "job.json").write_text(json.dumps({"id": JOB, "worktree": str(self.worktree), "round": 1}))
        self.slots = self.factory / "jobs" / ".checks" / "slots.jsonl"
        self.write_checks("exit 0")

    def write_checks(self, body):
        (self.factory / "checks.sh").write_text(f"{body}\n")

    def run_gate(self, *args):
        return subprocess.run([sys.executable, str(self.gate), *args], capture_output=True, text=True,
                              timeout=60, env={k: v for k, v in os.environ.items() if k != "DEBUG"})

    def gate_lines(self):
        text = (self.job / "round-1" / "merge-checks.md").read_text()
        return [line for line in text.splitlines() if line.startswith(("GATE:", "COMMIT:"))]

    def assert_paired(self, lines, kind):
        self.assertEqual([e["event"] for e in lines], ["acquired", "released"])
        acquired, released = lines
        for e in lines:
            self.assertEqual((e["job"], e["kind"]), (JOB, kind))
            self.assertRegex(e["at"], AT)
        self.assertEqual((acquired["pid"], acquired["slot"]), (released["pid"], released["slot"]))
        self.assertEqual(acquired["slot"], 0)
        self.assertIsInstance(acquired["queued_seconds"], (int, float))

    def test_merge_gate_logs_its_start_finish_and_slot(self):
        seed = {"at": "2026-11-25T10:00:00Z", "event": "merge-started", "job": JOB, "round": 1,
                "attempt": 1, "command": "merge"}
        (self.job / "events.jsonl").write_text(json.dumps(seed) + "\n")
        res = self.run_gate(JOB, "--merge")
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        events = read_events(self.job / "events.jsonl")
        self.assertEqual(events[0], seed)
        self.assertEqual([(e["event"], e["round"], e["attempt"]) for e in events[1:]],
                         [("merge-gate-started", 1, 1), ("merge-gate-finished", 1, 1)])
        started, finished = events[1:]
        self.assertEqual(started["commit"], self.head)
        self.assertEqual((finished["commit"], finished["verdict"], finished["exit"]), (self.head, "PASS", 0))
        self.assertIsInstance(finished["seconds"], (int, float))
        self.assertIsInstance(finished["queued_seconds"], (int, float))
        self.assert_paired(read_events(self.slots), "merge-gate")

        res = self.run_gate("--slot", JOB, "true")
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assert_paired(read_events(self.slots)[2:], "slot")

    def test_unwritable_logs_leave_the_verdict_alone(self):
        self.assertEqual(self.run_gate(JOB, "--merge").returncode, 0)
        writable = self.gate_lines()
        shutil.rmtree(self.job / "round-1")
        (self.job / "round-1").mkdir()
        (self.job / "events.jsonl").unlink()
        self.slots.unlink()
        (self.job / "events.jsonl").mkdir()
        self.slots.mkdir()
        res = self.run_gate(JOB, "--merge")
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertEqual(self.gate_lines(), writable)
        self.assertEqual(writable, ["GATE: PASS", f"COMMIT: {self.head}"])
        self.write_checks("exit 1")
        res = self.run_gate(JOB, "--merge")
        self.assertEqual(res.returncode, 1, res.stdout + res.stderr)
        self.assertEqual(self.gate_lines(), ["GATE: FAIL", f"COMMIT: {self.head}"])


if __name__ == "__main__":
    unittest.main()
