"""factory/bin/job copies the dev server's env files into a job's worktree, and
`job sync` names any review file still missing or without a verdict."""

import contextlib
import io
import json
import os
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from test_factory_ci_gate import ROOT, load_job

job = load_job()

API_CONTENTS = "FIRST_SETTING=alpha-contents\n"
WEB_CONTENTS = "SECOND_SETTING=bravo-contents\n"


class EnvFileTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)
        self.main = self.tmp / "main"
        self.wt = self.tmp / "worktree"
        for root in (self.main, self.wt):
            (root / "rct-api").mkdir(parents=True)
            (root / "rct-web").mkdir()
        self.api = self.main / "rct-api/.env"
        self.web = self.main / "rct-web/.env.local"
        self.api.write_text(API_CONTENTS)
        self.web.write_text(WEB_CONTENTS)
        self.api.chmod(0o600)
        self.web.chmod(0o640)
        self.job = {"id": "071-example", "worktree": str(self.wt), "stage": "spec"}
        # Altiward's config.json names no env files: test with two, as a repo with an
        # API and a web app would.
        for name, value in {"REPO": self.main, "JOBS": self.tmp / "jobs",
                            "ENV_FILES": ("rct-api/.env", "rct-web/.env.local")}.items():
            patcher = mock.patch.object(job, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)

    def copy(self):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            job.copy_env_files(self.job)
        return out.getvalue() + err.getvalue()

    def assert_copied(self):
        for src in (self.api, self.web):
            dst = self.wt / src.relative_to(self.main)
            self.assertEqual(dst.read_text(), src.read_text())
            self.assertEqual(stat.S_IMODE(dst.stat().st_mode), stat.S_IMODE(src.stat().st_mode))

    def test_copies_both_files_with_the_same_contents_and_mode(self):
        self.copy()
        self.assert_copied()
        self.assertEqual(stat.S_IMODE((self.wt / "rct-api/.env").stat().st_mode), 0o600)

    def test_leaves_an_existing_worktree_file_or_symlink_untouched(self):
        (self.wt / "rct-api/.env").write_text("EDITED=in the worktree\n")
        os.symlink(self.tmp / "nowhere", self.wt / "rct-web/.env.local")
        self.copy()
        self.assertEqual((self.wt / "rct-api/.env").read_text(), "EDITED=in the worktree\n")
        self.assertTrue((self.wt / "rct-web/.env.local").is_symlink())
        self.assertFalse((self.wt / "rct-web/.env.local").exists())
        # Running it again after the worktree copy was edited keeps the edit.
        (self.wt / "rct-web/.env.local").unlink()
        self.copy()
        (self.wt / "rct-web/.env.local").write_text("EDITED=again\n")
        self.copy()
        self.assertEqual((self.wt / "rct-web/.env.local").read_text(), "EDITED=again\n")

    def test_skips_a_file_the_main_checkout_lacks(self):
        self.web.unlink()
        self.copy()
        self.assertEqual((self.wt / "rct-api/.env").read_text(), API_CONTENTS)
        self.assertFalse(os.path.lexists(self.wt / "rct-web/.env.local"))

    def test_does_nothing_when_the_worktree_is_missing(self):
        self.job["worktree"] = str(self.tmp / "gone")
        self.assertEqual(self.copy(), "")
        self.assertFalse((self.tmp / "gone").exists())

    def test_prints_the_paths_copied_and_never_the_contents(self):
        output = self.copy()
        self.assertIn("rct-api/.env", output)
        self.assertIn("rct-web/.env.local", output)
        for contents in (API_CONTENTS, WEB_CONTENTS):
            self.assertNotIn(contents.strip(), output)
            self.assertNotIn(contents.split("=")[1].strip(), output)

    def test_both_files_are_ignored_so_the_worktree_stays_clean(self):
        res = subprocess.run(
            ["git", "check-ignore", "rct-api/.env", "rct-web/.env.local"],
            cwd=ROOT,
            capture_output=True,
            text=True,
        )
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual(res.stdout.split(), ["rct-api/.env", "rct-web/.env.local"])

    def test_advance_from_spec_to_build_leaves_both_files_in_an_existing_worktree(self):
        d = job.job_dir(self.job["id"])
        d.mkdir(parents=True)
        (d / "spec.md").write_text("# Spec\n")
        self.job.update({"round": 0, "gate": None, "reviews": {}})
        with contextlib.redirect_stderr(io.StringIO()):
            job.advance(self.job, "build")
        self.assertEqual(self.job["stage"], "build")
        self.assert_copied()

    def test_advance_to_a_terminal_stage_copies_nothing(self):
        self.job["stage"] = "review"
        with mock.patch.object(job, "pr_state", return_value="MERGED"), mock.patch.object(
            job, "run"
        ), mock.patch.object(job, "copy_env_files") as copy:
            self.job.update({"pr": 7, "branch": "factory/071-example"})
            job.advance(self.job, "merged")
        copy.assert_not_called()

    def test_ensure_worktree_calls_the_helper(self):
        def fake_git(_job, *args, check=True):
            out = "0" if args[0] == "rev-list" else ""
            return subprocess.CompletedProcess(args, 0, out, "")

        self.job["branch"] = "factory/071-example"
        with mock.patch.object(job, "run") as run, mock.patch.object(job, "git", fake_git):
            with contextlib.redirect_stderr(io.StringIO()):
                job.ensure_worktree(self.job)
        run.assert_called_once_with(["git", "fetch", "origin", job.BASE])
        self.assert_copied()


class SyncReviewFileTests(unittest.TestCase):
    ID = "071-example"

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.jobs = Path(tmp.name) / "jobs"
        self.rd = self.jobs / self.ID / "round-2"
        self.rd.mkdir(parents=True)
        for name, value in {"JOBS": self.jobs, "cost_usd": lambda j: 0.0}.items():
            patcher = mock.patch.object(job, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)
        self.addCleanup(self.release_lock)

    def release_lock(self):
        lock = job._locks.pop(self.ID, None)
        if lock:
            lock.close()

    def write_job(self, stage="review"):
        state = {
            "id": self.ID, "issue": 374, "stage": stage, "round": 2, "gate": None,
            "agents": {"reviewers": ["code", "security"]}, "reviews": {},
            "worktree": "/nonexistent", "cost_usd": 0.0,
        }
        (self.jobs / self.ID / "job.json").write_text(json.dumps(state))

    def sync(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            job.main(["sync", self.ID])
        self.release_lock()
        return out.getvalue().splitlines()

    def saved(self):
        return json.loads((self.jobs / self.ID / "job.json").read_text())

    def test_a_missing_file_is_named_with_its_path(self):
        self.write_job()
        (self.rd / "review-code.md").write_text("VERDICT: PASS\n\n## Summary\n")
        lines = self.sync()
        self.assertEqual(lines[0], f"{self.ID}: review round 2 gate - code:PASS security:pending")
        self.assertEqual(lines[1:], [f"{self.ID}: review-security.md missing: {self.rd / 'review-security.md'}"])
        self.assertTrue(Path(lines[1].rsplit(": ", 1)[1]).is_absolute())
        self.assertEqual(self.saved()["reviews"], {"code": "PASS", "security": "pending"})

    def test_a_first_line_that_isnt_a_verdict_is_named_with_its_path(self):
        self.write_job()
        (self.rd / "review-code.md").write_text("## Summary\nVERDICT: PASS\n")
        (self.rd / "review-security.md").write_text("VERDICT: CHANGES\n")
        lines = self.sync()
        self.assertEqual(
            lines[1:],
            [f"{self.ID}: review-code.md has no verdict on its first line: {self.rd / 'review-code.md'}"],
        )
        self.assertEqual(self.saved()["reviews"], {"code": "invalid", "security": "CHANGES"})

    def test_no_lines_when_every_file_has_a_verdict(self):
        self.write_job()
        (self.rd / "review-code.md").write_text("VERDICT: PASS\n")
        (self.rd / "review-security.md").write_text("VERDICT: CHANGES\n")
        self.assertEqual(self.sync(), [f"{self.ID}: review round 2 gate - code:PASS security:CHANGES"])

    def test_no_lines_outside_the_review_stage(self):
        for stage in ("build", "gate", "approve", "needs-human"):
            with self.subTest(stage=stage):
                self.write_job(stage)
                self.assertEqual(len(self.sync()), 1)


if __name__ == "__main__":
    unittest.main()
