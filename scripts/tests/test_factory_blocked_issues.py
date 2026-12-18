"""An issue GitHub shows as blocked by an open issue waits in `job queue`, and
`job create` refuses it, so follow-on slices of a rescoped issue start in order."""

import contextlib
import importlib.machinery
import importlib.util
import io
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock


def load_job():
    path = Path(__file__).resolve().parents[2] / "factory" / "bin" / "job"
    loader = importlib.machinery.SourceFileLoader("factory_job_blocked", str(path))
    spec = importlib.util.spec_from_loader("factory_job_blocked", loader)
    module = importlib.util.module_from_spec(spec)
    loader.exec_module(module)
    return module


job = load_job()


def graphql(blocked_by):
    """A GraphQL answer: `blocked_by` maps an issue to (number, state) pairs."""
    return {"data": {"repository": {
        f"i{n}": {"blockedBy": {"nodes": [{"number": b, "state": s} for b, s in pairs]}}
        for n, pairs in blocked_by.items()
    }}}


class IssueBlockersTests(unittest.TestCase):
    def test_only_open_blockers_count(self):
        calls = []

        def fake_gh_json(*args):
            calls.append(args)
            return graphql({500: [(498, "OPEN"), (497, "CLOSED")], 501: []})

        with mock.patch.object(job, "gh_json", fake_gh_json):
            self.assertEqual(job.issue_blockers([501, 500, 500]), {500: [498], 501: []})
        self.assertEqual(len(calls), 1)
        query = calls[0][-1]
        self.assertIn("i500: issue(number: 500)", query)
        self.assertIn("i501: issue(number: 501)", query)

    def test_no_issues_makes_no_call(self):
        with mock.patch.object(job, "gh_json", lambda *a: self.fail("unexpected call")):
            self.assertEqual(job.issue_blockers([]), {})

    def test_an_issue_github_cannot_resolve_has_no_blockers(self):
        with mock.patch.object(job, "gh_json", lambda *a: {"data": {"repository": {"i9": None}}}):
            self.assertEqual(job.issue_blockers([9]), {9: []})


class QueueTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        jobs = Path(folder.name) / "jobs"
        jobs.mkdir()
        for name, value in {
            "JOBS": jobs,
            "CONCURRENCY": 3,
            "pr_state": lambda j: "OPEN",
            "run": lambda cmd, **kw: subprocess.CompletedProcess(cmd, 0, "", ""),
        }.items():
            patcher = mock.patch.object(job, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)

    def queue(self, issues, blocked_by):
        def fake_gh_json(*args):
            if args[:2] == ("issue", "list"):
                return [{"number": n, "title": f"Issue {n}", "labels": []} for n in issues]
            if args[:2] == ("api", "graphql"):
                return graphql(blocked_by)
            raise AssertionError(f"unexpected gh_json {args}")

        out = io.StringIO()
        with mock.patch.object(job, "gh_json", fake_gh_json), contextlib.redirect_stdout(out):
            job.cmd_queue()
        return out.getvalue().splitlines()

    def test_a_slice_blocked_by_an_open_issue_waits(self):
        rows = self.queue([500, 501], {501: [(500, "OPEN")]})
        self.assertEqual(rows, [
            "new\t500\t-\t-\tIssue 500",
            "wait\t501\t-\t-\tblocked by #500 (open)",
        ])

    def test_a_slice_whose_blockers_closed_is_new(self):
        rows = self.queue([501], {501: [(500, "CLOSED")]})
        self.assertEqual(rows, ["new\t501\t-\t-\tIssue 501"])


class CreateTests(unittest.TestCase):
    def test_new_jobs_can_use_a_checkout_local_worktree_root(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder).resolve()
            external = root / "local storage"
            issue = {"number": 501, "state": "OPEN", "title": "Isolated job",
                     "url": "https://example.invalid/501", "labels": [{"name": job.LABELS["queue"]}]}
            configured = subprocess.CompletedProcess([], 0, f"{external}\n", "")
            with mock.patch.object(job, "JOBS", root / "jobs"), \
                    mock.patch.object(job, "require_slot"), \
                    mock.patch.object(job, "fetch_issue", return_value=issue), \
                    mock.patch.object(job, "issue_blockers", return_value={}), \
                    mock.patch.object(job, "run", return_value=configured), \
                    mock.patch.object(job, "write_issue_md"), \
                    mock.patch.object(job, "ensure_worktree") as ensure, \
                    contextlib.redirect_stdout(io.StringIO()):
                job.cmd_create("501")
            created = ensure.call_args.args[0]
            self.assertEqual(Path(created["worktree"]), external / "001-isolated-job")

    def test_unconfigured_checkout_keeps_its_existing_worktree_location(self):
        missing = subprocess.CompletedProcess([], 1, "", "")
        with mock.patch.object(job, "run", return_value=missing):
            self.assertEqual(job.worktree_root(), job.REPO / ".worktrees")

    def test_create_refuses_a_blocked_issue(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        issue = {"number": 501, "state": "OPEN", "labels": [{"name": job.LABELS["queue"]}]}
        with mock.patch.object(job, "JOBS", Path(folder.name) / "jobs"), \
                mock.patch.object(job, "require_slot", lambda j: None), \
                mock.patch.object(job, "fetch_issue", lambda n: issue), \
                mock.patch.object(job, "gh_json", lambda *a: graphql({501: [(500, "OPEN")]})), \
                contextlib.redirect_stderr(io.StringIO()) as err, \
                self.assertRaises(SystemExit):
            job.cmd_create("501")
        self.assertIn("blocked by #500 (open)", err.getvalue())
        self.assertFalse((Path(folder.name) / "jobs").exists())


if __name__ == "__main__":
    unittest.main()
