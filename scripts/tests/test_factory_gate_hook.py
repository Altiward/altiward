"""factory/bin/gate --hook returns within its bound and refuses a stop with a run in flight."""

import contextlib
import fcntl
import importlib.machinery
import importlib.util
import io
import json
import os
import re
import subprocess
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
LIMIT_S = 4
QUEUE_S = 2
JOB = "115-test-hook"
LINE = re.compile(r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ \d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ commit \S+ "
                  r"lock \d+s slot \d+s checks (-|\d+s) (?P<outcome>.+)$")


def load_gate():
    path = ROOT / "factory/bin/gate"
    bounds = {"FACTORY_HOOK_LIMIT_S": str(LIMIT_S), "FACTORY_HOOK_QUEUE_S": str(QUEUE_S)}
    with mock.patch.dict(os.environ, bounds):
        loader = importlib.machinery.SourceFileLoader("factory_gate", str(path))
        spec = importlib.util.spec_from_loader("factory_gate", loader)
        module = importlib.util.module_from_spec(spec)
        loader.exec_module(module)
    return module


gate = load_gate()


def git(cwd, *args):
    return subprocess.run(["git", "-c", "core.hooksPath=/dev/null", *args], cwd=cwd, check=True,
                          capture_output=True, text=True).stdout


class HookTest(unittest.TestCase):
    """A temporary factory folder with a real job.json, a one-line transcript, a
    small git repository as the worktree and a fake checks.sh."""

    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.factory = self.root / "factory"
        self.job = self.factory / "jobs" / JOB
        self.job.mkdir(parents=True)
        self.worktree = self.root / "worktree"
        self.worktree.mkdir()
        git(self.worktree, "init", "-q")
        (self.worktree / "README").write_text("hello\n")
        git(self.worktree, "add", "README")
        git(self.worktree, "-c", "user.name=t", "-c", "user.email=t@example.com",
            "commit", "-q", "-m", "first")
        self.head = git(self.worktree, "rev-parse", "HEAD").strip()
        (self.job / "job.json").write_text(json.dumps(
            {"id": JOB, "worktree": str(self.worktree), "round": 1}))
        self.transcript = self.root / "transcript.jsonl"
        self.transcript.write_text(json.dumps(
            {"message": {"content": f"Job: {JOB}. Job folder: {self.job}/."}}) + "\n")
        self.ran = self.root / "ran"
        self.checks = self.root / "checks.sh"
        self.write_checks("exit 0")
        for name, value in {"FACTORY": self.factory, "CHECKS": self.checks, "SLOTS": 1}.items():
            patcher = mock.patch.object(gate, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)

    def write_checks(self, body):
        self.checks.write_text(f"echo ran >> '{self.ran}'\n{body}\n")

    def hold(self, path):
        """Hold a lock file from the test, as another process's run would."""
        path.parent.mkdir(parents=True, exist_ok=True)
        f = open(path, "w")
        self.addCleanup(f.close)
        fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
        return f

    def live_pid(self):
        proc = subprocess.Popen(["sleep", "60"])

        def stop():
            proc.kill()
            proc.wait()
        self.addCleanup(stop)
        return proc.pid

    def hook(self, **event):
        """Run hook() with a fake stop event; return (exit code, stderr, seconds)."""
        event = {"agent_transcript_path": str(self.transcript), **event}
        stderr = io.StringIO()
        start = time.monotonic()
        code = 0
        with mock.patch("sys.stdin", io.StringIO(json.dumps(event))), \
                contextlib.redirect_stderr(stderr):
            try:
                gate.hook()
            except SystemExit as e:
                code = e.code or 0
        return code, stderr.getvalue(), time.monotonic() - start

    def outcome(self):
        """The one line this hook run added to hook-runs.log, as its outcome."""
        lines = (self.job / "hook-runs.log").read_text().splitlines()
        self.assertEqual(len(lines), 1, lines)
        match = LINE.match(lines[0])
        self.assertIsNotNone(match, lines[0])
        return match["outcome"]

    def assert_nothing_ran(self):
        self.assertFalse(self.ran.exists(), "checks.sh ran")
        self.assertFalse((self.job / ".checks-pass.json").exists())

    def test_held_slot_gives_up_without_running(self):
        self.hold(self.factory / "jobs" / ".checks" / "slot-0.lock")
        code, stderr, seconds = self.hook()
        self.assertEqual(code, 0)
        self.assertEqual(stderr, "")
        self.assertLess(seconds, LIMIT_S + 5)
        self.assert_nothing_ran()
        self.assertEqual(self.outcome(), "gave up: no checks slot")

    def test_held_job_lock_gives_up_without_running(self):
        self.hold(self.job / ".checks.lock")
        code, stderr, seconds = self.hook()
        self.assertEqual(code, 0)
        self.assertEqual(stderr, "")
        self.assertLess(seconds, LIMIT_S + 5)
        self.assert_nothing_ran()
        self.assertEqual(self.outcome(), "gave up: job lock busy")

    def test_slot_released_just_after_queue_deadline_cannot_start_expired_hook(self):
        holder = self.hold(self.factory / "jobs" / ".checks" / "slot-0.lock")
        sleep = time.sleep

        def release_late(_seconds):
            sleep(QUEUE_S + 0.1)
            holder.close()

        with mock.patch.object(gate.time, "sleep", release_late):
            self.assertEqual(self.hook()[0], 0)
        self.assert_nothing_ran()
        self.assertEqual(self.outcome(), "gave up: no checks slot")
        self.assertEqual(self.hook()[0], 0)
        self.assertTrue(self.ran.exists())

    def test_long_run_is_killed_at_the_bound(self):
        child = self.root / "child.pid"
        self.write_checks(f"sleep 60 &\necho $! > '{child}'\nwait")
        code, stderr, seconds = self.hook()
        self.assertEqual(code, 0)
        self.assertEqual(stderr, "")
        self.assertGreaterEqual(seconds, LIMIT_S - 1)
        self.assertLess(seconds, LIMIT_S + 5)
        self.assertFalse((self.job / ".checks-pass.json").exists())
        self.assertIn(f"stopped at the {LIMIT_S}s bound", self.outcome())
        pid = int(child.read_text())
        for _ in range(30):  # killed; give launchd or init a moment to reap it
            if not gate._alive(pid):
                break
            time.sleep(0.1)
        self.assertFalse(gate._alive(pid), "checks.sh's child outlived the hook")

    def test_long_run_leaves_an_earlier_pass_record(self):
        record = self.job / ".checks-pass.json"
        record.write_text('{"commit": "earlier"}\n')
        self.write_checks("sleep 60")
        code, _, _ = self.hook()
        self.assertEqual(code, 0)
        self.assertEqual(record.read_text(), '{"commit": "earlier"}\n')

    def test_slot_run_in_flight_refuses_the_stop(self):
        (self.job / "slot-run.json").write_text(json.dumps(
            {"pid": self.live_pid(), "status": "running", "command": "x", "started": "then"}))
        code, stderr, _ = self.hook()
        self.assertEqual(code, 2)
        self.assertIn(f"gate --slot-wait {JOB}", stderr)
        self.assert_nothing_ran()
        self.assertEqual(self.outcome(), "refused: slot run in flight")

    def test_check_holder_refuses_the_stop(self):
        self.hold(self.job / ".checks.lock")
        (self.job / ".checks-holder.json").write_text(json.dumps(
            {"by": "check", "pid": self.live_pid(), "since": "then"}))
        code, stderr, _ = self.hook()
        self.assertEqual(code, 2)
        self.assertIn(f"gate --check {JOB}", stderr)
        self.assert_nothing_ran()
        self.assertEqual(self.outcome(), "refused: check run in flight")

    def test_waiting_check_run_refuses_the_stop(self):
        (self.job / "check-run.json").write_text(json.dumps(
            {"pid": self.live_pid(), "status": "waiting", "started": "then"}))
        code, stderr, _ = self.hook()
        self.assertEqual(code, 2)
        self.assertIn(f"gate --check {JOB}", stderr)
        self.assert_nothing_ran()
        self.assertEqual(self.outcome(), "refused: check run in flight")

    def test_gate_holder_lets_the_builder_stop(self):
        self.hold(self.job / ".checks.lock")
        (self.job / ".checks-holder.json").write_text(json.dumps(
            {"by": "gate", "pid": self.live_pid(), "since": "then"}))
        code, stderr, seconds = self.hook()
        self.assertEqual(code, 0)
        self.assertEqual(stderr, "")
        self.assertLess(seconds, QUEUE_S)
        self.assert_nothing_ran()
        self.assertEqual(self.outcome(), "skipped: the gate holds the job")

    def test_passing_run_records_the_pass(self):
        code, stderr, _ = self.hook()
        self.assertEqual(code, 0)
        self.assertEqual(stderr, "")
        self.assertTrue(self.ran.exists())
        record = json.loads((self.job / ".checks-pass.json").read_text())
        self.assertEqual(record["commit"], self.head)
        self.assertFalse((self.job / ".checks-holder.json").exists())
        self.assertEqual(self.outcome(), "passed")

    def test_failing_run_asks_for_a_fix(self):
        (self.job / ".checks-pass.json").write_text('{"commit": "earlier"}\n')
        self.write_checks("echo boom\nexit 3")
        code, stderr, _ = self.hook()
        self.assertEqual(code, 2)
        self.assertIn("Fix it, or write STATUS: BLOCKED in build.md if you can't.", stderr)
        self.assertIn("boom", stderr)
        self.assertFalse((self.job / ".checks-pass.json").exists())
        self.assertEqual(self.outcome(), "failed (exit 3)")

    def test_second_stop_runs_nothing(self):
        code, stderr, _ = self.hook(stop_hook_active=True)
        self.assertEqual(code, 0)
        self.assertEqual(stderr, "")
        self.assert_nothing_ran()
        self.assertEqual(self.outcome(), "skipped: second stop")


if __name__ == "__main__":
    unittest.main()
