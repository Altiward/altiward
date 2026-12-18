"""factory/bin/gate --check hands a long run over to a detached child and picks it up again."""

import fcntl
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
JOB = "125-test-check"
SHORT_S = 1  # a call that hands its run over
LONG_S = 20  # a call that waits for the result


def git(cwd, *args):
    return subprocess.run(["git", "-c", "core.hooksPath=/dev/null", *args], cwd=cwd, check=True,
                          capture_output=True, text=True).stdout


def alive(pid):
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


def lock_free(path):
    """Whether the lock file can be taken now; it is released again at once."""
    with open(path, "w") as f:
        try:
            fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return False
    return True


class CheckTest(unittest.TestCase):
    """A temporary copy of the gate with its own config.json, fake checks.sh and
    job folder, so the detached child it starts sees the same folder and never
    the real factory/jobs or slot lock. The worktree is a small git repository."""

    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name).resolve()
        self.factory = self.root / "factory"
        (self.factory / "bin").mkdir(parents=True)
        self.gate = self.factory / "bin" / "gate"
        shutil.copy(ROOT / "factory/bin/gate", self.gate)
        self.write_config(60)
        self.job = self.factory / "jobs" / JOB
        self.job.mkdir(parents=True)
        (self.job / "round-1").mkdir()
        self.job_lock = self.job / ".checks.lock"
        self.slot_lock = self.factory / "jobs" / ".checks" / "slot-0.lock"
        self.worktree = self.root / "worktree"
        self.worktree.mkdir()
        git(self.worktree, "init", "-q")
        (self.worktree / "README").write_text("hello\n")
        git(self.worktree, "add", "README")
        self.commit("first")
        self.head = git(self.worktree, "rev-parse", "HEAD").strip()
        git(self.worktree, "update-ref", "refs/remotes/origin/main", self.head)
        (self.job / "job.json").write_text(json.dumps(
            {"id": JOB, "worktree": str(self.worktree), "round": 1}))
        self.ran = self.root / "ran"
        self.pids = self.root / "pids"
        self.write_checks("exit 0")
        self.addCleanup(self.stop_everything)

    def commit(self, message):
        git(self.worktree, "-c", "user.name=t", "-c", "user.email=t@example.com",
            "commit", "-q", "--allow-empty", "-m", message)

    def write_config(self, checks_timeout_s, slots=1):
        (self.factory / "config.json").write_text(json.dumps({
            "base_branch": "main", "protected_paths": ["factory/checks.sh"],
            "checks_concurrency": slots, "checks_timeout_s": checks_timeout_s}))

    def write_checks(self, body):
        """The fake checks.sh: records that it ran and its pid, then runs `body`."""
        (self.factory / "checks.sh").write_text(
            f"echo ran >> '{self.ran}'\necho $$ >> '{self.pids}'\n{body}\n")

    def recorded_pids(self):
        return [int(p) for p in self.pids.read_text().split()] if self.pids.exists() else []

    def runs(self):
        return len(self.ran.read_text().splitlines()) if self.ran.exists() else 0

    def state(self):
        return json.loads((self.job / "check-run.json").read_text())

    def stop_everything(self):
        """Kill whatever a test left: the fake checks.sh, its children and the child."""
        pids = self.recorded_pids()
        try:
            pids.append(self.state()["pid"])
        except (OSError, ValueError, KeyError):
            pass
        for pid in pids:
            for kill in (os.killpg, os.kill):
                try:
                    kill(pid, signal.SIGKILL)
                except (ProcessLookupError, PermissionError):
                    pass
        for pid in pids:
            self.wait_for(lambda: not alive(pid), f"pid {pid} to end")

    def wait_for(self, predicate, what, timeout=10):
        deadline = time.monotonic() + timeout
        while not predicate():
            if time.monotonic() >= deadline:
                self.fail(f"timed out waiting for {what}")
            time.sleep(0.05)

    def env(self, wait_s):
        return {**os.environ, "FACTORY_CHECK_WAIT_S": str(wait_s)}

    def check(self, wait_s=LONG_S):
        """Run `gate --check` from the copy; return (exit code, stdout and stderr, seconds)."""
        start = time.monotonic()
        res = subprocess.run([sys.executable, str(self.gate), "--check", JOB], env=self.env(wait_s),
                             capture_output=True, text=True, timeout=wait_s + 30)
        return res.returncode, res.stdout + res.stderr, time.monotonic() - start

    def gate_command(self, *args, wait_s=LONG_S):
        return subprocess.run([sys.executable, str(self.gate), *args], env=self.env(wait_s),
                              capture_output=True, text=True, timeout=wait_s + 30)

    def wait_until_running(self, processes=1):
        """Until the run has both locks and the fake has recorded its pids."""
        self.wait_for(lambda: (self.job / "check-run.json").exists()
                      and self.state()["status"] == "running"
                      and len(self.recorded_pids()) >= processes, "the run to start")

    def assert_locks_held(self):
        self.assertFalse(lock_free(self.job_lock), "the job's lock is free")
        self.assertFalse(lock_free(self.slot_lock), "the checks slot is free")

    def assert_all_released(self):
        """After a collected run: nothing it started is alive and nothing is held."""
        for pid in self.recorded_pids():
            self.wait_for(lambda: not alive(pid), f"pid {pid} to end", timeout=3)
        self.wait_for(lambda: lock_free(self.job_lock), "the job's lock", timeout=3)
        self.wait_for(lambda: lock_free(self.slot_lock), "the checks slot", timeout=3)
        self.assertFalse((self.job / ".checks-holder.json").exists())
        self.assertTrue(self.state()["collected"])

    def set_up_queue(self):
        """Pause a worker at its first unsuccessful slot attempt in the disposable gate."""
        (self.gate.parent / "barrier.py").write_text("""
import os, sys, time
from pathlib import Path
sleep = time.sleep
def barrier(seconds):
    if sys._getframe(1).f_code.co_name == '_slot' and 'BARRIER' in os.environ:
        path = Path(os.environ['BARRIER'])
        path.touch()
        until = time.monotonic() + 15
        while not path.with_suffix('.go').exists():
            if time.monotonic() >= until:
                raise RuntimeError(f'timed out at {path}')
            sleep(0.02)
        return sleep(0.02)
    sleep(seconds)
time.sleep = barrier
""")
        self.gate.write_text(self.gate.read_text().replace(
            'if __name__ == "__main__":', 'import barrier\nif __name__ == "__main__":'))
        self.order = self.root / "order"
        self.body = (f"mkdir '{self.root}/busy' || exit 17\n"
                     f'echo "$1" >> \'{self.order}\'\nsleep 0.12\n'
                     f"rmdir '{self.root}/busy'")
        self.write_checks('set -- "${PWD##*/}"\n' + self.body)
        self.slot_lock.parent.mkdir()
        for name in ("second", "late"):
            tree = self.root / name
            shutil.copytree(self.worktree, tree)
            job = self.factory / "jobs" / name
            (job / "round-1").mkdir(parents=True)
            (job / "job.json").write_text(json.dumps(
                {"id": name, "worktree": str(tree), "round": 1}))

    def worker(self, label, *args, stdin=None, **env):
        log = (self.factory / "jobs" / args[1] / "check-run.log" if args[0] == "--check-child"
               else self.root / f"{label}.log")
        with log.open("w") as output:
            proc = subprocess.Popen([sys.executable, str(self.gate), *args],
                                    env={**self.env(LONG_S), **env, "BARRIER": str(self.root / label)},
                                    stdin=stdin, stdout=output, stderr=subprocess.STDOUT)
        def reap():
            if proc.poll() is None:
                proc.kill()
            proc.wait(timeout=3)
        self.addCleanup(reap)
        return proc

    def waiting(self, label):
        self.wait_for((self.root / label).exists, f"{label} to attempt admission")

    def wake(self, label):
        (self.root / f"{label}.go").touch()

    def entries(self):
        return self.order.read_text().splitlines() if self.order.exists() else []

    def fifo(self, merge_first):
        self.set_up_queue()
        first, second = (([JOB, "--merge"], ["--check-child", "second"]) if merge_first
                         else (["--check-child", JOB], ["second", "--merge"]))
        with self.slot_lock.open("w") as holder:
            fcntl.flock(holder, fcntl.LOCK_EX)
            earlier = self.worker("first-wait", *first)
            self.waiting("first-wait")
            middle = self.worker("middle-wait", *second)
            self.waiting("middle-wait")
        later = self.worker("late-wait", "--slot-child", "late", "set -- late\n" + self.body)
        # The old gate enters immediately. FIFO makes this worker wait even with a free slot.
        self.wait_for(lambda: (self.root / "late-wait").exists() or self.entries(),
                      "late worker to attempt the free slot")
        self.wake("late-wait")
        self.wake("middle-wait")
        self.wake("first-wait")
        for proc in (earlier, middle, later):
            self.assertEqual(proc.wait(timeout=10), 0)
        self.assertEqual(self.entries(), ["worktree", "second", "late"])

    def test_builder_before_merge_with_late_contender(self):
        self.fifo(merge_first=False)

    def test_merge_before_builder_with_late_contender(self):
        self.fifo(merge_first=True)

    def test_same_job_registers_again_only_after_releasing_its_job_lock(self):
        self.set_up_queue()
        with self.slot_lock.open("w") as holder:
            fcntl.flock(holder, fcntl.LOCK_EX)
            first = self.worker("first-wait", "--check-child", JOB)
            self.waiting("first-wait")
            same = self.worker("same-wait", "--slot-child", JOB, "set -- same\n" + self.body)
            self.wait_for((self.job / "slot-run.json").exists, "same-job worker to start")
            independent = self.worker("other-wait", "second", "--merge")
            self.waiting("other-wait")
        self.wake("first-wait")
        self.assertEqual(first.wait(timeout=10), 0)
        self.wait_for(lambda: (self.root / "same-wait").exists() or "same" in self.entries(),
                      "second same-job worker to attempt the free slot")
        self.wake("same-wait")
        self.wake("other-wait")
        for proc in (independent, same):
            self.assertEqual(proc.wait(timeout=10), 0)
        self.assertEqual(self.entries(), ["worktree", "second", "same"])

    def test_dead_front_waiter_releases_its_place(self):
        self.set_up_queue()
        with self.slot_lock.open("w") as holder:
            fcntl.flock(holder, fcntl.LOCK_EX)
            front = self.worker("front", JOB, "--merge")
            self.waiting("front")
            next_worker = self.worker("next", "second", "--merge")
            self.waiting("next")
            front.kill()
            front.wait(timeout=3)
        self.wake("next")
        self.assertEqual(next_worker.wait(timeout=10), 0)
        self.assertEqual(self.gate_command("late", "--merge").returncode, 0)
        self.assertEqual(self.entries(), ["second", "late"])

    def test_waiting_detached_worker_keeps_its_place_after_caller_dies(self):
        self.set_up_queue()
        with self.slot_lock.open("w") as holder:
            fcntl.flock(holder, fcntl.LOCK_EX)
            caller = self.worker("front", "--check", JOB)
            self.waiting("front")
            second = self.worker("other", "second", "--merge")
            self.waiting("other")
            caller.kill()
            caller.wait(timeout=3)
        self.wake("other")
        self.wake("front")
        result = self.gate_command("--check-wait", JOB)
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertEqual(second.wait(timeout=10), 0)
        self.assertEqual(self.entries(), ["worktree", "second"])

    def test_expired_front_hook_allows_waiting_merge_to_proceed(self):
        self.set_up_queue()
        transcript = self.root / "transcript"
        transcript.write_text(json.dumps({"message": {"content": f"Job: {JOB}."}}))
        event = self.root / "event"
        event.write_text(json.dumps({"agent_transcript_path": str(transcript)}))
        with self.slot_lock.open("w") as holder, event.open() as hook_input:
            fcntl.flock(holder, fcntl.LOCK_EX)
            hook = self.worker("front", "--hook", stdin=hook_input, FACTORY_HOOK_QUEUE_S="1")
            self.waiting("front")
            other = self.worker("other", "second", "--merge")
            self.waiting("other")
            time.sleep(1.1)
        self.wake("other")
        self.wait_for(lambda: other.poll() is not None,
                      "independent merge to finish before the expired hook wakes", timeout=5)
        self.assertEqual(other.returncode, 0)
        self.assertIsNone(hook.poll())
        self.assertEqual(self.entries(), ["second"])
        self.wake("front")
        self.assertEqual(hook.wait(timeout=5), 0)
        self.assertIn("gave up: no checks slot", (self.job / "hook-runs.log").read_text())
        self.assertEqual(self.gate_command("late", "--merge").returncode, 0)
        self.assertEqual(self.entries(), ["second", "late"])

    def test_killed_merge_supervisor_keeps_both_locks_until_its_command_exits(self):
        self.set_up_queue()
        release = self.root / "finish-check"
        self.write_checks(f"while ! test -f '{release}'; do sleep 0.05; done")
        supervisor = self.worker("front", JOB, "--merge")
        self.wait_for(lambda: self.runs() == 1, "merge command to enter")
        supervisor.kill()
        supervisor.wait(timeout=3)
        try:
            self.assert_locks_held()
            other = self.worker("other", "second", "--merge")
            self.waiting("other")
            self.assertEqual(self.runs(), 1)
        finally:
            release.touch()
        self.wake("other")
        self.assertEqual(other.wait(timeout=10), 0)
        self.assertEqual(self.runs(), 2)
        self.assertTrue(lock_free(self.job_lock))
        self.assertTrue(lock_free(self.slot_lock))

    def test_wait_and_execution_are_reported_separately(self):
        self.set_up_queue()
        for label, args, read in [
            ("check", ["--check-child", JOB], ["--check-wait", JOB]),
            ("slot", ["--slot-child", JOB, "sleep 0.12"], ["--slot-wait", JOB]),
            ("merge", [JOB, "--merge"], None),
        ]:
            with self.subTest(label=label):
                with self.slot_lock.open("w") as holder:
                    fcntl.flock(holder, fcntl.LOCK_EX)
                    proc = self.worker(label, *args)
                    self.waiting(label)
                    time.sleep(1.1)
                self.wake(label)
                self.assertEqual(proc.wait(timeout=10), 0)
                result = (self.gate_command(*read).stdout if read
                          else (self.job / "round-1/merge-checks.md").read_text())
                timing = re.search(r"in ([\d.]+)s[^\n]*queued ([\d.]+)s", result)
                self.assertIsNotNone(timing, result)
                self.assertGreaterEqual(float(timing[2]), 1)
                self.assertGreaterEqual(float(timing[1]), 0.1)
                self.assertLess(float(timing[1]), 1)

    def test_pre_fifo_handoff_still_reports_original_exit(self):
        (self.job / "check-run.json").write_text(json.dumps({
            "status": "done", "exit": 6, "seconds": 3, "started": "then", "ended": "later",
            "running_since": "then", "commit": self.head, "handoff": True, "round": 1}))
        (self.job / "slot-run.json").write_text(json.dumps({
            "status": "done", "exit": 7, "command": "old", "started": "then", "ended": "later",
            "handoff": True, "round": 1}))
        for flag, code in [("--check-wait", 6), ("--slot-wait", 7)]:
            result = self.gate_command(flag, JOB)
            self.assertEqual(result.returncode, code, result.stderr)
            self.assertNotIn("queued", result.stdout)

    def test_long_run_is_handed_over_at_the_bound(self):
        self.write_checks(f"sleep 30 &\necho $! >> '{self.pids}'\nwait")
        code, out, seconds = self.check(wait_s=SHORT_S)
        self.assertEqual(code, 75, out)
        self.assertLess(seconds, SHORT_S + 5)
        self.assertIn("carries on without you", out)
        self.assertNotIn("stopped", out.lower())
        self.assertNotIn("killed", out.lower())
        self.wait_until_running(processes=2)
        for pid in self.recorded_pids():
            self.assertTrue(alive(pid), f"checks.sh process {pid} ended")
        self.assert_locks_held()
        holder = json.loads((self.job / ".checks-holder.json").read_text())
        self.assertEqual(holder["by"], "check")
        self.assertTrue(alive(holder["pid"]))
        self.assertEqual(holder["pid"], self.state()["pid"])

    def test_second_call_waits_for_the_run_in_flight(self):
        self.write_checks("sleep 3\necho the-only-run\nexit 5")
        code, out, _ = self.check(wait_s=SHORT_S)
        self.assertEqual(code, 75, out)
        code, out, _ = self.check()
        self.assertEqual(code, 5, out)
        self.assertIn("the-only-run", out)
        self.assertIn("check: checks.sh exit 5 in ", out)
        self.assertEqual(self.runs(), 1)
        self.assert_all_released()

    def test_passing_run_returns_exit_0_and_its_output(self):
        self.write_checks("echo all good\nexit 0")
        code, out, _ = self.check()
        self.assertEqual(code, 0, out)
        self.assertIn("all good", out)
        self.assertIn("check: checks.sh exit 0 in ", out)
        self.assertIn(f"commit {self.head[:7]})", out)
        self.assertNotIn("before this call started", out)
        self.assertEqual(self.runs(), 1)
        self.assert_all_released()

    def test_failing_run_returns_its_exit_code_and_output(self):
        self.write_checks("echo boom\nexit 3")
        code, out, _ = self.check()
        self.assertEqual(code, 3, out)
        self.assertIn("boom", out)
        self.assertIn("check: checks.sh exit 3 in ", out)
        self.assertEqual(self.runs(), 1)
        self.assert_all_released()

    def test_review_reuses_a_clean_builder_pass_but_merge_runs_fresh(self):
        self.write_checks("echo builder-evidence\ngit rev-parse HEAD")
        self.assertEqual(self.check()[0], 0)
        # Reuse must work even when another job holds the machine-wide slot.
        with self.slot_lock.open("w") as slot:
            fcntl.flock(slot, fcntl.LOCK_EX)
            review = self.gate_command(JOB)
        self.assertEqual(review.returncode, 0, review.stderr)
        self.assertIn("builder's check run", review.stdout)
        self.assertEqual(self.runs(), 1)
        self.assertIn("builder-evidence", (self.job / "round-1/checks.log").read_text())
        self.assertEqual(self.gate_command(JOB, "--merge").returncode, 0)
        self.assertEqual(self.runs(), 2)
        self.commit("synced candidate")
        candidate = git(self.worktree, "rev-parse", "HEAD").strip()
        self.assertEqual(self.gate_command(JOB, "--merge").returncode, 0)
        self.assertEqual(self.runs(), 3)
        self.assertIn(f"COMMIT: {candidate}\n", (self.job / "round-1/merge-checks.md").read_text())
        self.assertIn(candidate, (self.job / "round-1/merge-checks.log").read_text().splitlines())

    def test_review_does_not_reuse_when_head_or_checks_change(self):
        self.assertEqual(self.check()[0], 0)
        self.commit("new head")
        self.assertEqual(self.gate_command(JOB).returncode, 0)
        self.assertEqual(self.runs(), 2)
        self.assertEqual(self.check()[0], 0)
        self.write_checks("echo changed-suite")
        self.assertEqual(self.gate_command(JOB).returncode, 0)
        self.assertEqual(self.runs(), 4)

    def test_pass_cannot_be_reused_from_a_dirty_start_or_after_a_failed_retry(self):
        (self.worktree / "untracked").touch()
        self.assertEqual(self.check()[0], 0)
        (self.worktree / "untracked").unlink()
        self.assertEqual(self.gate_command(JOB).returncode, 0)
        self.assertEqual(self.runs(), 2)
        flag = self.root / "force-failure"
        self.write_checks(f"test ! -e '{flag}'")
        self.assertEqual(self.check()[0], 0)
        flag.touch()
        self.assertEqual(self.check()[0], 1)
        self.assertEqual(self.gate_command(JOB).returncode, 1)
        self.assertEqual(self.runs(), 5)

    def test_detached_handoff_is_repeatable_without_starting_a_new_run(self):
        missing = self.gate_command("--check-wait", JOB)
        self.assertEqual(missing.returncode, 2, missing.stderr)
        self.assertEqual(self.runs(), 0)
        self.write_checks("sleep 2\necho detached-evidence\nexit 6")
        for _ in range(2):
            start = self.gate_command("--check-start", JOB)
            self.assertEqual(start.returncode, 0, start.stderr)
        self.assertTrue(self.state()["handoff"])
        self.assertEqual(self.state()["round"], 1)
        waiting = self.gate_command("--check-wait", JOB, wait_s=0)
        self.assertEqual(waiting.returncode, 75, waiting.stdout)
        for _ in range(2):
            result = self.gate_command("--check-wait", JOB)
            self.assertEqual(result.returncode, 6, result.stderr)
            self.assertIn("detached-evidence", result.stdout)
        self.assertEqual(self.runs(), 1)

    def test_slot_can_be_started_and_waited_for_by_separate_callers(self):
        start = self.gate_command("--slot-start", JOB, "echo slot-evidence; exit 6")
        self.assertEqual(start.returncode, 0, start.stderr)
        result = self.gate_command("--slot-wait", JOB)
        self.assertEqual(result.returncode, 6, result.stderr)
        self.assertIn("slot-evidence", result.stdout)
        state = json.loads((self.job / "slot-run.json").read_text())
        self.assertTrue(state["handoff"])
        self.assertEqual(state["round"], 1)

    def test_a_second_machine_slot_cannot_run_two_checks_in_one_worktree(self):
        self.write_config(60, slots=2)
        with self.job_lock.open("w") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            self.assertEqual(self.gate_command("--slot-start", JOB, "true").returncode, 0)
            state = json.loads((self.job / "slot-run.json").read_text())
            self.assertEqual(state["status"], "waiting")
        self.assertEqual(self.gate_command("--slot-wait", JOB).returncode, 0)

    def test_result_that_ended_between_calls_is_reported_once(self):
        self.write_checks("sleep 2\necho first-run")
        code, out, _ = self.check(wait_s=SHORT_S)
        self.assertEqual(code, 75, out)
        self.wait_for(lambda: self.state()["status"] == "done", "the run to end")
        state = self.state()
        self.commit("second")
        code, out, _ = self.check()
        self.assertEqual(code, 0, out)
        self.assertIn("first-run", out)
        self.assertIn(f"(started {state['running_since']}, commit {self.head[:7]})", out)
        self.assertIn(f"this run ended at {state['ended']}, before this call started", out)
        self.assertIn("running the same command again starts a fresh run", out)
        self.assertIn("HEAD is now", out)
        self.assertEqual(self.runs(), 1)
        self.assert_all_released()
        self.write_checks("echo second-run")
        code, out, _ = self.check()
        self.assertEqual(code, 0, out)
        self.assertIn("second-run", out)
        self.assertNotIn("first-run", out)
        self.assertNotIn("before this call started", out)
        self.assertEqual(self.runs(), 2)

    def test_killing_the_callers_group_leaves_the_run_going(self):
        self.write_checks("sleep 3\necho survived\nexit 4")
        caller = subprocess.Popen([sys.executable, str(self.gate), "--check", JOB],
                                  env=self.env(LONG_S), stdout=subprocess.DEVNULL,
                                  stderr=subprocess.DEVNULL, start_new_session=True)
        self.addCleanup(caller.wait)
        self.wait_until_running()
        os.killpg(caller.pid, signal.SIGKILL)
        caller.wait()
        self.assertTrue(alive(self.recorded_pids()[0]), "checks.sh ended with its caller")
        self.assert_locks_held()
        code, out, _ = self.check()
        self.assertEqual(code, 4, out)
        self.assertIn("survived", out)
        self.assertEqual(self.runs(), 1)
        self.assert_all_released()

    def test_killed_child_keeps_the_locks_until_checks_sh_exits(self):
        self.write_checks("sleep 3")
        code, out, _ = self.check(wait_s=SHORT_S)
        self.assertEqual(code, 75, out)
        self.wait_until_running()
        child = self.state()["pid"]
        os.kill(child, signal.SIGKILL)
        self.wait_for(lambda: not alive(child), "the child to end")
        checks_sh = self.recorded_pids()[0]
        self.assertTrue(alive(checks_sh))
        for path in (self.job_lock, self.slot_lock):
            with open(path, "w") as f, self.assertRaises(BlockingIOError):
                fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
        self.wait_for(lambda: not alive(checks_sh), "checks.sh to end")
        for path in (self.job_lock, self.slot_lock):
            self.wait_for(lambda: lock_free(path), f"{path.name} to be free", timeout=3)
            with open(path, "w") as f:
                fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
        code, out, _ = self.check()
        self.assertEqual(code, 1, out)
        self.assertIn("without recording an exit code", out)
        self.assertEqual(self.runs(), 1)

    def test_child_killed_while_its_caller_waits_is_reported(self):
        self.write_checks("sleep 30")
        start = time.monotonic()
        caller = subprocess.Popen([sys.executable, str(self.gate), "--check", JOB],
                                  env=self.env(LONG_S), stdout=subprocess.PIPE,
                                  stderr=subprocess.STDOUT, text=True)
        self.addCleanup(caller.wait)
        self.wait_until_running()
        os.kill(self.state()["pid"], signal.SIGKILL)
        out, _ = caller.communicate(timeout=LONG_S + 30)
        self.assertEqual(caller.returncode, 1, out)
        self.assertIn("without recording an exit code", out)
        self.assertLess(time.monotonic() - start, LONG_S / 2)

    def test_run_past_checks_timeout_is_killed_as_exit_124(self):
        self.write_config(2)
        self.write_checks(f"sleep 30 &\necho $! >> '{self.pids}'\nwait")
        code, out, _ = self.check()
        self.assertEqual(code, 124, out)
        self.assertIn("checks.sh was still running after 2s", out)
        self.assert_all_released()

    def test_nothing_outlives_a_collected_run(self):
        # checks.sh exits at once, leaving a background child holding the locks it inherited.
        self.write_checks(f"sleep 30 &\necho $! >> '{self.pids}'\necho done")
        code, out, _ = self.check()
        self.assertEqual(code, 0, out)
        self.assertEqual(len(self.recorded_pids()), 2)
        self.assert_all_released()

    def test_stop_hook_refuses_a_stop_during_a_handed_over_run(self):
        self.write_checks("sleep 30")
        code, out, _ = self.check(wait_s=SHORT_S)
        self.assertEqual(code, 75, out)
        transcript = self.root / "transcript.jsonl"
        transcript.write_text(json.dumps(
            {"message": {"content": f"Job: {JOB}. Job folder: {self.job}/."}}) + "\n")
        res = subprocess.run([sys.executable, str(self.gate), "--hook"], env=self.env(LONG_S),
                             input=json.dumps({"agent_transcript_path": str(transcript)}),
                             capture_output=True, text=True, timeout=30)
        self.assertEqual(res.returncode, 2, res.stderr)
        self.assertIn(f"gate --check {JOB}", res.stderr)
        line = (self.job / "hook-runs.log").read_text().splitlines()[-1]
        self.assertTrue(line.endswith(" refused: check run in flight"), line)
        self.assertEqual(self.runs(), 1)


if __name__ == "__main__":
    unittest.main()
