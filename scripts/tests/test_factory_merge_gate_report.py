"""Factory merge-gate report: record parsing, the snapshot and the offline report."""

import json
import os
import sys
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import factory_merge_gate_report as gate_report

REPO = "repos/Altiward/altiward"


def at(clock):
    """A Unix time for HH:MM:SS on 24 November 2026, UTC."""
    hours, minutes, seconds = (int(part) for part in clock.split(":"))
    return datetime(2026, 11, 24, hours, minutes, seconds, tzinfo=timezone.utc).timestamp()


def iso(clock):
    return f"2026-11-24T{clock}Z"


def gate_text(commit, summary):
    return f"GATE: PASS\nCOMMIT: {commit}\n\n## Summary\n- {summary}\n- Protected paths: none changed\n"


def ci_run(run_id, head, created, updated, conclusion="success"):
    return {
        "id": run_id,
        "event": "pull_request",
        "head_sha": head,
        "created_at": iso(created),
        "run_started_at": iso(created),
        "updated_at": iso(updated),
        "status": "completed",
        "conclusion": conclusion,
        "run_attempt": 1,
        "html_url": f"https://github.com/Altiward/altiward/actions/runs/{run_id}",
        "path": ".github/workflows/ci.yml",
    }


class Fixture:
    """Three jobs merged in order X, Y, Z, with their GitHub records."""

    def __init__(self, root):
        self.root = Path(root)
        self.github = {}

    def job(self, job_id, pr, round_, files, merged_at, head, runs, ready, **extra):
        folder = self.root / job_id
        folder.mkdir(parents=True)
        branch = f"factory/{job_id}"
        record = {
            "id": job_id,
            "issue": pr - 1,
            "pr": pr,
            "branch": branch,
            "worktree": f"/Users/someone/worktrees/{job_id}",
            "stage": "merged",
            "round": round_,
            "started": "2026-11-24T08:00:00Z",
            "ended": iso(merged_at),
            "merge_commit": f"m{pr}",
            **extra,
        }
        (folder / "job.json").write_text(json.dumps(record))
        for path, (text, clock) in files.items():
            target = folder / path
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(text)
            os.utime(target, (at(clock), at(clock)))
        self.github[f"{REPO}/pulls/{pr}"] = [
            {"head": {"sha": head}, "merged_at": iso(merged_at), "merge_commit_sha": f"m{pr}"}
        ]
        self.github[f"{REPO}/issues/{pr}/timeline?per_page=100"] = [
            [{"event": "committed", "sha": head}]
            + [{"event": "ready_for_review", "created_at": iso(clock)} for clock in ready]
            + [{"event": "merged", "created_at": iso(merged_at)}]
        ]
        self.github[
            f"{REPO}/actions/workflows/ci.yml/runs?branch={branch}&per_page=100"
        ] = [{"total_count": len(runs), "workflow_runs": runs}]

    def build(self):
        # X: CI passes on x1, the base moves, a fresh sync gives x2. Its merge-checks
        # record predates `queued`, and its first post-sync gate failed and was rerun.
        self.job(
            "001-x", 101, 1,
            {
                "decision.md": ("APPROVE\n", "10:00:00"),
                "round-1/checks.md": (
                    gate_text("x0", "checks.sh passed in 300s (the builder's check run at "
                              "2026-11-24T09:50:00Z, same commit and checks.sh)"),
                    "09:51:00",
                ),
                "round-1/merge-checks-0-first.md": (
                    gate_text("x1", "checks.sh failed with exit 1 in 200s"), "10:03:20"
                ),
                "round-1/merge-checks.md": (gate_text("x2", "checks.sh passed in 40s"), "10:20:50"),
                "round-1/merge-rerun-gate-0.md": ("- At: 2026-11-24T10:03:21Z (UTC)\n", "10:03:21"),
                "check-run.json": (
                    json.dumps({
                        "status": "done", "started": iso("09:40:00"), "running_since": iso("09:45:00"),
                        "ended": iso("09:50:00"), "seconds": 300, "wait_seconds": 300, "round": 1,
                        "exit": 0, "pid": 1, "commit": "x0",
                    }),
                    "09:50:00",
                ),
                "slot-run.json": (
                    json.dumps({
                        "status": "done", "command": "cd /Users/someone/x && run", "started": iso("10:16:00"),
                        "running_since": iso("10:16:00"), "ended": iso("10:18:00"), "seconds": 120,
                        "wait_seconds": 0.0, "round": 1, "exit": 0,
                    }),
                    "10:18:00",
                ),
            },
            merged_at="10:31:00",
            head="x2",
            runs=[
                ci_run(11, "x1", "10:10:00", "10:20:00"),
                ci_run(12, "x2", "10:21:00", "10:30:00"),
                ci_run(10, "x1", "10:09:00", "10:09:02", conclusion="skipped"),
            ],
            ready=["10:09:58"],
        )
        # Y: approved during X's run on x1, which X later replaced.
        self.job(
            "002-y", 102, 2,
            {
                "decision.md": ("APPROVE\n", "10:15:00"),
                "round-1/merge-checks.md": (
                    gate_text("y0", "checks.sh passed in 410s, queued 0.02s"), "09:00:00"
                ),
                "round-2/merge-checks.md": (
                    gate_text("y1", "checks.sh passed in 400s, queued 20.00s"), "10:39:00"
                ),
            },
            merged_at="10:51:00",
            head="y1",
            runs=[ci_run(21, "y1", "10:40:00", "10:50:00")],
            ready=["10:39:58"],
        )
        # Z: approved during Y's run on y1, its final head.
        self.job(
            "003-z", 103, 1,
            {
                "approval-1.md": ("# Approval 1\n", "10:45:00"),
                "decision.md": ("ESCALATE\n", "10:44:00"),
                "round-1/merge-checks.md": (
                    gate_text("z1", "checks.sh passed in 450s, queued 0.01s"), "11:00:00"
                ),
            },
            merged_at="11:10:00",
            head="z1",
            runs=[ci_run(31, "z1", "11:00:10", "11:09:00")],
            ready=["11:00:08"],
        )
        return self

    def write_events(self, job_id, lines):
        text = "".join(line if isinstance(line, str) else json.dumps(line) + "\n" for line in lines)
        (self.root / job_id / "events.jsonl").write_text(text)

    def write_slots(self, lines):
        (self.root / ".checks").mkdir(exist_ok=True)
        text = "".join(line if isinstance(line, str) else json.dumps(line) + "\n" for line in lines)
        (self.root / ".checks" / "slots.jsonl").write_text(text)

    def collect(self):
        return gate_report.collect(self.root, ["2026-11-24"], self.github.__getitem__)


def event(clock, name, **fields):
    return {"at": iso(clock), "event": name, "job": "002-y", "round": 2, "attempt": 1, **fields}


def y_events():
    """Y's final merge attempt: two post-sync gates, each followed by a PR ready and a CI end."""
    return [
        event("10:16:00", "approved", source="decision", decision_at=iso("10:15:00")),
        event("10:30:00", "merge-started", command="job merge /Users/someone/x"),
        event("10:30:30", "synced", base_sha="b1", head_sha="y0"),
        event("10:31:00", "merge-gate-started", commit="y0"),
        event("10:38:50", "merge-gate-finished", commit="y0", verdict="PASS", exit=0,
              seconds=400, queued_seconds=20),
        event("10:39:58", "pr-ready", head_sha="y0", already_ready=False),
        event("10:45:00", "ci-ended", head_sha="y0", outcome="base-moved", run_id=1,
              conclusion="cancelled"),
        event("10:45:30", "resync", file="/Users/someone/resync-1.md", reason="moved /Users/x"),
        event("10:46:00", "merge-gate-started", commit="y1"),
        event("10:46:30", "merge-gate-finished", commit="y1", verdict="PASS", exit=0,
              seconds=30.5, queued_seconds=0),
        event("10:47:00", "pr-ready", head_sha="y1", already_ready=True),
        event("10:50:00", "ci-ended", head_sha="y1", outcome="passed", run_id=2, conclusion="success"),
        event("10:51:00", "merged", merge_commit="m102"),
    ]


SLOT = {"job": "002-y", "kind": "check", "slot": 1}


def slot_lines():
    return [
        {"at": iso("10:20:00"), "event": "acquired", **SLOT, "pid": 5},
        {"at": iso("10:20:30"), "event": "released", **SLOT, "pid": 5},
        {"at": iso("10:46:00"), "event": "acquired", **SLOT, "pid": 6, "queued_seconds": 1},
        {"at": iso("10:48:00"), "event": "acquired", **SLOT, "pid": 7},
        {"at": iso("10:49:00"), "event": "released", **SLOT, "pid": 7},
        {"at": iso("10:55:00"), "event": "acquired", **SLOT, "pid": 8},
        {"at": "2026-11-26T09:00:00Z", "event": "acquired", **SLOT, "pid": 9},
    ]


class CollectTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.fixture = Fixture(self.tmp.name).build()

    def test_gate_summary_with_and_without_queued(self):
        self.assertEqual(
            gate_report.parse_gate(gate_text("abc", "checks.sh passed in 417.46s, queued 0.01s")),
            {"gate": "PASS", "commit": "abc", "seconds": 417.46, "queued_seconds": 0.01,
             "reused_run_at": None},
        )
        old = gate_report.parse_gate(gate_text("abc", "checks.sh passed in 434s"))
        self.assertEqual((old["seconds"], old["queued_seconds"]), (434.0, None))
        reused = gate_report.parse_gate(gate_text(
            "abc", "checks.sh passed in 300s (the builder's check run at 2026-11-24T09:50:00Z, "
            "same commit and checks.sh)"))
        self.assertEqual(reused["reused_run_at"], "2026-11-24T09:50:00Z")

    def test_rerun_and_multi_round_gate_runs_are_collected(self):
        jobs = {job["id"]: job for job in self.fixture.collect()["jobs"]}
        x_merge = [r for r in jobs["001-x"]["gate_runs"] if r["kind"] == "merge"]
        self.assertEqual(
            [(r["source"], r["rerun_first"], r["queued_seconds"]) for r in x_merge],
            [("round-1/merge-checks-0-first.md", True, None), ("round-1/merge-checks.md", False, None)],
        )
        y_merge = [r["source"] for r in jobs["002-y"]["gate_runs"] if r["kind"] == "merge"]
        self.assertEqual(y_merge, ["round-1/merge-checks.md", "round-2/merge-checks.md"])
        self.assertEqual(jobs["001-x"]["gate_runs"][0]["file_mtime"], iso("09:51:00"))

    def test_snapshot_leaves_out_absolute_paths(self):
        text = json.dumps(self.fixture.collect())
        self.assertNotIn("/Users/", text)
        self.assertNotIn("worktree", text)
        self.assertNotIn(self.tmp.name, text)

    def test_selection_is_merged_jobs_started_on_the_dates(self):
        Fixture.job(
            self.fixture, "004-open", 104, 1, {}, merged_at="12:00:00", head="o1", runs=[], ready=[],
        )
        record = json.loads((self.fixture.root / "004-open" / "job.json").read_text())
        record["stage"] = "build"
        (self.fixture.root / "004-open" / "job.json").write_text(json.dumps(record))
        ids = [job["id"] for job in self.fixture.collect()["jobs"]]
        self.assertEqual(ids, ["001-x", "002-y", "003-z"])
        self.assertEqual(gate_report.collect(self.fixture.root, ["2026-11-25"], {}.__getitem__)["jobs"], [])

    def test_events_and_slot_log_are_snapshotted_without_free_text(self):
        self.fixture.write_events("002-y", y_events())
        self.fixture.write_slots(slot_lines())
        snapshot = self.fixture.collect()
        text = json.dumps(snapshot)
        self.assertNotIn("/Users/", text)
        self.assertNotIn('"reason"', text)
        self.assertNotIn('"command"', text)
        self.assertEqual(snapshot["format"], 2)
        jobs = {job["id"]: job for job in snapshot["jobs"]}
        self.assertEqual(jobs["002-y"]["events"]["source"], "events.jsonl")
        self.assertEqual(len(jobs["002-y"]["events"]["lines"]), 13)
        self.assertEqual(jobs["001-x"]["events"]["lines"], [])
        # The 26 November acquisition stays as the one that closes the 10:55 acquisition's slot.
        self.assertEqual(
            [line["at"] for line in snapshot["slot_log"]["lines"]][-2:],
            [iso("10:55:00"), "2026-11-26T09:00:00Z"],
        )
        self.assertEqual(len(snapshot["slot_log"]["lines"]), 7)

    def test_missing_logs_collect_as_empty(self):
        snapshot = self.fixture.collect()
        self.assertEqual(snapshot["slot_log"], {"source": ".checks/slots.jsonl", "lines": []})
        self.assertEqual(snapshot["unreadable"], [])

    def test_bad_log_lines_are_skipped_and_listed(self):
        self.fixture.write_events("002-y", ["not json\n", "[1]\n", '{"at": "x"}\n', y_events()[0]])
        self.fixture.write_slots(["{\n", {"at": iso("10:20:00"), "event": "acquired", **SLOT, "pid": 5}])
        snapshot = self.fixture.collect()
        self.assertEqual(len(snapshot["jobs"][1]["events"]["lines"]), 1)
        self.assertEqual(len(snapshot["slot_log"]["lines"]), 1)
        self.assertEqual(
            [(u["job"], u["source"]) for u in snapshot["unreadable"]],
            [("002-y", "events.jsonl line 1"), ("002-y", "events.jsonl line 2"),
             ("002-y", "events.jsonl line 3"), ("-", ".checks/slots.jsonl line 1")],
        )
        output = gate_report.report(snapshot)
        self.assertIn("- 002-y `events.jsonl line 1`:", output)
        self.assertIn("- - `.checks/slots.jsonl line 1`:", output)


class ReportTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.fixture = Fixture(tmp.name).build()
        self.snapshot = self.fixture.collect()

    def test_queued_absent_is_missing_not_zero(self):
        output = gate_report.report(self.snapshot)
        row = next(line for line in output.splitlines()
                   if line.startswith("| 001-x ") and "merge-checks.md |" in line)
        self.assertIn("| 40 | missing |", row)

    def test_estimates_are_marked(self):
        output = gate_report.report(self.snapshot)
        self.assertIn("Approved (est.)", output)
        self.assertIn("Wait behind earlier job (est., s)", output)
        self.assertIn("Window (est., s)", output)
        self.assertIn("Slot free (upper bound, s)", output)
        self.assertIn("Slot occupied (lower bound, s)", output)

    def test_wait_behind_earlier_job(self):
        jobs = {row["id"]: row for row in gate_report.analyse(self.snapshot)["jobs"]}
        # Y: gate start 10:39:00 less 400 s checks and 20 s queued is 10:32:00; approved 10:15:00.
        self.assertEqual(jobs["002-y"]["wait_s"], 1020)
        # Z: the latest approval file wins over the earlier ESCALATE decision.
        self.assertEqual(jobs["003-z"]["approved"], iso("10:45:00"))
        # X: the first post-sync gate of the final round counts, the failed run before its rerun.
        self.assertEqual(jobs["001-x"]["gate_start"], iso("10:00:00"))
        self.assertEqual(jobs["001-x"]["wait_s"], 0)
        self.assertEqual(jobs["002-y"]["ci_s"], 600)
        self.assertEqual(jobs["002-y"]["ci_to_merge_s"], 60)

    def test_missing_approval_reports_wait_as_missing(self):
        (self.fixture.root / "002-y" / "decision.md").unlink()
        snapshot = self.fixture.collect()
        jobs = {row["id"]: row for row in gate_report.analyse(snapshot)["jobs"]}
        self.assertIsNone(jobs["002-y"]["approved"])
        self.assertIsNone(jobs["002-y"]["wait_s"])
        row = next(line for line in gate_report.report(snapshot).splitlines()
                   if line.startswith("| 002-y | #102 | y1 "))
        self.assertIn("| missing | 24/11 10:32:00 (est.) | missing |", row)

    def test_overlap_fresh_and_stacked_counts(self):
        overlap = gate_report.analyse(self.snapshot)["overlap"]
        pairs = {(p["a"], p["b"]): p for p in overlap["pairs"]}
        xy, yz = pairs[("001-x", "002-y")], pairs[("002-y", "003-z")]
        self.assertEqual((xy["window_s"], yz["window_s"]), (840, 300))
        self.assertEqual((xy["stacked_valid"], yz["stacked_valid"]), (False, True))
        self.assertEqual(overlap["pairs_total"], 2)
        self.assertEqual(overlap["pairs_with_window"], 2)
        self.assertEqual((overlap["fresh_needed"], overlap["fresh_denominator"]), (2, 2))
        self.assertEqual((overlap["stacked_valid"], overlap["stacked_denominator"]), (1, 2))
        # X's slot run 10:16 to 10:18 falls inside the X/Y window.
        self.assertEqual(xy["slot_occupied_s"], 120)
        self.assertEqual(xy["slot_free_s"], 720)
        output = gate_report.report(self.snapshot)
        self.assertIn("Fresh check needed under the current rule: 2 of 2", output)
        self.assertIn("Stacked check still valid (hypothetical): 1 of 2", output)

    def test_ci_restarts_count_distinct_heads_after_ready(self):
        analysis = gate_report.analyse(self.snapshot)
        restarts = {row["id"]: row for row in analysis["restarts"]}
        self.assertEqual(restarts["001-x"]["heads"], ["x1", "x2"])
        self.assertEqual(restarts["001-x"]["causes"], ["base moved or conflicted"])
        self.assertEqual(restarts["002-y"]["heads"], ["y1"])
        self.assertEqual(analysis["totals"]["restarts_base"], 1)
        self.assertIn("CI waits restarted by a moved or conflicting base: 1 of 3", gate_report.report(self.snapshot))

    def test_report_is_deterministic_and_offline(self):
        first = gate_report.report(json.loads(json.dumps(self.snapshot)))
        self.assertEqual(first, gate_report.report(json.loads(json.dumps(self.snapshot))))

    def test_recorded_events_replace_the_estimates(self):
        self.fixture.write_events("002-y", y_events())
        snapshot = self.fixture.collect()
        jobs = {row["id"]: row for row in gate_report.analyse(snapshot)["jobs"]}
        y = jobs["002-y"]
        self.assertEqual((y["approved"], y["gate_start"]), (iso("10:16:00"), iso("10:31:00")))
        self.assertEqual((y["wait_s"], y["wait_counted"]), (900, True))
        self.assertEqual(y["notes"], ["2 post-sync gates in the final merge attempt (recorded)"])
        output = gate_report.report(snapshot)
        row = next(line for line in output.splitlines() if line.startswith("| 002-y | #102 | y1 "))
        self.assertIn("| 24/11 10:16:00 | 24/11 10:31:00 | 900 |", row)
        self.assertNotIn("(est.)", row)

    def test_recorded_merge_attempts_section(self):
        self.fixture.write_events("002-y", y_events())
        output = gate_report.report(self.fixture.collect())
        self.assertLess(output.index("## Per job"), output.index("## Recorded merge attempts"))
        self.assertLess(output.index("## Recorded merge attempts"), output.index("## Run totals"))
        row = next(line for line in output.splitlines() if line.startswith("| 002-y | #102 | 2 | 1 "))
        self.assertEqual(
            row,
            "| 002-y | #102 | 2 | 1 | 24/11 10:16:00 | 24/11 10:30:00 | "
            "10:31:00 PASS 400s queued 20s; 10:46:00 PASS 30.5s queued 0s | 24/11 10:39:58 | "
            "482 | passed | yes |",
        )

    def test_mixed_snapshot_marks_each_value(self):
        self.fixture.write_events("002-y", y_events())
        output = gate_report.report(self.fixture.collect())
        header = next(line for line in output.splitlines() if line.startswith("| Job | PR | Final"))
        self.assertIn("| Approved | Gate start | Wait behind earlier job (s) |", header)
        x = next(line for line in output.splitlines() if line.startswith("| 001-x | #101 | x2 "))
        self.assertIn("(est.)", x)
        self.assertIn("| measured 1, estimated 2; jobs left out: 0, see Notes |", output)
        window_bullet = next(l for l in output.splitlines() if l.startswith("- Window time across"))
        self.assertIn("(est.)" if "0 s estimated" not in window_bullet else "", window_bullet)
        useful = next(l for l in output.splitlines() if l.startswith("- Stacked check valid with"))
        self.assertEqual("upper bound" in useful, "0 estimated" not in useful)

    def test_no_events_means_no_section_and_the_same_wait(self):
        output = gate_report.report(self.snapshot)
        self.assertNotIn("Recorded merge attempts", output)
        self.assertNotIn("Slot log:", output)
        self.assertIn("| estimate; jobs left out: 0, see Notes |", output)
        jobs = {row["id"]: row for row in gate_report.analyse(self.snapshot)["jobs"]}
        self.assertEqual((jobs["002-y"]["wait_s"], jobs["002-y"]["wait_counted"]), (1020, True))
        self.assertEqual(jobs["002-y"]["notes"], [])

    def test_approval_recorded_after_gate_start_wording(self):
        # Approved is recorded but no gate start is: the gate start stays the 10:32:00 estimate.
        self.fixture.write_events("002-y", [{**y_events()[0], "at": iso("10:40:00")}])
        row = {r["id"]: r for r in gate_report.analyse(self.fixture.collect())["jobs"]}["002-y"]
        self.assertEqual(row["wait_s"], -480)
        self.assertEqual(row["notes"], ["approval recorded after the gate start"])
        self.assertFalse(row["wait_counted"])

    def test_slot_log_measures_covered_windows_only(self):
        self.fixture.write_events("002-y", y_events())
        self.fixture.write_slots(slot_lines())
        snapshot = self.fixture.collect()
        pairs = {(p["a"], p["b"]): p for p in gate_report.analyse(snapshot)["overlap"]["pairs"]}
        xy, yz = pairs[("001-x", "002-y")], pairs[("002-y", "003-z")]
        # X/Y's window starts at 10:16, before the log's first line: today's estimate.
        self.assertEqual((xy["slot_measured"], xy["slot_occupied_s"]), (False, 120))
        # 10:46 acquisition closed by the 10:48 one, plus the paired 10:48 to 10:49.
        self.assertEqual((yz["slot_measured"], yz["slot_occupied_s"]), (True, 180))
        output = gate_report.report(snapshot)
        self.assertIn("Slot occupied (s) | Slot free (s) | Longest free gap (s)", output)
        row = next(line for line in output.splitlines() if line.startswith("| 001-x | 002-y "))
        self.assertIn("| 120 (lower bound) | ", row)
        self.assertIn("(upper bound) | ", row)
        row = next(line for line in output.splitlines() if line.startswith("| 002-y | 003-z "))
        self.assertIn("| 180 | 120 | 60 |", row)
        self.assertIn(
            "- Slot log: 2 acquisitions with no release, each closed at the next acquisition of "
            "the same slot (1 left out, no later acquisition)",
            output,
        )


if __name__ == "__main__":
    unittest.main()
