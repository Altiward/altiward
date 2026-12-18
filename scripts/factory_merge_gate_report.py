"""Measure a factory run's post-sync merge gate, hosted CI and wait behind earlier jobs.

`collect` reads the selected job folders under factory/jobs and the matching
GitHub records (read-only, through `gh api`) and writes one JSON snapshot.
`report` reads only that snapshot and prints the evidence tables.

`collect` also snapshots each job's `events.jsonl` and the machine-wide checks-slot log
`factory/jobs/.checks/slots.jsonl`. `report` uses those recorded figures where they exist and
falls back, figure by figure, on estimates from file times, marking which is which.
"""

import argparse
import json
import re
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from statistics import median

REPO = "repos/Altiward/altiward"
JOBS_DIR = Path(__file__).resolve().parents[1] / "factory" / "jobs"
GATE_FILE = re.compile(r"^(checks|merge-checks)(-\d+-first)?\.md$")
SUMMARY = re.compile(r"^- checks\.sh (?:passed|failed with exit -?\d+) in ([\d.]+)s(.*)$", re.M)
QUEUED = re.compile(r"^, queued ([\d.]+)s")
REUSED = re.compile(r"\(the (?:builder's check run|stop-hook run) at (\S+), same commit")
RERUN_AT = re.compile(r"^- At: (\S+)", re.M)
JOB_FIELDS = ("issue", "pr", "branch", "stage", "round", "started", "ended", "merge_commit")
RUN_STATE_FIELDS = (
    "status", "round", "commit", "started", "running_since", "ended", "seconds",
    "wait_seconds", "exit",
)
CI_RUN_FIELDS = (
    "id", "event", "head_sha", "created_at", "run_started_at", "updated_at", "status",
    "conclusion", "run_attempt", "html_url",
)
EVENT_KEYS = (
    "at", "event", "round", "attempt", "commit", "head_sha", "verdict", "exit", "seconds",
    "queued_seconds", "outcome", "run_id", "conclusion", "already_ready", "source", "decision_at",
)
SLOT_KEYS = ("at", "event", "job", "kind", "pid", "slot", "queued_seconds")
SLOT_LOG = ".checks/slots.jsonl"
TIMELINE_EVENTS = ("ready_for_review", "convert_to_draft", "merged")
# `gh pr ready` and the CI run it starts land seconds apart.
READY_LAG_S = 120
BASE_MOVED = "base moved or conflicted"


def read_github(endpoint):
    command = ["gh", "api", "--method", "GET", "--paginate", "--slurp", endpoint]
    return json.loads(subprocess.check_output(command, text=True))


def parse_gate(text):
    lines = text.splitlines()
    summary = SUMMARY.search(text)
    if len(lines) < 2 or not lines[0].startswith("GATE: ") or not lines[1].startswith("COMMIT: "):
        raise ValueError("no GATE and COMMIT lines")
    if not summary:
        raise ValueError("no checks.sh summary line")
    queued = QUEUED.match(summary.group(2))
    reused = REUSED.search(summary.group(2))
    return {
        "gate": lines[0].removeprefix("GATE: ").strip(),
        "commit": lines[1].removeprefix("COMMIT: ").strip(),
        "seconds": float(summary.group(1)),
        "queued_seconds": float(queued.group(1)) if queued else None,
        "reused_run_at": reused.group(1) if reused else None,
    }


def file_mtime(path):
    moment = datetime.fromtimestamp(int(path.stat().st_mtime), timezone.utc)
    return moment.strftime("%Y-%m-%dT%H:%M:%SZ")


def round_number(path):
    return int(path.parent.name.removeprefix("round-"))


def read_log(path, job_id, name, keys, unreadable):
    """The lines of a JSON lines log, cut to `keys`. A bad line is listed and skipped."""
    try:
        text = path.read_text()
    except OSError:
        return []
    lines = []
    for number, raw in enumerate(text.splitlines(), 1):
        if not raw.strip():
            continue
        try:
            line = json.loads(raw)
            if not isinstance(line, dict):
                raise ValueError("not an object")
            if "at" not in line or "event" not in line:
                raise ValueError("no at or event")
            epoch(line["at"])
        except (ValueError, TypeError, AttributeError) as exc:
            unreadable.append({"job": job_id, "source": f"{name} line {number}", "error": str(exc)})
            continue
        lines.append({k: line[k] for k in keys if k in line})
    return lines


def slot_lines(path, jobs, unreadable):
    """The slot log from the earliest job start to the latest job end, with the closing acquisitions."""
    lines = read_log(path, "-", SLOT_LOG, SLOT_KEYS, unreadable)
    starts = [epoch(j["job"]["started"]) for j in jobs if j["job"]["started"]]
    ends = [epoch(j["job"]["ended"]) for j in jobs if j["job"]["ended"]]
    if not starts or not ends:
        return []
    first, last = min(starts), max(ends)
    kept = [i for i, line in enumerate(lines) if first <= epoch(line["at"]) <= last]
    last_kept = {}
    for i in kept:
        last_kept[lines[i].get("slot")] = i
    for slot, i in last_kept.items():
        if lines[i]["event"] != "acquired":
            continue
        later = next((j for j in range(i + 1, len(lines)) if j not in kept
                      and lines[j].get("slot") == slot and lines[j]["event"] == "acquired"), None)
        if later is not None:
            kept.append(later)
    return [lines[i] for i in sorted(kept)]


def collect_job(folder, record, read, unreadable):
    job_id = record["id"]
    gate_runs = []
    for path in folder.glob("round-*/*.md"):
        match = GATE_FILE.match(path.name)
        if not match:
            continue
        source = path.relative_to(folder).as_posix()
        try:
            parsed = parse_gate(path.read_text())
        except (OSError, ValueError) as exc:
            unreadable.append({"job": job_id, "source": source, "error": str(exc)})
            continue
        gate_runs.append({
            "source": source,
            "kind": "merge" if match.group(1) == "merge-checks" else "review",
            "round": round_number(path),
            "rerun_first": bool(match.group(2)),
            "file_mtime": file_mtime(path),
            **parsed,
        })
    gate_runs.sort(key=lambda r: (r["round"], r["kind"] == "merge", not r["rerun_first"]))
    approvals = [
        {
            "source": path.name,
            "file_mtime": file_mtime(path),
            "first_line": path.read_text().split("\n", 1)[0].strip(),
        }
        for path in sorted([*folder.glob("decision.md"), *folder.glob("approval-*.md")])
    ]
    reruns = []
    for path in sorted(folder.glob("round-*/merge-rerun-*.md"), key=lambda p: (round_number(p), p.name)):
        recorded = RERUN_AT.search(path.read_text())
        reruns.append({
            "source": path.relative_to(folder).as_posix(),
            "file_mtime": file_mtime(path),
            "at": recorded.group(1) if recorded else None,
        })
    builder_runs = []
    for name in ("check-run.json", "slot-run.json"):
        path = folder / name
        if not path.is_file():
            continue
        state = json.loads(path.read_text())
        builder_runs.append(
            {"source": name, **{k: state[k] for k in RUN_STATE_FIELDS if k in state}}
        )

    events = read_log(folder / "events.jsonl", job_id, "events.jsonl", EVENT_KEYS, unreadable)

    pr, branch = record["pr"], record["branch"]
    pull_source = f"{REPO}/pulls/{pr}"
    pull = read(pull_source)[0]
    timeline_source = f"{REPO}/issues/{pr}/timeline?per_page=100"
    timeline = [
        {"event": event["event"], "created_at": event["created_at"]}
        for page in read(timeline_source)
        for event in page
        if event.get("event") in TIMELINE_EVENTS
    ]
    runs_source = f"{REPO}/actions/workflows/ci.yml/runs?branch={branch}&per_page=100"
    pages = read(runs_source)
    runs = [{k: run.get(k) for k in CI_RUN_FIELDS} for page in pages for run in page["workflow_runs"]]
    if pages and len(runs) != pages[0]["total_count"]:
        raise ValueError(f"Collected {len(runs)} runs for {branch}, expected {pages[0]['total_count']}")
    runs.sort(key=lambda r: (r["created_at"], r["id"]))
    return {
        "id": job_id,
        "job": {"source": "job.json", **{k: record.get(k) for k in JOB_FIELDS}},
        "gate_runs": gate_runs,
        "approvals": approvals,
        "reruns": reruns,
        "builder_runs": builder_runs,
        "events": {"source": "events.jsonl", "lines": events},
        "github": {
            "pull": {
                "source": pull_source,
                "head_sha": pull["head"]["sha"],
                "merged_at": pull["merged_at"],
                "merge_commit_sha": pull["merge_commit_sha"],
            },
            "timeline": {"source": timeline_source, "events": timeline},
            "ci_runs": {"source": runs_source, "runs": runs},
        },
    }


def collect(jobs_dir, dates, read):
    jobs, unreadable = [], []
    for folder in sorted(Path(jobs_dir).iterdir()):
        path = folder / "job.json"
        if not path.is_file():
            continue
        record = json.loads(path.read_text())
        if record.get("stage") != "merged" or (record.get("started") or "")[:10] not in dates:
            continue
        jobs.append(collect_job(folder, record, read, unreadable))
    slot_log = slot_lines(Path(jobs_dir) / SLOT_LOG, jobs, unreadable)
    return {
        "format": 2,
        "selection": {"started_dates": sorted(dates), "stage": "merged"},
        "sources": {
            "local": "factory/jobs/<job id>/, each value's source relative to that folder",
            "github": f"{REPO}, each value's source the endpoint read",
        },
        "jobs": jobs,
        "slot_log": {"source": SLOT_LOG, "lines": slot_log},
        "unreadable": unreadable,
    }


def epoch(value):
    return datetime.fromisoformat(value.replace("Z", "+00:00")).timestamp() if value else None


def iso(value):
    if value is None:
        return None
    return datetime.fromtimestamp(value, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def span(start, end):
    return round(end - start, 2) if start is not None and end is not None else None


def union(intervals):
    merged = []
    for start, end in sorted(i for i in intervals if i[1] > i[0]):
        if merged and start <= merged[-1][1]:
            merged[-1][1] = max(merged[-1][1], end)
        else:
            merged.append([start, end])
    return merged


def length(intervals):
    return sum(end - start for start, end in intervals)


def intersect(left, right):
    return union(
        (max(a, c), min(b, d)) for a, b in left for c, d in right if min(b, d) > max(a, c)
    )


def approval_time(job):
    times = [
        epoch(a["file_mtime"])
        for a in job["approvals"]
        if a["source"].startswith("approval-") or a["first_line"].startswith("APPROVE")
    ]
    return max(times, default=None)


def recorded(job, name):
    return [line for line in job.get("events", {}).get("lines", []) if line["event"] == name]


def real_runs(job):
    """Pull request CI runs that ran: a draft's runs are skipped."""
    return [
        r for r in job["github"]["ci_runs"]["runs"]
        if r["event"] == "pull_request" and r["conclusion"] != "skipped"
    ]


def completed(run):
    if run["status"] != "completed":
        return None
    return epoch(run["created_at"]), epoch(run["updated_at"])


def restart_causes(job, heads, runs, ready):
    rounds = {}
    for r in job["gate_runs"]:
        rounds[r["commit"]] = max(rounds.get(r["commit"], 0), r["round"])
    merge_commits = {r["commit"] for r in job["gate_runs"] if r["kind"] == "merge"}
    causes = []
    for previous, current in zip(heads, heads[1:]):
        on_previous = [r for r in runs if r["head_sha"] == previous]
        first = epoch(on_previous[0]["created_at"])
        after_ready = any(0 <= first - t <= READY_LAG_S for t in ready)
        if previous in rounds and current in rounds and rounds[current] > rounds[previous]:
            causes.append("rebuilt in a later round")
        elif on_previous[-1]["conclusion"] == "failure":
            causes.append("CI failed on the earlier head")
        elif previous in merge_commits or after_ready:
            causes.append(BASE_MOVED)
        else:
            causes.append("earlier head was a builder push, not a merge attempt")
    return causes


def job_row(job):
    merge = [r for r in job["gate_runs"] if r["kind"] == "merge"]
    final_round = max((r["round"] for r in merge), default=None)
    in_final = [r for r in merge if r["round"] == final_round]
    final = next((r for r in in_final if not r["rerun_first"]), None)
    first = in_final[0] if in_final else None
    gate_start = None
    if first:
        gate_start = epoch(first["file_mtime"]) - first["seconds"] - (first["queued_seconds"] or 0)
    approvals = [epoch(line["at"]) for line in recorded(job, "approved")]
    approved_measured = bool(approvals)
    approved = max(approvals) if approved_measured else approval_time(job)
    anchor = approved if approved_measured else max(
        (epoch(line["at"]) for line in recorded(job, "merge-started")), default=None)
    starts = [] if anchor is None else [
        t for t in (epoch(line["at"]) for line in recorded(job, "merge-gate-started")) if t >= anchor]
    gate_measured = bool(starts)
    if gate_measured:
        gate_start = min(starts)
    pull = job["github"]["pull"]
    runs = real_runs(job)
    on_head = [r for r in runs if r["head_sha"] == pull["head_sha"] and completed(r)]
    ci = on_head[-1] if on_head else None
    ci_window = completed(ci) if ci else None
    if approved is None:
        attempt = on_head[-1:]
    else:
        attempt = [r for r in runs if completed(r) and epoch(r["created_at"]) >= approved]
    wait = span(approved, gate_start)
    notes = []
    if not gate_measured and first and first["queued_seconds"] is None:
        notes.append("queue not recorded")
    if not gate_measured and first and first["rerun_first"]:
        notes.append("first post-sync gate failed and was rerun")
    overwritten = not gate_measured and bool(
        attempt and first and attempt[0]["head_sha"] != first["commit"]
        and len({r["head_sha"] for r in attempt}) > 1)
    if overwritten:
        notes.append("earlier sync's gate record overwritten: wait includes its own earlier gate and CI")
    if len(starts) > 1:
        notes.append(f"{len(starts)} post-sync gates in the final merge attempt (recorded)")
    if ci and ci["run_attempt"] > 1:
        notes.append(f"CI run attempt {ci['run_attempt']}")
    if wait is not None and wait < 0:
        notes.append("approval recorded after the gate start" if approved_measured
                     else "approval file written after the gate start")
    ready = sorted(
        epoch(e["created_at"]) for e in job["github"]["timeline"]["events"]
        if e["event"] == "ready_for_review"
    )
    after_ready = [r for r in runs if ready and epoch(r["created_at"]) >= ready[0]]
    heads = list(dict.fromkeys(r["head_sha"] for r in after_ready))
    return {
        "id": job["id"],
        "pr": job["job"]["pr"],
        "merge_runs": merge,
        "final": final,
        "final_commit": final["commit"] if final else None,
        "ci_s": span(*ci_window) if ci_window else None,
        "ci_url": ci["html_url"] if ci else None,
        "ci_to_merge_s": span(ci_window[1], epoch(pull["merged_at"])) if ci_window else None,
        "merged_at": pull["merged_at"],
        "head": pull["head_sha"],
        "approved": iso(approved),
        "gate_start": iso(gate_start),
        "wait_s": wait,
        "approved_measured": approved_measured,
        "gate_measured": gate_measured,
        "wait_measured": approved_measured and gate_measured,
        "wait_counted": wait is not None and wait >= 0 and not overwritten,
        "notes": notes,
        "attempt_runs": [(*completed(r), r["head_sha"]) for r in attempt],
        "heads": heads,
        "causes": restart_causes(job, heads, after_ready, ready),
    }


def slot_intervals(jobs):
    """Heavy-test slot use the records show. Earlier builder runs were overwritten."""
    intervals = []
    for job in jobs:
        for r in job["gate_runs"]:
            end = epoch(r["reused_run_at"]) if r["reused_run_at"] else epoch(r["file_mtime"])
            intervals.append((end - r["seconds"], end))
        for r in job["builder_runs"]:
            if r.get("running_since") and r.get("ended"):
                intervals.append((epoch(r["running_since"]), epoch(r["ended"])))
    return union(intervals)


def slot_log_intervals(lines):
    """Slot use the slot log records: an unreleased acquisition ends at the slot's next one."""
    intervals, closed, left_out = [], 0, 0
    for i, line in enumerate(lines):
        if line["event"] != "acquired":
            continue
        key = tuple(line.get(k) for k in ("job", "kind", "pid", "slot"))
        later = lines[i + 1:]
        released = next((r for r in later if r["event"] == "released"
                         and tuple(r.get(k) for k in ("job", "kind", "pid", "slot")) == key), None)
        if released:
            intervals.append((epoch(line["at"]), epoch(released["at"])))
            continue
        following = next((r for r in later if r["event"] == "acquired"
                          and r.get("slot") == line.get("slot")), None)
        if following:
            intervals.append((epoch(line["at"]), epoch(following["at"])))
            closed += 1
        else:
            left_out += 1
    return union(intervals), closed, left_out


def longest_gap(window, occupied):
    gaps = []
    for start, end in window:
        cursor = start
        for busy_start, busy_end in occupied:
            if busy_end <= cursor or busy_start >= end:
                continue
            gaps.append(busy_start - cursor)
            cursor = max(cursor, busy_end)
        gaps.append(end - cursor)
    return max(gaps, default=0)


def overlap(rows, jobs, slot_log):
    slot = slot_intervals(jobs)
    log = sorted(slot_log, key=lambda line: epoch(line["at"]))
    log_slot, log_closed, log_left_out = slot_log_intervals(log)
    log_start = epoch(log[0]["at"]) if log else None
    order = sorted(rows, key=lambda r: r["merged_at"])
    pairs = []
    for a, b in zip(order, order[1:]):
        approved = epoch(b["approved"])
        segments = []
        if approved is not None:
            segments = sorted(
                (max(start, approved), end, head)
                for start, end, head in a["attempt_runs"]
                if end > max(start, approved)
            )
        window = union((start, end) for start, end, _ in segments)
        slot_measured = bool(window) and log_start is not None and window[0][0] >= log_start
        occupied = intersect(window, log_slot if slot_measured else slot)
        has_window = bool(window)
        needed = b["final"]["seconds"] if b["final"] else None
        gap = longest_gap(window, occupied)
        pairs.append({
            "a": a["id"],
            "b": b["id"],
            "b_approved": b["approved"],
            "b_approved_measured": b["approved_measured"],
            "window_measured": a["approved_measured"] and b["approved_measured"],
            "slot_measured": slot_measured,
            "window_s": round(length(window), 2) if approved is not None else None,
            "fresh_needed": has_window,
            "stacked_valid": has_window and segments[0][2] == a["head"],
            "slot_occupied_s": round(length(occupied), 2),
            "slot_free_s": round(length(window) - length(occupied), 2),
            "longest_free_s": round(gap, 2),
            "b_checks_s": needed,
            "fits": has_window and needed is not None and gap >= needed,
        })
    with_window = [p for p in pairs if p["fresh_needed"]]
    useful = [p for p in with_window if p["stacked_valid"] and p["fits"]]
    return {
        "pairs": pairs,
        "pairs_total": len(pairs),
        "pairs_unknown": sum(p["window_s"] is None for p in pairs),
        "pairs_with_window": len(with_window),
        "window_s": round(sum(p["window_s"] for p in with_window), 2),
        "fresh_needed": sum(p["fresh_needed"] for p in with_window),
        "fresh_denominator": len(with_window),
        "stacked_valid": sum(p["stacked_valid"] for p in with_window),
        "stacked_denominator": len(with_window),
        "occupied_s": round(sum(p["slot_occupied_s"] for p in with_window), 2),
        "free_s": round(sum(p["slot_free_s"] for p in with_window), 2),
        "useful": len(useful),
        "useful_checks_s": round(sum(p["b_checks_s"] for p in useful), 2),
        "with_window_pairs": with_window,
        "useful_pairs": useful,
        "log_closed": log_closed,
        "log_left_out": log_left_out,
    }


def stats(values):
    values = [v for v in values if v is not None]
    return {
        "n": len(values),
        "total": round(sum(values), 2),
        "median": round(median(values), 2) if values else None,
    }


def analyse(snapshot):
    jobs = snapshot["jobs"]
    rows = [job_row(job) for job in jobs]
    merged = sorted(epoch(r["merged_at"]) for r in rows)
    causes = [cause for r in rows for cause in r["causes"]]
    totals = {
        "final_gate": stats([r["final"]["seconds"] if r["final"] else None for r in rows]),
        "all_gate": stats([m["seconds"] for r in rows for m in r["merge_runs"]]),
        "final_queued": stats([r["final"]["queued_seconds"] if r["final"] else None for r in rows]),
        "ci": stats([r["ci_s"] for r in rows]),
        "ci_to_merge": stats([r["ci_to_merge_s"] for r in rows]),
        "wait": stats([r["wait_s"] for r in rows if r["wait_counted"]]),
        "wait_excluded": sum(not r["wait_counted"] for r in rows),
        "wait_measured": sum(r["wait_counted"] and r["wait_measured"] for r in rows),
        "wait_estimated": sum(r["wait_counted"] and not r["wait_measured"] for r in rows),
        "span_s": span(merged[0], merged[-1]) if merged else None,
        "first_merge": iso(merged[0]) if merged else None,
        "last_merge": iso(merged[-1]) if merged else None,
        "restarts": len(causes),
        "restarts_base": causes.count(BASE_MOVED),
        "prs_restarted_base": sum(BASE_MOVED in r["causes"] for r in rows),
        "prs": len(rows),
        "causes": {cause: causes.count(cause) for cause in sorted(set(causes))},
    }
    restarts = [{"id": r["id"], "pr": r["pr"], "heads": r["heads"], "causes": r["causes"]} for r in rows]
    slot_log = snapshot.get("slot_log", {}).get("lines", [])
    return {
        "jobs": rows, "totals": totals, "restarts": restarts,
        "overlap": overlap(rows, jobs, slot_log),
    }


def num(value):
    if value is None:
        return "missing"
    if value == int(value):
        return str(int(value))
    return f"{value:.2f}".rstrip("0").rstrip(".")


def when(value, estimate=False):
    if value is None:
        return "missing"
    moment = datetime.fromisoformat(value.replace("Z", "+00:00"))
    return moment.strftime("%d/%m %H:%M:%S") + (" (est.)" if estimate else "")


def estimate(value):
    return "missing" if value is None else f"{num(value)} (est.)"


def clock(value):
    return datetime.fromisoformat(value.replace("Z", "+00:00")).strftime("%H:%M:%S")


def merge_attempts(job):
    """One row per recorded `merge-started`, from the job's own events."""
    lines = job.get("events", {}).get("lines", [])
    starts = [i for i, line in enumerate(lines) if line["event"] == "merge-started"]
    rows = []
    for n, i in enumerate(starts):
        stop = starts[n + 1] if n + 1 < len(starts) else len(lines)
        segment = lines[i:stop]
        started = lines[i]
        approved = [line for line in lines if line["event"] == "approved"
                    and line.get("round") == started.get("round")
                    and line.get("attempt") == started.get("attempt")]
        gates = []
        for g, line in enumerate(lines[i:stop], i):
            if line["event"] != "merge-gate-started":
                continue
            done = next((f for f in lines[g + 1:] if f["event"] == "merge-gate-finished"
                         and f.get("commit") == line.get("commit")), None)
            gates.append(f"{clock(line['at'])} " + (
                f"{done.get('verdict')} {num(done.get('seconds'))}s queued "
                f"{num(done.get('queued_seconds'))}s" if done else "not finished"))
        readies = [k for k, line in enumerate(segment) if line["event"] == "pr-ready"]
        waits = []
        for n_ready, k in enumerate(readies):
            bound = readies[n_ready + 1] if n_ready + 1 < len(readies) else len(segment)
            ended = next((line for line in segment[k + 1:bound] if line["event"] == "ci-ended"), None)
            if ended:
                waits.append(epoch(ended["at"]) - epoch(segment[k]["at"]))
        outcomes = [line.get("outcome") for line in segment if line["event"] == "ci-ended"]
        rows.append({
            "round": started.get("round"),
            "attempt": started.get("attempt"),
            "approved": approved[-1]["at"] if approved else None,
            "started": started["at"],
            "gates": gates,
            "first_ready": segment[readies[0]]["at"] if readies else None,
            "ci_wait_s": round(sum(waits), 2) if waits else None,
            "last_outcome": outcomes[-1] if outcomes else None,
            "merged": any(line["event"] == "merged" for line in segment),
        })
    return rows


def table(header, rows):
    lines = ["| " + " | ".join(header) + " |", "|" + "---|" * len(header)]
    lines += ["| " + " | ".join(str(cell) for cell in row) + " |" for row in rows]
    return lines


def stat_cells(values):
    return [values["n"], num(values["total"]), num(values["median"])]


def report(snapshot):
    result = analyse(snapshot)
    rows, totals, over = result["jobs"], result["totals"], result["overlap"]
    out = [
        "## Post-sync gate runs",
        "",
        "Recorded in each job's `round-<n>/merge-checks*.md`. Queued is missing where the record "
        "predates it.",
        "",
    ]
    out += table(
        ["Job", "PR", "Round", "Record", "Verdict", "Commit", "Checks (s)", "Queued (s)"],
        [
            [r["id"], f"#{r['pr']}", m["round"], m["source"], m["gate"], m["commit"][:7],
             num(m["seconds"]), num(m["queued_seconds"])]
            for r in rows for m in r["merge_runs"]
        ],
    )
    out += [
        "",
        "## Per job",
        "",
        "CI is the `ci.yml` run on the PR's final head, from creation to its last update. Approved is "
        "the modification time of the latest `decision.md` (APPROVE) or `approval-<k>.md`. Gate start "
        "is the modification time of the final round's first post-sync gate record less its checks "
        "and queued seconds.",
    ]
    if any(r["approved_measured"] or r["gate_measured"] for r in rows):
        out += [
            "Where a job's `events.jsonl` records them, Approved is the latest `approved` event and "
            "Gate start the first `merge-gate-started` event after it, and such values carry no "
            "(est.) mark.",
        ]
    out += [""]

    def cell(value, measured):
        return when(value, not measured)

    out += table(
        ["Job", "PR", "Final commit", "CI on final head (s)", "CI run", "CI end to merge (s)",
         "Approved" + ("" if any(r["approved_measured"] for r in rows) else " (est.)"),
         "Gate start" + ("" if any(r["gate_measured"] for r in rows) else " (est.)"),
         "Wait behind earlier job" + (" (s)" if any(r["wait_measured"] for r in rows) else " (est., s)"),
         "Notes"],
        [
            [r["id"], f"#{r['pr']}", (r["final_commit"] or "missing")[:7], num(r["ci_s"]),
             f"[run]({r['ci_url']})" if r["ci_url"] else "missing", num(r["ci_to_merge_s"]),
             cell(r["approved"], r["approved_measured"]), cell(r["gate_start"], r["gate_measured"]),
             num(r["wait_s"]) if r["wait_measured"] else estimate(r["wait_s"]),
             "; ".join(r["notes"])]
            for r in rows
        ],
    )
    attempts = [(r, a) for r, job in zip(rows, snapshot["jobs"]) for a in merge_attempts(job)]
    if any(job.get("events", {}).get("lines") for job in snapshot["jobs"]):
        out += [
            "",
            "## Recorded merge attempts",
            "",
            "One row per `merge-started` event in each job's `events.jsonl`. Every value is recorded. "
            "Post-sync gates lists each `merge-gate-started` in the attempt with its verdict, checks "
            "seconds and queued seconds, so gates a later sync overwrote show here. CI wait is the "
            "sum of each PR ready to the CI end that followed it.",
            "",
        ]
        out += table(
            ["Job", "PR", "Round", "Attempt", "Approved", "Merge started", "Post-sync gates",
             "First PR ready", "CI wait (s)", "Last CI outcome", "Merged"],
            [
                [r["id"], f"#{r['pr']}", a["round"], a["attempt"], when(a["approved"]),
                 when(a["started"]), "; ".join(a["gates"]) or "none", when(a["first_ready"]),
                 num(a["ci_wait_s"]), a["last_outcome"] or "missing",
                 "yes" if a["merged"] else "no"]
                for r, a in attempts
            ],
        )
    if totals["wait_measured"]:
        wait_note = (f"measured {totals['wait_measured']}, estimated {totals['wait_estimated']}; "
                     f"jobs left out: {totals['wait_excluded']}, see Notes")
    else:
        wait_note = f"estimate; jobs left out: {totals['wait_excluded']}, see Notes"
    out += ["", "## Run totals", ""]
    out += table(
        ["Measure", "Source", "n", "Total (s)", "Median (s)"],
        [
            ["Final post-sync gate, checks", "recorded", *stat_cells(totals["final_gate"])],
            ["Every post-sync gate run, checks", "recorded", *stat_cells(totals["all_gate"])],
            ["Final post-sync gate, queued", "recorded where present",
             *stat_cells(totals["final_queued"])],
            ["Hosted CI on the final head", "GitHub", *stat_cells(totals["ci"])],
            ["CI end to merge", "GitHub", *stat_cells(totals["ci_to_merge"])],
            ["Wait behind an earlier job", wait_note, *stat_cells(totals["wait"])],
        ],
    )
    out += [
        "",
        f"First merge {when(totals['first_merge'])}, last merge {when(totals['last_merge'])} "
        f"(GitHub `merged_at`): {num(totals['span_s'])} s wall clock.",
        "",
        "## CI restarts",
        "",
        "Distinct head commits with a CI run after the PR was first marked ready. The cause of each "
        "extra head is inferred from the gate records, the earlier run's conclusion and the ready "
        "events.",
        "",
    ]
    out += table(
        ["Job", "PR", "Heads after first ready", "Extra heads and inferred cause"],
        [
            [r["id"], f"#{r['pr']}", len(r["heads"]), "; ".join(
                f"{h[:7]}: {c}" for h, c in zip(r["heads"][1:], r["causes"])) or "none"]
            for r in result["restarts"] if len(r["heads"]) != 1
        ],
    )
    out += [
        "",
        f"- CI waits restarted by a moved or conflicting base: {totals['prs_restarted_base']} of "
        f"{totals['prs']} PRs ({totals['restarts_base']} restarts in all)",
    ]
    out += [f"- Extra heads, {cause}: {count}" for cause, count in totals["causes"].items()]
    pairs = over["pairs"]
    b_measured = any(p["b_approved_measured"] for p in pairs)
    window_measured = any(p["window_measured"] for p in pairs)
    slot_measured = any(p["slot_measured"] for p in pairs)
    out += [
        "",
        "## Overlap with the predecessor's CI wait",
        "",
        "Consecutive pairs in merge order (A merged, then B). The window is the part of A's CI runs "
        "in its final merge attempt after B's approval (est.). Slot occupancy is the union of gate "
        "and builder runs the records show, so it is a lower bound and the free time an upper bound.",
    ]
    if slot_measured:
        out += [
            "Where the checks-slot log (`.checks/slots.jsonl`) covers a window, slot occupancy is "
            "measured from it: each `acquired` line pairs with the first later `released` line of the "
            "same job, kind, pid and slot, and one with no release is closed at the next `acquired` "
            "line on that slot, so it is an upper bound on that holder's use.",
        ]
    out += [""]

    def slot_cell(p, value, bound):
        return num(value) if not slot_measured or p["slot_measured"] else f"{num(value)} ({bound})"

    def window_cell(p):
        if not window_measured or p["window_measured"]:
            return num(p["window_s"])
        return estimate(p["window_s"])

    out += table(
        ["A", "B", "B approved" + ("" if b_measured else " (est.)"),
         "Window" + (" (s)" if window_measured else " (est., s)"),
         "Stacked check valid (hypothetical)",
         "Slot occupied" + (" (s)" if slot_measured else " (lower bound, s)"),
         "Slot free" + (" (s)" if slot_measured else " (upper bound, s)"),
         "Longest free gap" + (" (s)" if slot_measured else " (upper bound, s)"), "B checks (s)"],
        [
            [p["a"], p["b"], when(p["b_approved"], not p["b_approved_measured"]), window_cell(p),
             ("yes" if p["stacked_valid"] else "no") if p["fresh_needed"] else "no window",
             slot_cell(p, p["slot_occupied_s"], "lower bound"),
             slot_cell(p, p["slot_free_s"], "upper bound"),
             slot_cell(p, p["longest_free_s"], "upper bound"), num(p["b_checks_s"])]
            for p in pairs
        ],
    )
    with_window, useful = over["with_window_pairs"], over["useful_pairs"]

    def split(items, measured, value=lambda p: 1):
        return (round(sum(value(p) for p in items if p[measured]), 2),
                round(sum(value(p) for p in items if not p[measured]), 2))

    if window_measured:
        m, e = split(with_window, "window_measured")
        windows = (f"- Pairs with a non-empty window{' (est.)' if e else ''}: "
                   f"{over['pairs_with_window']} of {over['pairs_total']} "
                   f"({over['pairs_unknown']} without an approval record); {num(m)} measured, "
                   f"{num(e)} estimated")
        m, e = split(with_window, "window_measured", lambda p: p["window_s"])
        window_time = (f"- Window time across those pairs{' (est.)' if e else ''}: {num(over['window_s'])} s; "
                       f"{num(m)} s measured, {num(e)} s estimated")
    else:
        windows = (f"- Pairs with a non-empty window (est.): {over['pairs_with_window']} of "
                   f"{over['pairs_total']} ({over['pairs_unknown']} without an approval record)")
        window_time = f"- Window time across those pairs (est.): {num(over['window_s'])} s"
    if slot_measured:
        om, oe = split(with_window, "slot_measured", lambda p: p["slot_occupied_s"])
        fm, fe = split(with_window, "slot_measured", lambda p: p["slot_free_s"])
        slots = (f"- Slot occupied in those windows: {num(over['occupied_s'])} s ({num(om)} s "
                 f"measured, {num(oe)} s lower bound); free: {num(over['free_s'])} s ({num(fm)} s "
                 f"measured, {num(fe)} s upper bound)")
    else:
        slots = (f"- Slot occupied in those windows (lower bound): {num(over['occupied_s'])} s; free "
                 f"(upper bound): {num(over['free_s'])} s")
    if window_measured or slot_measured:
        um = sum(p["window_measured"] and p["slot_measured"] for p in useful)
        bound = ", upper bound" if len(useful) - um else ""
        useful_text = (f"- Stacked check valid with a free gap at least B's checks time (hypothetical"
                       f"{bound}): {over['useful']} of {over['pairs_with_window']}, "
                       f"{num(over['useful_checks_s'])} s of B checks; {um} measured, "
                       f"{len(useful) - um} estimated")
    else:
        useful_text = (f"- Stacked check valid with a free gap at least B's checks time (hypothetical, "
                       f"upper bound): {over['useful']} of {over['pairs_with_window']}, "
                       f"{num(over['useful_checks_s'])} s of B checks")
    out += [
        "",
        windows,
        window_time,
        f"- Fresh check needed under the current rule: {over['fresh_needed']} of "
        f"{over['fresh_denominator']} (A merged after every window, so the base moved under B's check)",
        f"- Stacked check still valid (hypothetical): {over['stacked_valid']} of "
        f"{over['stacked_denominator']}",
        slots,
        useful_text,
    ]
    if slot_measured:
        out += [
            f"- Slot log: {over['log_closed']} acquisitions with no release, each closed at the next "
            f"acquisition of the same slot ({over['log_left_out']} left out, no later acquisition)",
        ]
    out += [
        "",
        "## Unreadable records",
        "",
    ]
    unreadable = snapshot["unreadable"]
    out += [f"- {u['job']} `{u['source']}`: {u['error']}" for u in unreadable] or ["None."]
    return "\n".join(out) + "\n"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    gather = commands.add_parser("collect", help="Write a snapshot from job folders and GitHub")
    gather.add_argument("--jobs-dir", type=Path, default=JOBS_DIR)
    gather.add_argument(
        "--date", action="append", required=True, help="A job.json `started` date (UTC), YYYY-MM-DD"
    )
    gather.add_argument("--output", type=Path, required=True)
    show = commands.add_parser("report", help="Print the tables from a snapshot, offline")
    show.add_argument("snapshot", type=Path)
    args = parser.parse_args()
    if args.command == "report":
        print(report(json.loads(args.snapshot.read_text())), end="")
        return
    try:
        snapshot = collect(args.jobs_dir, args.date, read_github)
    except (ValueError, KeyError, OSError, subprocess.CalledProcessError) as exc:
        parser.exit(1, f"Collect failed: {exc}\n")
    args.output.write_text(json.dumps(snapshot, indent=2) + "\n")


if __name__ == "__main__":
    main()
