#!/usr/bin/env python3
"""Retry failed CI jobs after diagnosis, retaining successful checks."""

from __future__ import annotations

import argparse
import json
import re
import subprocess


def retry_ci(repo: str, run_id: str, reason: str, *, dry_run: bool = False) -> None:
    if not re.fullmatch(r"[\w.-]+/[\w.-]+", repo) or not re.fullmatch(
        r"[1-9]\d*", run_id
    ):
        raise ValueError("Expected owner/repository and a positive numeric run ID")
    if not reason.strip():
        raise ValueError("Record the diagnosed outside cause before retrying")
    run = json.loads(
        subprocess.check_output(
            ["gh", "api", f"repos/{repo}/actions/runs/{run_id}"], text=True
        )
    )
    if run.get("path") != ".github/workflows/ci.yml":
        raise ValueError(
            "This helper only retries ci.yml; deployment recovery needs its own review"
        )
    if run.get("status") != "completed" or run.get("conclusion") not in {
        "failure",
        "cancelled",
        "timed_out",
        "startup_failure",
    }:
        raise ValueError("Only a completed unsuccessful CI run can be retried")
    if not re.fullmatch(r"[0-9a-f]{40}", run.get("head_sha", "")):
        raise ValueError("CI run has no valid commit identity")
    print(
        f"CI run {run_id}: {run['head_sha']} ({run.get('event')}, {run.get('head_branch')})"
    )
    print(f"Diagnosed cause: {reason.strip()}")
    command = ["gh", "run", "rerun", run_id, "--repo", repo, "--failed"]
    print("Retrying failed jobs and dependent jobs; successful checks are retained.")
    print(" ".join(command))
    if not dry_run:
        subprocess.run(command, check=True)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("run_id")
    parser.add_argument("--repo", default="Altiward/altiward")
    parser.add_argument(
        "--reason",
        required=True,
        help="Diagnosed runner/network cause; fix regressions first",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Inspect the run and print the retry without requesting it",
    )
    args = parser.parse_args()
    try:
        retry_ci(args.repo, args.run_id, args.reason, dry_run=args.dry_run)
    except (ValueError, subprocess.CalledProcessError) as exc:
        parser.exit(1, f"CI retry blocked: {exc}\n")


if __name__ == "__main__":
    main()
