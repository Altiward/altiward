"""factory/bin/job refuses a build.md that a substitution pasted text into."""

import tempfile
import unittest
from pathlib import Path
from unittest import mock

from test_factory_ci_gate import job

LOG_LINES = [
    "- Read the spec, the intake and the issue before changing any code.",
    "- Added the helper and the refusal at the build to gate hand-over.",
    "- Ran the gate with factory/bin/gate --check and it passed first time.",
    "- Opened the draft PR and pushed the branch with every commit on it.",
    "- Verified every acceptance criterion and recorded the evidence here.",
]
LOG = "\n".join(LOG_LINES)

# Job 059's builder filled a template like this with `.replace('LOG', log)`.
TEMPLATE = """\
{status}

# Build: a change

## Summary
- Adds a row to the changelog for the change.

## Changes
- `docs/CHANGELOG.md`: one row under Current maintenance.
- `docs/BACKLOG.md`: left alone, as the spec says.

## Log
LOG
"""

CLEAN = """\
STATUS: READY

# Build: a change

## Summary
- Adds a row to docs/CHANGELOG.md for the change made by this job.

## Changes
- `docs/CHANGELOG.md`: one row under Current maintenance, at the top.
- `docs/BACKLOG.md`: left alone, because the spec says a job never edits it.

## Acceptance criteria
1. [x] The docs/CHANGELOG.md row exists: grep finds it dated 18/11/2026.
2. [x] docs/BACKLOG.md is unchanged: git diff lists nothing under it.
3. [x] Nothing else changed: docs/CHANGELOG.md is the only doc in the diff.
4. [x] No BKL record moved: docs/BACKLOG.md still matches origin/main.

## Log
### Round 1
- Wrote the docs/CHANGELOG.md row and checked docs/BACKLOG.md was untouched.
"""

LONG = "- This line is long enough to count as a substantial line of text."


def garbled(status="STATUS: READY"):
    return TEMPLATE.format(status=status).replace("LOG", LOG)


class Sentinel(job.Refused):
    pass


class BuildMdTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)
        patcher = mock.patch.object(job, "job_dir", return_value=self.dir)
        patcher.start()
        self.addCleanup(patcher.stop)
        # Every job `job create` makes has a worktree; a missing one copies no env files.
        self.job = {"id": "059-example", "stage": "build", "branch": "factory/059-example", "pr": None,
                    "worktree": str(self.dir / "worktree")}

    def write(self, text):
        (self.dir / "build.md").write_text(text)

    def test_garbled_build_md_is_refused_naming_the_line(self):
        text = garbled()
        self.assertIn("docs/CHANGE- Read the spec", text)
        self.assertEqual(job.repeated_line(text)[1], 3)
        self.write(text)
        with mock.patch.object(job, "git", side_effect=AssertionError("git ran before the check")):
            with self.assertRaises(job.Refused) as caught:
                job.advance(self.job, "gate")
        message = str(caught.exception)
        self.assertIn(LOG_LINES[1][:30], message)
        self.assertIn("3 times", message)
        self.assertIn("Write tool", message)

    def test_long_line_is_quoted_to_120_characters(self):
        line = "- " + "x" * 200
        self.write("STATUS: READY\n\n" + "\n".join([line] * 3) + "\n")
        with self.assertRaises(job.Refused) as caught:
            job.advance(self.job, "gate")
        message = str(caught.exception)
        self.assertIn(repr(line[:120] + "..."), message)
        self.assertNotIn(line[:121], message)

    def test_clean_build_md_passes_the_check(self):
        self.assertIsNone(job.repeated_line(CLEAN))
        self.write(CLEAN)
        with mock.patch.object(job, "git", side_effect=Sentinel("reached git")):
            with self.assertRaises(job.Refused) as caught:
                job.advance(self.job, "gate")
        self.assertIsInstance(caught.exception, Sentinel)

    def test_code_blocks_and_tables_are_skipped(self):
        for fence in ("```", "~~~"):
            fenced = f"{fence}sql\n" + "\n".join([LONG] * 3) + f"\n{fence}\n"
            self.assertIsNone(job.repeated_line(fenced))
        table = "\n".join(["| " + LONG + " |"] * 3)
        self.assertIsNone(job.repeated_line(table))
        self.assertEqual(job.repeated_line("\n".join([LONG] * 3)), (LONG, 3))

    def test_short_lines_and_two_repeats_are_allowed(self):
        self.assertIsNone(job.repeated_line("\n".join(["- Short line."] * 5)))
        self.assertIsNone(job.repeated_line("\n".join([LONG] * 2)))
        self.assertEqual(job.repeated_line("\n".join(["  " + LONG] * 3 + [LONG])), (LONG, 4))

    def test_blocked_build_md_is_not_checked(self):
        self.write(garbled("STATUS: BLOCKED"))
        self.job["issue"] = 59

        def write_decision(_job, why):
            (self.dir / "decision.md").write_text(f"ESCALATE\n\n## Why\n{why}\n")

        with mock.patch.object(job, "escalate", side_effect=write_decision) as escalate, \
                mock.patch.object(job, "comment"), mock.patch.object(job, "label"):
            job.advance(self.job, "needs-human")
        escalate.assert_called_once()


if __name__ == "__main__":
    unittest.main()
