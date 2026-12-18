"""factory/bin/job queue warns about unshipped tooling only for the checkout's own changes."""

import importlib.machinery
import importlib.util
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
GIT = ["git", "-c", "user.name=Factory Test", "-c", "user.email=factory-test@example.invalid",
       "-c", "commit.gpgsign=false", "-c", "init.defaultBranch=main", "-c", "core.hooksPath=/dev/null"]


def load_job():
    path = ROOT / "factory/bin/job"
    loader = importlib.machinery.SourceFileLoader("factory_job", str(path))
    spec = importlib.util.spec_from_loader("factory_job", loader)
    module = importlib.util.module_from_spec(spec)
    loader.exec_module(module)
    return module


job = load_job()


def git(cwd, *args):
    return subprocess.run([*GIT, *args], cwd=cwd, check=True, capture_output=True, text=True).stdout


class ToolingWarningTests(unittest.TestCase):
    """A bare origin with `main`, and a clone on branch `dev` with `origin/main` fetched."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        origin = self.root / "origin.git"
        git(self.root, "init", "--bare", str(origin))
        self.clone = self.root / "clone"
        git(self.root, "clone", "-q", str(origin), str(self.clone))
        git(self.clone, "checkout", "-q", "-b", "main")
        self.commit({"scripts/a.sh": "a\n", "scripts/b.sh": "b\n", "README.md": "readme\n"}, "Initial commit")
        git(self.clone, "push", "-q", "origin", "main")
        git(self.clone, "checkout", "-q", "-b", "dev")
        for patcher in (mock.patch.dict(job.CONFIG, {"tooling_paths": ["scripts", "AGENTS.md"]}),
                        mock.patch.object(job, "BASE", "main")):
            patcher.start()
            self.addCleanup(patcher.stop)

    def commit(self, files, subject):
        for name, text in files.items():
            path = self.clone / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text)
            git(self.clone, "add", name)
        git(self.clone, "commit", "-q", "-m", subject)

    def on_base(self, files, subject):
        """Commit to origin's main from the clone, then go back to dev with origin/main fetched."""
        git(self.clone, "checkout", "-q", "main")
        self.commit(files, subject)
        git(self.clone, "push", "-q", "origin", "main")
        git(self.clone, "checkout", "-q", "dev")
        git(self.clone, "fetch", "-q", "origin")

    def merge_base_in(self, subject):
        git(self.clone, "merge", "-q", "--no-ff", "-m", subject, "origin/main")

    def warning(self):
        return job.unshipped_tooling(cwd=self.clone)

    def test_only_merges_of_the_base_give_no_warning(self):
        self.on_base({"scripts/b.sh": "b2\n"}, "Base changes b")
        self.merge_base_in("Merge origin/main into dev")
        self.on_base({"scripts/a.sh": "a2\n"}, "Base changes a")
        self.merge_base_in("Merge origin/main into dev again")
        self.assertEqual(self.warning(), "")

    def test_a_tooling_commit_is_named_and_the_merge_of_the_base_is_not(self):
        self.commit({"scripts/a.sh": "a on dev\n"}, "Dev changes a")
        self.on_base({"scripts/b.sh": "b on main\n"}, "Base changes b")
        self.merge_base_in("Merge origin/main into dev")
        warning = self.warning()
        self.assertIn("Dev changes a", warning)
        self.assertNotIn("Merge origin/main into dev", warning)
        self.assertEqual(len(warning.splitlines()), 1)

    def test_a_configured_claude_path_is_watched(self):
        job.CONFIG["tooling_paths"] = ["scripts", ".claude"]
        self.commit({".claude/agents/builder.md": "agent\n"}, "Add a builder agent")
        self.assertIn("Add a builder agent", self.warning())

    def test_commits_outside_the_tooling_paths_give_no_warning(self):
        self.commit({"README.md": "new readme\n"}, "Change the readme")
        self.commit({"rct-web/src/page.ts": "page\n"}, "Add a page")
        self.assertEqual(self.warning(), "")

    def test_a_change_the_base_has_by_squash_and_dev_has_merged_gives_no_warning(self):
        self.commit({"scripts/a.sh": "a shipped\n"}, "Dev changes a")
        self.on_base({"scripts/a.sh": "a shipped\n"}, "Ship dev (#1)")
        self.merge_base_in("Merge origin/main into dev")
        self.assertEqual(self.warning(), "")

    def test_no_base_ref_or_no_repository_gives_no_warning(self):
        bare = self.root / "no-remote"
        git(self.root, "init", "-q", str(bare))
        (bare / "scripts").mkdir()
        (bare / "scripts/a.sh").write_text("a\n")
        git(bare, "add", "scripts/a.sh")
        git(bare, "commit", "-q", "-m", "Only commit")
        self.assertEqual(job.unshipped_tooling(cwd=bare), "")
        plain = self.root / "not-a-repo"
        plain.mkdir()
        self.assertEqual(job.unshipped_tooling(cwd=plain), "")


if __name__ == "__main__":
    unittest.main()
