"""factory/bin/screenshots: argument handling, the output-directory refusal, the
missing-dependency messages, the token sign-in and the wait for the signed-in
page. Nothing here needs an Altiward server: static pages stand in for the
console's states (console/src/App.tsx)."""

import json
import os
import shutil
import subprocess
import tempfile
import threading
import time
import unittest
from functools import partial
from http.server import BaseHTTPRequestHandler, SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "factory/bin/screenshots"
HAS_NODE = shutil.which("node") is not None
HAS_PLAYWRIGHT = (ROOT / "console/node_modules/playwright").is_dir()
BASE = "http://127.0.0.1:1"


def run(args, script=SCRIPT, env=None):
    full_env = {k: v for k, v in os.environ.items() if k != "NODE_PATH"}
    full_env.update(env or {})
    return subprocess.run(
        ["node", str(script), *args],
        capture_output=True,
        text=True,
        env=full_env,
        timeout=120,
    )


@unittest.skipUnless(HAS_NODE, "node is not installed")
class ScreenshotsTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name).resolve()

    def assert_refused(self, result, code=2):
        self.assertEqual(result.returncode, code, result.stderr)
        self.assertEqual(result.stdout, "")
        lines = result.stderr.strip().splitlines()
        self.assertEqual(len(lines), 1, result.stderr)
        return lines[0]

    def test_help_exits_zero_with_usage(self):
        result = run(["--help"])
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("Usage: factory/bin/screenshots", result.stdout)
        self.assertIn("[--token <console token>]", result.stdout)

    def test_bad_arguments_exit_two_with_one_line(self):
        out = str(self.tmp / "out")
        cases = {
            "no base url": ["--out", out, "/"],
            "ftp base url": ["--base-url", "ftp://x", "--out", out, "/"],
            "no out": ["--base-url", BASE, "/"],
            "no path": ["--base-url", BASE, "--out", out],
            "path without slash": ["--base-url", BASE, "--out", out, "projects"],
            "unknown option": ["--base-url", BASE, "--out", out, "--wait", "/"],
            "token without value": ["--base-url", BASE, "--out", out, "/", "--token"],
            "empty token": ["--base-url", BASE, "--out", out, "--token", " ", "/"],
            "token twice": [
                "--base-url", BASE, "--out", out, "--token", "a", "--token", "b", "/",
            ],
        }
        for name, args in cases.items():
            with self.subTest(name):
                self.assert_refused(run(args))
        self.assertFalse(Path(out).exists())

    def test_out_inside_a_git_tree_is_refused_and_not_created(self):
        repo = self.tmp / "repo"
        repo.mkdir()
        subprocess.run(["git", "init", "-q", str(repo)], check=True)
        for target in (
            repo / "shots",
            repo / "a/b",
            ROOT / "never-created-by-screenshots-test",
        ):
            with self.subTest(target=str(target)):
                reason = self.assert_refused(
                    run(["--base-url", BASE, "--out", str(target), "/"])
                )
                self.assertRegex(reason, r"scratchpad|mktemp -d")
                self.assertFalse(target.exists())

    def test_missing_playwright_says_npm_ci(self):
        fake = self.tmp / "checkout"
        (fake / "factory/bin").mkdir(parents=True)
        (fake / "console").mkdir()
        (fake / "console/package.json").write_text("{}")
        script = fake / "factory/bin/screenshots"
        shutil.copy(SCRIPT, script)
        out = self.tmp / "plain" / "out"
        reason = self.assert_refused(
            run(["--base-url", BASE, "--out", str(out), "/"], script=script), code=1
        )
        self.assertIn("npm ci", reason)

    @unittest.skipUnless(HAS_PLAYWRIGHT, "console/node_modules is not installed")
    def test_missing_chromium_says_playwright_install(self):
        empty = self.tmp / "browsers"
        empty.mkdir()
        reason = self.assert_refused(
            run(
                ["--base-url", BASE, "--out", str(self.tmp / "out"), "/"],
                env={"PLAYWRIGHT_BROWSERS_PATH": str(empty)},
            ),
            code=1,
        )
        self.assertIn("playwright install chromium", reason)


# Static stand-ins for the console's states (console/src/App.tsx).
CHECKING = '<div class="signin" aria-busy="true"></div>'
SIGNIN = (
    '<div class="signin"><form><h1>Sign in</h1>{alert}'
    '<input type="password"></form></div>'
)
APP = '<main class="main"><h1>Macs</h1><p>12 Macs</p></main>'
PAGES = {
    "checking.html": CHECKING,
    "signin.html": SIGNIN.format(alert=""),
    "refused.html": SIGNIN.format(alert='<p role="alert">That token isn\u2019t valid.</p>'),
    "empty.html": '<main class="main"></main>',
    "busy.html": '<main class="main"><h1>Macs</h1><div aria-busy="true">Working</div></main>',
    "text-dots.html": '<main class="main"><h1>Macs</h1><p>Loading...</p></main>',
    "text-ellipsis.html": '<main class="main"><h1>Macs</h1><p>\n  Loading&hellip;\n </p></main>',
    "status.html": '<main class="main"><h1>Done</h1><div role="status">Saved</div></main>',
    "hidden.html": '<main class="main"><h1>Done</h1><p hidden>Loading...</p>'
    '<div aria-busy="true" style="display:none"></div></main>',
    "swap.html": CHECKING
    + "<script>setTimeout(()=>{document.body.innerHTML="
    + repr(APP) + "},300)</script>",
    "swap-busy.html": '<main class="main"><h1>Macs</h1><div aria-busy="true">Working</div></main>'
    "<script>setTimeout(()=>{document.querySelector('div').remove()},300)</script>",
    # Signed in only when the token reached sessionStorage before the page ran.
    "token.html": "<script>document.write(sessionStorage.getItem('altiward.consoleToken') === "
    "'__TOKEN__' ? " + repr(APP) + " : " + repr(SIGNIN.format(alert="")) + ")</script>",
}


@unittest.skipUnless(HAS_NODE and HAS_PLAYWRIGHT, "needs node and console/node_modules")
class ScreenshotsReadyTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name).resolve()
        site = self.tmp / "site"
        site.mkdir()
        for name, html in PAGES.items():
            (site / name).write_text(
                f'<!doctype html><html><head><meta charset="utf-8"></head><body>{html}</body></html>')
        (site / "token-dev.html").write_text(
            (site / "token.html").read_text().replace("__TOKEN__", "dev-console-token-001"))
        (site / "token-other.html").write_text(
            (site / "token.html").read_text().replace("__TOKEN__", "other-token"))

        class Quiet(SimpleHTTPRequestHandler):
            def log_message(self, *args):
                pass

        server = ThreadingHTTPServer(
            ("127.0.0.1", 0), partial(Quiet, directory=str(site))
        )
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        self.base = f"http://127.0.0.1:{server.server_address[1]}"
        self.out = self.tmp / "out"

    def shoot(self, page, timeout_ms, *args, env=None):
        started = time.monotonic()
        result = run(
            ["--base-url", self.base, "--out", str(self.out), *args, f"/{page}"],
            env={"SCREENSHOTS_READY_TIMEOUT_MS": str(timeout_ms), **(env or {})},
        )
        if "Chromium is not installed" in result.stderr:
            self.skipTest("Chromium is not installed")
        return result, time.monotonic() - started

    def assert_failed(self, result):
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertEqual(len(result.stderr.strip().splitlines()), 1, result.stderr)
        self.assertEqual(list(self.out.glob("*.png")), [])
        self.assertFalse((self.out / "browser.txt").exists())
        return result.stderr

    def assert_four_pngs(self, result, stem):
        self.assertEqual(result.returncode, 0, result.stderr)
        for width in (1440, 375):
            for scheme in ("light", "dark"):
                self.assertTrue((self.out / f"{stem}-{width}-{scheme}.png").exists())
        self.assertTrue((self.out / "browser.txt").exists())

    def test_sign_in_check_that_never_ends_times_out(self):
        result, _ = self.shoot("checking.html", 1500)
        err = self.assert_failed(result)
        self.assertIn("/checking.html at 1440px light", err)
        self.assertIn("the sign-in check", err)

    def test_sign_in_screen_fails_at_once_with_its_alert_or_heading(self):
        for page, text in (("refused.html", "That token isn\u2019t valid."), ("signin.html", "Sign in")):
            with self.subTest(page=page):
                result, elapsed = self.shoot(page, 60000)
                err = self.assert_failed(result)
                self.assertIn(f'sign-in screen ("{text}")', err)
                self.assertLess(elapsed, 30)

    def test_empty_main_times_out(self):
        result, _ = self.shoot("empty.html", 1500)
        self.assertIn("an empty page", self.assert_failed(result))

    def test_busy_region_times_out(self):
        result, _ = self.shoot("busy.html", 1500)
        self.assertIn("a busy region (aria-busy)", self.assert_failed(result))

    def test_loading_text_times_out_in_both_spellings(self):
        for page, text in (("text-dots.html", "Loading..."), ("text-ellipsis.html", "Loading\u2026")):
            with self.subTest(page=page):
                result, _ = self.shoot(page, 1500)
                self.assertIn(f'loading text ("{text}")', self.assert_failed(result))

    def test_permanent_status_region_does_not_hold_the_capture(self):
        result, _ = self.shoot("status.html", 1500)
        self.assert_four_pngs(result, "status-html")

    def test_hidden_loading_signals_do_not_hold_the_capture(self):
        result, _ = self.shoot("hidden.html", 1500)
        self.assert_four_pngs(result, "hidden-html")

    def test_sign_in_check_or_busy_region_replaced_by_content_writes_pngs(self):
        for page in ("swap", "swap-busy"):
            with self.subTest(page=page):
                result, _ = self.shoot(f"{page}.html", 20000)
                self.assert_four_pngs(result, f"{page}-html")

    def test_development_token_is_set_before_the_page_runs(self):
        result, _ = self.shoot("token-dev.html", 5000)
        self.assert_four_pngs(result, "token-dev-html")

    def test_token_option_and_environment_replace_the_development_token(self):
        result, _ = self.shoot("token-other.html", 5000)
        self.assertIn("sign-in screen", self.assert_failed(result))
        result, _ = self.shoot("token-other.html", 5000, "--token", "other-token")
        self.assert_four_pngs(result, "token-other-html")
        for png in self.out.glob("*.png"):
            png.unlink()
        result, _ = self.shoot("token-other.html", 5000, env={"FACTORY_CONSOLE_TOKEN": "other-token"})
        self.assert_four_pngs(result, "token-other-html")


if __name__ == "__main__":
    unittest.main()
