"""factory/dashboard.html: board first, one pass at a time, finished jobs fetched once.

Serves a synthetic factory site (jobs/<id>/job.json and round files) with a
request-logging server and drives the page in headless Chromium through a short
node script. The assertions are made here, from the request log and the DOM
samples the script prints.

The script starts each poll pass itself, through the page's test hook
(window.__factoryNextPass), and the tests count finished passes instead of
seconds, so machine load changes how long a run takes and not what it sees.
One budget (BUDGET_S) is the only time limit; it catches a hang."""

import json
import re
import shutil
import subprocess
import tempfile
import threading
import time
import unittest
from collections import Counter
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
HAS_NODE = shutil.which("node") is not None
HAS_PLAYWRIGHT = (ROOT / "console/node_modules/playwright").is_dir()
# The only time limit: every wait in a test shares it, and it exists to catch a hang. The
# browser's own cap is longer, so it outlives every wait the test makes.
BUDGET_S = 300
DRIVER_CAP_S = BUDGET_S + 30

DRIVER = r"""
const { createRequire } = require('module')
const path = require('path')
const { chromium } = createRequire(path.join(process.argv[2], 'console', 'package.json'))('playwright')
const [url, capMs, optionsJson] = process.argv.slice(3)
const options = JSON.parse(optionsJson || '{}')
;(async () => {
  let browser
  try { browser = await chromium.launch({ headless: true }) } catch (e) {
    if (/Executable doesn't exist/i.test(e.message)) { console.error('Chromium is not installed'); process.exit(3) }
    throw e
  }
  const page = await browser.newPage()
  // The hook only records the pass the page hands over; this script starts it, so a pass
  // starts only once the page has chained it after the previous pass finished.
  await page.addInitScript(() => performance.setResourceTimingBufferSize(5000))
  if (!options.nohook) {
    await page.addInitScript(() => {
      window.__finished = 0
      window.__pending = null
      window.__factoryNextPass = (pass) => { window.__pending = pass; window.__finished += 1 }
    })
  }
  await page.goto(url)
  const samples = []
  const t0 = Date.now()
  const listings = () => page.evaluate(() =>
    performance.getEntriesByType('resource').filter((e) => new URL(e.name).pathname === '/jobs/').length)
  let released = false
  let focusT = null
  let listingsAtFocus = 0
  let last = null
  let settled = 0
  // With options, the run waits for the states it asserts instead of for a time: it releases the
  // held round files once the board is up without chips, focuses a card once every chip is in,
  // and stops two passes after that. capMs is only the cap.
  while (Date.now() - t0 < Number(capMs)) {
    const finished = await page.evaluate(() => window.__finished || 0)
    // Report the finished passes and learn how many the test lets start, and whether it is done.
    const ctl = await (await fetch(new URL(`/__ctl?finished=${finished}`, url))).json()
    // Let the redraw after a finished pass land before it is sampled.
    if (finished !== settled || ctl.done) {
      await page.evaluate(() => new Promise((r) => requestAnimationFrame(() => requestAnimationFrame(r))))
      settled = finished
    }
    if (options.release && !released && last && last.cardCount >= options.cards
        && last.status.startsWith('Updated') && last.chipCount === 0) {
      // From node: the page's own six connections are all held by round files.
      await fetch(new URL('/__release', url))
      released = true
    }
    if (options.focus && focusT === null && last && last.chipCount >= options.chips) {
      const ok = await page.evaluate((id) => {
        const el = document.querySelector(`.card[data-job="${id}"]`)
        if (el) el.focus()
        return !!el
      }, options.focus)
      if (ok) { focusT = Date.now() - t0; listingsAtFocus = await listings() }
    }
    if (focusT !== null && last.listings >= listingsAtFocus + 2) break
    const s = await page.evaluate(() => ({
      status: document.getElementById('status').textContent,
      statusClass: document.getElementById('status').className,
      active: document.activeElement?.dataset?.job || null,
      finished: window.__finished || 0,
      cards: Object.fromEntries([...document.querySelectorAll('.card')].map((c) => [c.dataset.job, {
        col: [...c.closest('.col').parentElement.children].indexOf(c.closest('.col')),
        chips: c.querySelectorAll('.chip').length,
        pending: c.querySelectorAll('.chip.wait, .chip:not(.PASS):not(.CHANGES):not(.FAIL)').length,
      }])),
    }))
    s.t = Date.now() - t0
    s.cardCount = Object.keys(s.cards).length
    s.chipCount = Object.values(s.cards).reduce((n, c) => n + c.chips, 0)
    s.listings = await listings()
    last = s
    samples.push(s)
    if (ctl.done) break
    // Start the recorded pass only once the state its predecessor left has been sampled.
    if (s.finished === finished && finished < ctl.allow) {
      await page.evaluate(() => {
        const pass = window.__pending
        window.__pending = null
        if (pass) pass()
      })
    }
    await page.waitForTimeout(100)
  }
  // The browser's own clock for when each request began and its last byte arrived: the server
  // stamps a response's end a little after the browser has it, which load can stretch.
  const timing = await page.evaluate(() => performance.getEntriesByType('resource')
    .map((e) => ({ path: new URL(e.name).pathname, start: e.startTime, end: e.responseEnd }))
    .filter((e) => e.path.startsWith('/jobs/')))
  await browser.close()
  console.log(JSON.stringify({ samples, focusT, released, timing }))
})().catch((e) => { console.error(e.stack); process.exit(1) })
"""


def job_json(job_id, stage, round_=1, **extra):
    data = {
        "id": job_id,
        "title": f"Job {job_id}",
        "stage": stage,
        "round": round_,
        "issue": int(job_id[:3]),
        "cost_usd": 1.5,
        "started": "2026-12-01T10:00:00Z",
        "ended": "2026-12-01T11:00:00Z",
        "agents": {"reviewers": {"code": "x", "ux": "y"}},
    }
    data.update(extra)
    return json.dumps(data)


class Handler(SimpleHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        site = self.server.site
        start = time.monotonic()
        entry = {"path": self.path, "start": start, "end": None, "status": None}
        with site.lock:
            site.log.append(entry)
            hold = next(
                (s for p, s in site.holds.items() if re.search(p, self.path)), 0
            )
            fail = self.path in site.fail_once
            site.fail_once.discard(self.path)
        if self.path == "/__release":
            site.released.set()
            self.send_response(200)
            self.send_header("Content-Length", "0")
            self.end_headers()
            entry["end"] = time.monotonic()
            return
        if self.path.startswith("/__ctl"):
            site.finished = int(self.path.split("=")[1])
            body = json.dumps(
                {"allow": site.allow, "done": site.done.is_set()}
            ).encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            entry["end"] = time.monotonic()
            return
        if hold:
            if site.wait_for_release:
                site.released.wait()
            time.sleep(hold)
        try:
            if fail:
                entry["status"] = 500
                self.send_error(500)
            else:
                super().do_GET()
                if entry["status"] is None:
                    entry["status"] = 200
        finally:
            entry["end"] = time.monotonic()

    def send_response(self, code, message=None):
        for entry in reversed(self.server.site.log):
            if entry["path"] == self.path and entry["end"] is None:
                entry["status"] = code
                break
        super().send_response(code, message)


class Server(ThreadingHTTPServer):
    # The default backlog of 5 refuses connections when the page opens six at once on a busy machine.
    request_queue_size = 128


class Site:
    def __init__(self, directory):
        self.dir = directory
        self.lock = threading.Lock()
        self.log = []
        self.holds = {}
        self.fail_once = set()
        self.released = threading.Event()
        self.done = threading.Event()
        self.wait_for_release = False
        # Passes the driver may let finish in all, and how many it says have finished.
        self.allow = 10**9
        self.finished = 0

    def write(self, rel, text):
        path = self.dir / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_name(path.name + ".tmp")
        tmp.write_text(text)
        tmp.replace(path)

    def requests(self, pattern):
        with self.lock:
            return [e for e in self.log if re.search(pattern, e["path"])]


@unittest.skipUnless(HAS_NODE and HAS_PLAYWRIGHT, "needs node and console/node_modules")
class FactoryDashboardTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        tmp_path = Path(tmp.name).resolve()
        directory = tmp_path / "site"
        directory.mkdir()
        shutil.copy(ROOT / "factory/dashboard.html", directory / "dashboard.html")
        shutil.copytree(ROOT / "factory/brand", directory / "brand")
        (tmp_path / "driver.js").write_text(DRIVER)
        self.driver = tmp_path / "driver.js"
        self.site = Site(directory)
        self.build_jobs()
        server = Server(
            ("127.0.0.1", 0), partial(Handler, directory=str(directory))
        )
        server.site = self.site
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        self.url = f"http://127.0.0.1:{server.server_address[1]}/dashboard.html"
        self.proc = None
        # Registered last, so it runs first: no handler thread is left waiting, and a driver the
        # test did not finish with is stopped.
        self.addCleanup(self.stop_driver)
        self.addCleanup(self.site.released.set)

    def stop_driver(self):
        if self.proc and self.proc.poll() is None:
            self.proc.kill()
            self.proc.communicate()

    def build_jobs(self):
        w = self.site.write

        def job(job_id, stage, round_=1, **extra):
            w(f"jobs/{job_id}/job.json", job_json(job_id, stage, round_, **extra))

        def passed(job_id, n):
            w(f"jobs/{job_id}/round-{n}/checks.md", "GATE: PASS\n")
            w(f"jobs/{job_id}/round-{n}/review-code.md", "VERDICT: PASS\n")
            w(f"jobs/{job_id}/round-{n}/review-ux.md", "VERDICT: PASS\n")

        job("001-merged-two-rounds", "merged", 2)
        w("jobs/001-merged-two-rounds/round-1/checks.md", "GATE: FAIL\n")
        passed("001-merged-two-rounds", 2)
        job("002-merged", "merged")
        passed("002-merged", 1)
        job("003-rejected", "rejected")
        w("jobs/003-rejected/round-1/checks.md", "GATE: FAIL\n")
        job("004-merged-missing-checks", "merged")
        (self.site.dir / "jobs/004-merged-missing-checks/round-1").mkdir()
        job("005-merged-flaky", "merged")
        passed("005-merged-flaky", 1)
        job("006-live-review", "review", 2)
        w("jobs/006-live-review/round-1/checks.md", "GATE: FAIL\n")
        w("jobs/006-live-review/round-2/checks.md", "GATE: PASS\n")
        job("007-live-build", "build")
        (self.site.dir / "jobs/007-live-build/round-1").mkdir()
        for n in (8, 9, 10):
            job_id = f"{n:03d}-merged"
            job(job_id, "merged")
            passed(job_id, 1)

    def drive(self, options=None, script=None):
        """Run the driver; script (if any) edits the site between passes with wait_for."""
        args = ["node", str(self.driver), str(ROOT), self.url, str(DRIVER_CAP_S * 1000)]
        args.append(json.dumps(options or {}))
        self.deadline = time.monotonic() + BUDGET_S
        self.proc = subprocess.Popen(
            args, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True
        )
        if script:
            try:
                script()
            finally:
                self.site.done.set()
        out, err = self.proc.communicate(timeout=DRIVER_CAP_S + 60)
        self.check_driver(self.proc.returncode, err)
        self.run = json.loads(out)
        return self.run["samples"]

    def check_driver(self, code, err):
        if code == 3:
            self.skipTest("Chromium is not installed")
        self.assertEqual(code, 0, f"the driver exited with code {code}: {err}")

    def wait_for(self, condition, what):
        """Wait, in finished passes or sampled states, until the budget runs out."""
        while not condition():
            code = self.proc.poll()
            if code is not None:
                self.check_driver(code, self.proc.communicate()[1])
                self.fail(f"the driver exited with code {code} while waiting for {what}")
            if time.monotonic() > self.deadline:
                self.proc.terminate()
                err = self.proc.communicate()[1]
                self.fail(
                    f"timed out after {BUDGET_S} s waiting for {what}: "
                    f"{self.site.finished} passes seen finished, the driver was still running; "
                    f"stderr: {err!r}"
                )
            time.sleep(0.05)

    def listings(self):
        return sorted(self.site.requests(r"^/jobs/$"), key=lambda e: e["start"])

    def test_board_first_concurrent_and_quiet(self):
        # Round files wait for the driver to see the board without chips, then take 0.5 s each.
        self.site.holds[r"/round-\d+/"] = 0.5
        self.site.wait_for_release = True
        samples = self.drive(
            {"release": True, "cards": 10, "focus": "002-merged", "chips": 26}
        )
        self.assertTrue(self.run["released"], "the board never showed without chips")
        self.assertIsNotNone(self.run["focusT"], "the chips never all arrived")

        # The cards and the status line are in before any chip is drawn.
        first = next(s for s in samples if len(s["cards"]) == 10)
        self.assertTrue(first["status"].startswith("Updated"), first["status"])
        self.assertEqual(sum(c["chips"] for c in first["cards"].values()), 0)
        self.assertTrue(
            all(not s["status"].startswith("Connecting") for s in samples if s["cards"])
        )

        # Round files for different jobs are in flight at once.
        rounds = [
            e for e in self.site.requests(r"/round-\d+/") if e["end"] is not None
        ]
        overlapping = {
            (a["path"].split("/")[2], b["path"].split("/")[2])
            for a in rounds
            for b in rounds
            if a["path"].split("/")[2] != b["path"].split("/")[2]
            and a["start"] < b["end"]
            and b["start"] < a["end"]
        }
        self.assertTrue(overlapping, "no two jobs' round files were in flight together")

        # A pass never starts while the previous pass's requests are open. Times are the
        # browser's: the server's request end can lag the browser's receipt under load.
        timing = self.run["timing"]
        starts = [t for t in timing if t["path"] == "/jobs/"]
        self.assertGreaterEqual(len(starts), 3)
        for listing in starts:
            for e in timing:
                if e is not listing and e["start"] < listing["start"]:
                    self.assertLessEqual(
                        e["end"], listing["start"] + 1, f"{e['path']} overlaps a pass"
                    )

        # Chips never disappear, and a focused card keeps focus.
        seen = {}
        for s in samples:
            for job_id, card in s["cards"].items():
                self.assertGreaterEqual(card["chips"], seen.get(job_id, 0), job_id)
                seen[job_id] = card["chips"]
        self.assertGreater(sum(seen.values()), 0)
        # The driver stopped two passes after it focused the card.
        after = [s for s in samples if s["t"] > self.run["focusT"]]
        self.assertGreaterEqual(after[-1]["listings"] - after[0]["listings"], 1)
        self.assertTrue(all(s["active"] == "002-merged" for s in after))

    def test_finished_jobs_once_failures_retried_live_refreshed(self):
        flaky = "/jobs/005-merged-flaky/round-1/checks.md"
        self.site.fail_once.add(flaky)
        w = self.site.write
        bad_path = "jobs/008-merged/job.json"
        good = job_json("008-merged", "merged")

        broke = []

        def passes_finished(n):
            # The driver starts only the passes allowed; edits are made once they have finished,
            # while the next pass is waiting to be started.
            self.site.allow = n
            self.wait_for(lambda: self.site.finished >= n, f"{n} passes to finish")

        def script():
            passes_finished(3)
            w(bad_path, "{not json")
            broke.append(time.monotonic())
            passes_finished(5)
            w(bad_path, good)
            broke.append(time.monotonic())
            w("jobs/007-live-build/job.json", job_json("007-live-build", "review"))
            w("jobs/007-live-build/round-1/checks.md", "GATE: PASS\n")
            passes_finished(8)

        self.site.allow = 3
        samples = self.drive({"until_done": True}, script)

        # Missing round files (004-merged-missing-checks, 006-live-review reviews, 007-live-build)
        # are skipped via the round directory listing instead of logging 404s.
        not_found = [e["path"] for e in self.site.log if e["status"] == 404]
        self.assertEqual(not_found, [], f"unexpected 404s: {not_found}")

        # Finished jobs: every round file once, missing checks included; a 500 is retried.
        for job_id, rounds in (
            ("001-merged-two-rounds", (1, 2)),
            ("002-merged", (1,)),
            ("003-rejected", (1,)),
            ("004-merged-missing-checks", (1,)),
            ("009-merged", (1,)),
        ):
            for n in rounds:
                with self.subTest(job=job_id, round=n):
                    reqs = self.site.requests(rf"^/jobs/{job_id}/round-{n}/")
                    self.assertTrue(reqs)
                    counts = Counter(e["path"] for e in reqs)
                    self.assertEqual(set(counts.values()), {1}, counts)
        self.assertEqual(len(self.site.requests(re.escape(flaky) + "$")), 2)
        self.assertEqual(
            len(self.site.requests(r"^/jobs/005-merged-flaky/round-1/review-code")), 1
        )

        # Live jobs: the current round is requested on every pass.
        # Passes that read the broken job.json stop before the round files.
        passes = [e for e in self.listings() if not broke[0] <= e["start"] < broke[1]]
        self.assertGreaterEqual(len(passes), 4)
        live = self.site.requests(r"^/jobs/006-live-review/round-2/checks.md")
        self.assertGreaterEqual(len(live), len(passes) - 2)

        # A failed pass shows the error and a later pass recovers.
        errors = [s for s in samples if "error" in s["statusClass"]]
        self.assertTrue(errors, "no error state shown")
        recovered = [
            s
            for s in samples
            if s["t"] > errors[0]["t"] and s["status"].startswith("Updated")
        ]
        self.assertTrue(recovered, "status never recovered")

        # The live job's card moves and its chip appears on a later pass.
        before = next(s for s in samples if "007-live-build" in s["cards"])
        moved = next(
            s
            for s in samples
            if s["cards"].get("007-live-build", {}).get("col") not in (None, before["cards"]["007-live-build"]["col"])
            and s["cards"]["007-live-build"]["chips"] > 0
        )
        self.assertIsNotNone(moved)

    def test_page_chains_passes_on_its_own_timer(self):
        # No hook: the page schedules the next pass itself, 2 seconds after the last request ends
        # (times are the browser's, since the server's request end can lag the browser's).
        def script():
            self.wait_for(lambda: len(self.listings()) >= 2, "two passes")

        self.drive({"until_done": True, "nohook": True}, script)
        timing = self.run["timing"]
        second = sorted(t["start"] for t in timing if t["path"] == "/jobs/")[1]
        gap = (second - max(t["end"] for t in timing if t["start"] < second)) / 1000
        self.assertGreaterEqual(gap, 1.9)


if __name__ == "__main__":
    unittest.main()
