"""factory/bin/job adds up a job's cost from its subagents' transcripts, finding
the prompt even when a transcript opens with an entry that carries no message."""

import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from test_factory_ci_gate import load_job

job = load_job()

MODEL = "claude-test-model"
PRICES = {MODEL: {"input": 1.0, "output": 1.0, "cache_write_5m": 0.0,
                  "cache_write_1h": 0.0, "cache_read": 0.0}}


class CostTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)
        self.subagents = self.tmp / "projects/session/subagents"
        self.subagents.mkdir(parents=True)
        self.jobs = self.tmp / "jobs"
        patches = [
            mock.patch.object(job, "transcripts_dir", lambda: self.tmp / "projects"),
            mock.patch.object(job, "JOBS", self.jobs),
            mock.patch.dict(job.CONFIG, {"prices_usd_per_mtok": PRICES}),
        ]
        for p in patches:
            p.start()
            self.addCleanup(p.stop)
        self.job = {"id": "071-example"}
        self.needle = f"Job folder: {job.job_dir(self.job['id'])}/"

    def write(self, name, entries):
        path = self.subagents / f"agent-{name}.jsonl"
        path.write_text("".join(json.dumps(e) + "\n" for e in entries))

    def prompt(self, text):
        return {"type": "user", "message": {"role": "user", "content": text}}

    def reply(self, msg_id, tokens):
        return {"type": "assistant", "message": {
            "id": msg_id, "model": MODEL,
            "usage": {"input_tokens": tokens, "output_tokens": 0}}}

    def test_counts_a_transcript_whose_prompt_names_the_job(self):
        self.write("a", [self.prompt(self.needle + " Go."), self.reply("m1", 1_000_000)])
        self.assertAlmostEqual(job.cost_usd(self.job), 1.0)

    def test_finds_the_prompt_after_an_attachment_line(self):
        attachment = {"type": "attachment", "attachment": {"kind": "context"}}
        self.write("a", [attachment, self.prompt(self.needle + " Go."),
                         self.reply("m1", 2_000_000)])
        self.assertAlmostEqual(job.cost_usd(self.job), 2.0)

    def test_skips_transcripts_for_other_jobs_and_ones_with_no_message(self):
        self.write("other", [self.prompt("Job folder: /elsewhere/ Go."), self.reply("m1", 5)])
        self.write("bare", [{"type": "attachment"}])
        self.write("empty", [])
        self.assertEqual(job.cost_usd(self.job), 0.0)


if __name__ == "__main__":
    unittest.main()
