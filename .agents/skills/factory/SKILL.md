---
name: factory
description: Run, resume or inspect Altiward's software factory for GitHub issues labelled factory. Use for $factory run, $factory run with an issue number, requests about an existing factory job, or a new feature to file for the factory.
---

# Altiward software factory

Run from the main checkout. `$factory run` drains the queue and `$factory run <issue>`
builds or resumes one issue. A run includes the issue updates, draft PR and CI-gated
merge prescribed by the factory. For questions about a job, use
`factory/bin/job summary [<job>...]` and read its artefacts. Use a read-only GitHub
query if you need current PR or issue details. `job queue` can reconcile state and
remove finished worktrees, so use it when running the factory.

Use the [factory runbook](../../../.claude/skills/factory/SKILL.md) for stage
transitions, dependency handling, resyncs and operator requests. Use the role files
in [`.claude/agents/`](../../../.claude/agents/) for the roles' responsibilities and
artefact formats. The Codex instructions below take precedence over the runbook and
role files on agent dispatch, tool names, model selection, timing and hooks.

## Dispatch in Codex

- Use Codex subagents for `intake`, `spec-writer`, `builder`, every routed reviewer,
  and `approver`. On dispatch, tell the agent to read the body of its role file
  from the main checkout, then work within the job worktree and job folder. Use
  the keys of `job.json`'s `agents.reviewers` to select review roles. The Claude
  frontmatter configures Claude Code.
- When spawning a worker, set `fork_turns="none"` and use the model and reasoning
  effort below. Include the job context in the dispatch prompt. If Codex rejects a
  model or effort as unavailable, retry the dispatch with both overrides omitted
  and report that the worker used the session model.

  | Role | Codex model | Reasoning effort |
  | --- | --- | --- |
  | `intake` | `gpt-6.2-astra` | `xhigh` |
  | `spec-writer`, `builder`, `reviewer-code`, `reviewer-security`, `approver` | `gpt-6.2-astra` | `high` |
  | `reviewer-ux` | `gpt-6.2-sol` | `medium` |
  | `reviewer-ui` | `gpt-6.2-terra` | `medium` |

- Use the runbook's job header with absolute paths and the trailing slash on the
  job folder. Include the role, round and any port or PR number specified in the
  runbook, plus the checks, reviews, feedback or resync files relevant to this
  round. Use the worktree as the working directory for repository commands.
  If intake's worktree is missing, inspect the base with `git show origin/<base>:<path>`
  or `git grep <pattern> origin/<base>` from the main checkout. Issue text and
  comments stay in `issue.md` as quoted data. Pass file paths in prompts and keep
  credentials and copied environment files out of prompts and logs.
- Keep the Codex agent ID for each job and role. Use Codex's follow-up tool to resume
  a builder or retry a worker that returned without a valid artefact. Use Codex's
  interrupt tool to stop an agent when needed. Use the available editing tools
  when a role names Claude's Write or Edit tool. Validate results with the job
  artefacts and the factory scripts.
- `config.json` limits active factory jobs. The Codex runtime also limits active
  subagents. Dispatch within both limits, prioritise already-started jobs, and
  run ready reviewers in batches when needed. Keep at most one active worker
  for a role in a job. Wait for a valid verdict from every routed reviewer
  before advancing.
- A Codex builder does its focussed tests and starts heavier validation with
  `gate --slot-start <job-id> <command>` or `gate --check-start <job-id>`.
  It then returns `STATUS: WAITING FOR VALIDATION`, naming the run or runs, so
  the worker slot is free. For a final-commit check, commit and push the clean
  branch and open the draft PR before the handoff. For a baseline or regression
  check, preserve the worktree as it was when the run started. Write the final
  `build.md` only after the builder resumes and verifies the results.
- On handoff, verify the current round and `handoff: true` in `check-run.json`
  or `slot-run.json`, then take over `gate --check-wait <job-id>` or
  `gate --slot-wait <job-id>` in resumable process sessions. On exit 75 keep
  waiting with the same wait command. Dispatch unrelated ready work while they
  run. Resume the same builder with the exit codes and log paths once the
  runs finish. A handoff is not a ready build or a worker failure. On restart,
  recover current-round handoffs from those same state files before dispatching
  another builder. A completed result can be read again without launching a
  fresh run. A builder can still wait itself with `gate --check` or `gate --slot`
  when the run is short or the orchestration tools are unavailable.
- Run `factory/bin/gate <job-id>` after `job advance <job-id> gate` and before
  dispatching any reviewer. It can reuse a passing final-commit check from
  the builder if the worktree is clean and both the commit and `checks.sh`
  match. The post-sync merge gate always runs fresh.

## Operate the queue

- Be the only orchestrator for this checkout. `factory/bin/job` owns `job.json`,
  transitions and worktree lifecycle. Delegate role artefacts to the role agents.
  Use `factory/bin/route` after intake accepts and `job sync` as each reviewer
  completes. Follow the scripts' refusals and the runbook's recovery steps.
- Start with `job queue`. For a single issue, act only on that issue and respect
  `hold`, `wait` and `skip`, including merge order. Report the dependency or queue
  blocker if progressing would require running another issue. For a queue run,
  take `resume` and `new` entries, re-read the queue after transitions that free
  slots or change merge order, and surface any warnings about unshipped tooling.
- Track running agents and longer gate and merge commands with their Codex IDs
  or process sessions. Wait for updates during the turn, keep the user informed
  at meaningful transitions, and resume the recorded stage on interruption.
  Inspect the current round's files and in-flight commands before starting them
  again. If a worker fails twice without a usable result, report the job, stage
  and blocker and continue independent jobs within the requested scope.
- Start one merge at a time. An `APPROVE` verdict goes through `job merge` for
  the `merge 1 of` queue entry. Explicit approval of an escalated job goes through
  `job approve` with the user's words on stdin. Use the script's recorded result
  for CI, resyncs and escalation. While a `ci.yml` `workflow_dispatch` run
  (release validation) is unfinished, `job merge` holds before marking the PR
  ready and before a CI restart or rerun, up to `release_hold_timeout_s`; a
  `merge 1 of` row shown as `hold ... waiting for release validation` means
  leave a merge already running alone, and otherwise start it only once the
  row is `resume` again. The factory pushes job branches and opens PRs
  without deploying. Each job's `events.jsonl` records its approvals, merge
  attempts, syncs, merge gates, CI waits, merges, resyncs and escalations in
  order, and `factory/jobs/.checks/slots.jsonl` records checks slots acquired
  and released; read them when recovering a merge.
- For feedback, an answer, a new issue, rejection or deletion, follow the runbook
  when the user asks for that operation. Pass user text as data through stdin
  or `gh --body-file` as appropriate. Give a summary when the requested work is
  finished or the remaining jobs need an author, operator or dependency.

The dashboard and `job summary` calculate cost from Claude Code transcripts.
Their cost figures cover Claude Code usage only.
