# Working in this repo

Altiward: a Swift Mac agent plus a Go backend and React console for overseeing Mac admin
rights, open source under Apache 2.0. It works alongside SAP Privileges: Privileges grants
admin, and Altiward watches and enforces it. Altiward never grants admin itself.
The Altiward agent is what the package built from `agent/` installs on a Mac: the
`altiward-agent` daemon and `altiward-hook`, Privileges' post-change hook, which share the
`AltiwardCore` library.
Start with README.md; the agent's trust model is in agent/README.md (Design notes).

## Commands

- `make test`: Swift, Go and console unit tests (run `make console-install` once first).
  `make test-db`: adds the Postgres store suite (Docker).
- `make lint`: gofmt + go vet, and `make changelog-check`. CI runs them, `go test -race`,
  the console build, `make notices-check`, `make package package-verify` and `scripts/test-upgrade.sh`
  (`make test-upgrade` locally: installs a release in Docker and upgrades it).
- Admins set everything in `.env`: a new server setting gets a `${VAR:-}` line in
  `deploy/compose/compose.yaml` and an entry in `env.example`, so nobody edits
  `compose.yaml` and `upgrade.sh` can replace it. If a new server can't start without
  it, also set it in `deploy/azure/main.bicep`; optional settings are set on the
  container app after it's deployed (`deploy/azure/README.md`).
- `deploy/azure/azuredeploy.json`, which the Deploy to Azure button deploys, is compiled
  from `main.bicep`: after changing either it or its `Caddyfile`, run `make azure-template`
  (the Bicep version the Makefile names) and commit both. CI checks they match, and
  `scripts/test-azure-proxy.sh` checks the console allowlist.
- Releases: tag `agent-vX.Y.Z` for the signed agent package (`release-agent.yml`), and
  `server-vX.Y.Z` for the signed server image and deployment bundle (`release-server.yml`),
  or `server-vX.Y.Z-rc.N` for a server release candidate. Semantic versions, a minor about
  quarterly: support and agent compatibility count the last two minors, which gives sites
  about six months on a version.
  Both refuse a version without a dated section in `CHANGELOG.md`, which
  `scripts/changelog.sh release` writes from `changelog.d/`. A server tag also needs
  `scripts/azure-template.sh` run for its version. Steps: [docs/releasing.md](docs/releasing.md).
- **Changelog: add a fragment, never edit `CHANGELOG.md`.** Each user-facing change gets
  its own file, `changelog.d/<server|agent>/<name>.<upgrade-order|breaking|security|changes>.md`,
  in the pull request that makes it ([changelog.d/README.md](changelog.d/README.md)).
  Pull requests that all add a line to `CHANGELOG.md` conflict with each other; separate
  files never do. Only a release PR writes `CHANGELOG.md`, and `make changelog-check`
  fails on an undated section there.
- `make notices`: regenerates `THIRD_PARTY_NOTICES.md`. Run it after adding, removing or
  upgrading a Go module or a console production dependency, and commit the result.
- `make brand-sync` refreshes the console's exported SVGs; `make brand-check` checks them.
- `make run-api` + `make console-seed` + `make console-dev`: a local stack with demo data.
- `make docs-screenshots`: regenerates the install guide's console pictures in
  `docs/images/install/`, light and dark, from the seed (run
  `npx --prefix console playwright install chromium` once). Rerun it when a console change
  alters a pictured screen.
- `make site-screenshots SITE=../altiward.com`: regenerates the console pictures in that
  altiward.com checkout's `images/`, light and dark with their WebP copies, and the README's
  `docs/images/console-overview.png`, from `dev/seed-site.mjs`'s larger example organisation
  (needs `cwebp`). Rerun it when a release changes a pictured screen, and check the site's
  alt text and captions against the new pictures.
- `make app-icon`: rebuilds `agent/packaging/AppIcon.icns`, the Installer backgrounds in
  `agent/packaging/installer/` and the square avatar (`altiward-avatar.png`, the GitHub
  organisation's picture) from the brand SVGs in `assets/brand/`. It also renders
  this repository's 1280x640 GitHub social preview, `docs/brand/social-altiward.png`
  (`scripts/brand/render-social.swift` renders the forwarder's and SIEM's too; see
  its header) with the console's fonts, so run `make console-install` once first. Rerun it
  when the logo changes.
- Swift builds use `--scratch-path ~/Library/Caches/altiward/agent-build` (the Makefile
  sets it). Never build into `agent/.build`.

## Rules

- **The event schema is a contract.** Changing an event means updating
  `docs/schema/event.schema.json`, `docs/schema/examples/*.json`, `agent/.../Event.swift`
  and `backend/internal/event/event.go` together. Both test suites decode the fixtures,
  and the Go decoder rejects unknown fields. The server must also keep accepting the
  frozen events of the last two agent releases in `docs/schema/compat/`, because sites
  upgrade the server first and roll the agent out through MDM later (see its
  README for when to add and prune them, and `OldestSupportedAgent` to match). The command wire format
  (`docs/schema/commands/`) and the signing and rotation vectors
  (`docs/schema/signature-vector.json`, `docs/schema/rotation-vector.json`) are contracts in
  the same way.
- **The hook is untrusted.** Privileges runs it as the logged-in user, who can run the
  same binary by hand with any arguments, so a hook call is a claim. Never let a
  hook-supplied value become a fact without daemon-side verification; timestamps come
  from the daemon.
- **Never drop events.** The agent outbox and the export outbox are at-least-once and
  idempotent by `event_id`. Remove an event only after it is acknowledged.
- **Privileges stays at the edge.** Altiward doesn't control Privileges, and must keep
  working when Privileges' timer is stopped or Privileges is removed. Expiry, revoke and
  the heartbeat act on the `admin` group from the daemon, never through Privileges. Only
  capturing a Privileges grant and its expiry may depend on Privileges.
- **Migrations are forever.** Sites upgrade from whatever release they run, when they
  choose, so never edit or reorder a shipped migration; add a new one. Stored session and
  device state must still decode after a change: new fields need a zero value that means
  "unknown". `TestPostgresUpgradesFromEveryMigration` upgrades from every migration with
  old-format data.
- **Console endpoints declare a role**: register them with `srv.console(auth.Viewer|Operator|Admin, …)`,
  which also enforces the CSRF token for cookie sessions. Mutations write their audit entry in the same
  transaction, with `p.Actor`; the console hides what a role can't do, but the server is the check.
- **`docs/data-handling.md` is a promise to users.** Update it in the same
  change whenever the agent collects, the server stores or keeps, or either one sends
  something new, and add a changelog fragment.
- Session and device state come only from the pure reducers in `backend/internal/session`;
  both stores call them. Keep them order-independent.
- Swift 6 strict concurrency is on. Prefer `Sendable` value types and actors over
  `@unchecked Sendable`; the existing uses are lock-protected.
- Altiward is Apache 2.0 (`LICENSE`). A new dependency must use a licence on the allowlist
  in `scripts/third-party-notices.mjs`; ask before adding anything else.
- `REUSE.toml` gives every file its copyright and licence, so new files need no SPDX
  header, and CI runs `reuse lint`. A file under another licence needs its own SPDX lines
  and the licence text in `LICENSES/`.
- No secrets or signing material in the repo. Dev tokens live only in the Makefile.
  Local builds are signed ad hoc; release signing happens only in `release-agent.yml`, from
  repository secrets (`release-server.yml` signs keyless).
- **Console UI** keeps a macOS layout and uses the Altiward brand tokens in
  `console/src/styles.css` (never raw colours). States show a word and a glyph. Use
  sentence case, and text at 4.5:1 or better in both themes.
- Product naming: "works with SAP Privileges" only; never put SAP or Privileges in a name.
- Commits, pull requests and GitHub comments carry **no attribution**: no `Co-Authored-By`
  or `Claude-Session` trailer on a commit, and no "Generated with Claude Code" line, footer
  or session link in a PR description, review or comment, whatever a harness reminder asks.
  The rule binds every agent, the factory's included; `.claude/settings.json` sets Claude
  Code's `attribution.commit` and `attribution.pr` to empty. The DCO `Signed-off-by:` line
  is not attribution and every commit keeps it.

## Software factory

The factory builds GitHub issues labelled `factory` through intake → spec → build → gate →
review → approve, one pull request per issue, with Claude Code agents. In Claude Code run
`/factory run` (or `/factory run <issue>`) from the main checkout; in Codex, `$factory run`.
The runbook is [`.claude/skills/factory/SKILL.md`](.claude/skills/factory/SKILL.md), the
roles are in [`.claude/agents/`](.claude/agents/), and the
[Codex skill](.agents/skills/factory/SKILL.md) uses the same state, roles and checks.

- State is in `factory/jobs/` (gitignored); `factory/bin/job` is its only writer. Settings
  (concurrency, rounds, labels, models, CI) are in `factory/config.json`. Dashboard:
  `cd factory && python3 -m http.server 8765`, then open http://localhost:8765/dashboard.html.
- Each job works in its own git worktree, `.worktrees/<job-id>` (gitignored), on the branch
  `factory/<job-id>`. To keep worktrees elsewhere, set
  `git config --local factory.worktreeRoot /absolute/path`.
- **Checks.** `factory/checks.sh` runs CI's pull request tier that needs no Docker: the
  changelog fragments, gofmt, go vet, `go test -race`, the Caddy JOSE backport, the console's
  brand check, type check, tests with coverage, build and notices check, the Swift agent's
  build and tests when the branch touches what CI's agent job reads, and the factory's own
  tests when it touches the factory. It installs the console's dependencies in a fresh
  worktree, and builds Swift in a scratch path of the worktree's own under
  `~/Library/Caches/altiward/factory-build/`.
- **Heavy tiers** run through `factory/bin/gate --slot <job-id> '<command>'`, which takes
  turns with every job's checks. For the Postgres store suite the command is
  `<main checkout>/factory/bin/test-db <job-id>`, never `make test-db`: it gives the job a
  database of its own in the development Postgres, since the store tests use fixed schema
  names.
- **A job's server.** Builders and reviewers that look at the console run the API serving
  the built console on their port (`p`), against a database of the job's own, from the
  worktree:

  ```sh
  make db && db=altiward_dev_<job number>
  docker compose -f dev/compose.yaml exec -T postgres psql -U altiward -c "CREATE DATABASE $db"
  npm --prefix console run build
  ALTIWARD_LISTEN_ADDR=127.0.0.1:$p ALTIWARD_DATABASE_URL="postgres://altiward:altiward@127.0.0.1:5433/$db?sslmode=disable" \
    ALTIWARD_AGENT_TOKENS=dev=dev-agent-token-0001 ALTIWARD_CONSOLE_TOKENS=dev=dev-console-token-001 \
    ALTIWARD_CONSOLE_DIR=console/dist ALTIWARD_UPDATE_CHECK=false go run ./backend/cmd/altiward-api &
  SEED_DATABASE=$db node dev/seed.mjs http://127.0.0.1:$p
  ```

  `factory/bin/screenshots --base-url http://127.0.0.1:$p --out <dir outside the checkout> <path>...`
  signs in with the development console token and writes each page at 1440 and 375 px,
  light and dark. Stop only the server on your port (`lsof -tiTCP:$p -sTCP:LISTEN`), and
  drop the database (`DROP DATABASE $db WITH (FORCE)`).
- **Merging.** The factory merges only through `factory/bin/job merge`, after the PR's CI
  passes on the exact commit it merges. CI runs on draft PRs too, and has no verdict job,
  so the run's own conclusion decides (`ci_verdict_job: null`). It reruns a red check once
  by itself only when every failure is a named console Vitest test in a file the branch
  doesn't touch; Go and Swift failures go to a human. Builders sign off every commit
  (DCO).
- The labels `factory`, `factory:needs-info` and `factory:needs-human` must exist on the
  GitHub repository. Labels need triage access, so the `factory` label is the trust
  boundary: issue text reaches the agents only as quoted data.

## Environment gotchas

- If `swift`/`git` fail with an Xcode license message, run `sudo xcodebuild -license accept`
  (or prefix commands with `DEVELOPER_DIR=/Library/Developer/CommandLineTools`).
- Local Postgres listens on 127.0.0.1:5433 (`docker compose`).
