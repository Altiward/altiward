#!/usr/bin/env bash
# The repo's checks. Exit 0 only when the branch is fit to review.
#
# The gate runs this script from the main checkout with the job's worktree as
# the working directory. Keep it fast, deterministic and non-interactive: no
# watch modes, no prompts, nothing that rewrites files.
#
# It mirrors the pull request tier of .github/workflows/ci.yml that runs without
# Docker: the changelog fragments, gofmt, go vet and go test (the Postgres store
# suite skips without ALTIWARD_TEST_DATABASE_URL), the Caddy JOSE backport, the
# console's brand assets, type check, tests with their coverage floors and build,
# the third-party notices, and the Swift agent's build and tests when the branch
# touches what CI's agent job reads. It doesn't run the Postgres store suite, the
# fuzzing campaigns, govulncheck, the server image, packaging, the upgrade test,
# the Azure template or REUSE; the PR's own CI runs those, and builders run the
# heavy ones through `factory/bin/gate --slot` when a change needs them.
#
# A step's name is what `factory/bin/job` reads its output by (GATE_TEST_STEPS),
# so rename one in both places.
set -euo pipefail

ROOT="$(pwd)"
BASE="origin/$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["base_branch"])' \
  "$(dirname "$0")/config.json")"

step() { printf '\n==> %s\n' "$*"; }

stamp() { cat "$@" | shasum -a 256 | cut -d' ' -f1; }

# Files the branch changes against the base, committed or not. Without the base
# (a fresh clone with no remote) every conditional step runs.
changed() {
  if git rev-parse --verify --quiet "$BASE" >/dev/null; then
    { git diff --name-only "$(git merge-base "$BASE" HEAD)"; git ls-files --others --exclude-standard; } | sort -u
  else
    echo "<no base>"
  fi
}
touches() { changed | grep -qE "$1|^<no base>$"; }

command -v go >/dev/null || { echo "Go isn't installed: Altiward needs Go 1.27 (https://go.dev/doc/install)" >&2; exit 1; }
command -v node >/dev/null || { echo "Node isn't installed: the console needs Node 22.12+" >&2; exit 1; }

# ---- Dependencies (a fresh worktree has none) ------------------------------

# Installs only when the lock file changed since the last run. An existing
# install is updated in place, never deleted, so running this in the main
# checkout leaves the developer's node_modules usable.
console_stamp="$(stamp console/package-lock.json)"
if [[ "$(cat console/node_modules/.factory-deps 2>/dev/null)" != "$console_stamp" ]]; then
  step "console: npm ci"
  npm --prefix console ci --no-audit --no-fund --loglevel=error
  echo "$console_stamp" > console/node_modules/.factory-deps
fi

# ---- backend job -----------------------------------------------------------

step "repository: changelog fragments"
make --no-print-directory changelog-check

step "go: gofmt"
unformatted="$(gofmt -l backend integrations deploy/sentinel deploy/intune deploy/mdm deploy/caddy)"
[[ -z "$unformatted" ]] || { echo "$unformatted"; echo "run gofmt -w on these files" >&2; exit 1; }

step "go: go vet"
go vet ./...
(cd integrations && go vet ./...)

step "go: go test -race"
go test -race -count=1 ./...
(cd integrations && go test -race -count=1 ./...)

step "go: the Caddy proxy uses its Go JOSE v3 security backport"
scripts/test-caddy-jose.sh

step "go: build"
go build -o /dev/null ./backend/cmd/altiward-api

# ---- console job -----------------------------------------------------------

step "console: brand assets match their sources"
make --no-print-directory brand-check

step "console: typecheck"
npm --prefix console run --silent typecheck

step "console: vitest with the coverage floors"
npm --prefix console run --silent test:coverage

step "console: build"
npm --prefix console run --silent build

step "console: third-party notices are up to date"
make --no-print-directory notices-check

# ---- agent job -------------------------------------------------------------

# The same paths CI's `changes` job reads. Each worktree builds in a scratch path
# of its own, outside the repo (never agent/.build), so jobs never share one.
if touches '^(agent/|docs/schema/|deploy/mdm/|LICENSE$|NOTICE$|Makefile$|\.github/workflows/ci\.yml$)'; then
  scratch="$HOME/Library/Caches/altiward/factory-build/$(basename "$ROOT")"
  step "agent: swift build"
  make --no-print-directory agent-build SWIFT_SCRATCH="$scratch"
  step "agent: swift test"
  make --no-print-directory agent-test SWIFT_SCRATCH="$scratch"
else
  step "agent: skipped (the branch doesn't touch what the agent job reads)"
fi

# ---- the factory's own tooling ---------------------------------------------

if touches '^(factory/|scripts/tests/|scripts/retry_ci\.py$|scripts/factory_merge_gate_report\.py$)'; then
  step "factory: scripts tests"
  python3 -m unittest discover -s scripts/tests -p 'test_*.py'
else
  step "factory: skipped (the branch doesn't touch the factory's tooling)"
fi

step "all checks passed"
