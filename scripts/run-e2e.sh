#!/usr/bin/env bash
# Run the Playwright end-to-end suite against local processes only.
#   scripts/run-e2e.sh                 # run tests
#   SCREENSHOT_DIR=docs/screenshots scripts/run-e2e.sh   # also capture README screenshots
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
export PYTHON="${PYTHON:-python}"
# Lab-only tokens signed with the lab's public test secret (never real credentials).
eval "$(cd "$ROOT/backend" && "$PYTHON" -c "
from tests.labs.vulnerable_api import ALICE, BOB
print(f'export LAB_TOKEN_ALICE={ALICE}'); print(f'export LAB_TOKEN_BOB={BOB}')")"
if [[ -n "${SCREENSHOT_DIR:-}" ]]; then export SCREENSHOT_DIR="$(cd "$ROOT" && mkdir -p "$SCREENSHOT_DIR" && cd "$SCREENSHOT_DIR" && pwd)"; fi
cd "$ROOT/frontend"
npx playwright test "$@"
