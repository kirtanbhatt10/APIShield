# Developer guide

## Setup

```bash
python -m venv .venv && . .venv/bin/activate
pip install -e "backend[dev]" -e "sdk[dev]"
cd frontend && npm ci
```

## Running the checks

```bash
# backend
cd backend
ruff check src tests
mypy
pytest                                  # unit, API, CLI and integration tests (local labs only)
alembic -x url=sqlite:////tmp/x.db upgrade head && alembic -x url=sqlite:////tmp/x.db check

# SDK
cd sdk && ruff check . && mypy apishield_sdk && pytest

# frontend
cd frontend
npm run lint && npm run format:check && npm run typecheck && npm test && npm run build

# end-to-end (starts the lab, backend and dashboard)
scripts/run-e2e.sh                       # PW_CHROMIUM_PATH=/path/to/chrome to use a local browser
SCREENSHOT_DIR=docs/screenshots scripts/run-e2e.sh   # refresh README screenshots
```

## Test policy

* Tests must never contact public systems or third-party services. Integration tests use the labs in `backend/tests/labs/`, bound to `127.0.0.1`.
* New detection rules need **both** a positive test (vulnerable lab) and a negative test (hardened lab), plus unit tests for any parsing or signature logic.
* Do not skip or weaken failing tests. Fix the cause.

## Database changes

Edit the models, then generate a migration and review it:

```bash
cd backend
alembic -x url=sqlite:////tmp/gen.db upgrade head
alembic -x url=sqlite:////tmp/gen.db revision --autogenerate -m "describe change" --rev-id 000N
```

Add `server_default` to new non-nullable columns so existing rows migrate cleanly.

## Code style

* Python: type hints everywhere, Ruff rules in `backend/pyproject.toml`, and no `eval`, shell execution or `verify=False`.
* TypeScript: strict mode, typed API functions in `src/services/api.ts`, and no `dangerouslySetInnerHTML` (enforced by ESLint).
* Prefer small, focused modules and commits.

## Commit messages

[Conventional Commits](https://www.conventionalcommits.org/): `feat(rules): …`, `fix(scope): …`, `test(api): …`, `docs: …`, `ci: …`. Keep each commit buildable.
