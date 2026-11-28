# CI/CD integration

The CLI's local mode needs no server, which makes it suitable for pipelines. It scans a **staging/test** deployment of your API using the OpenAPI document in your repository.

## GitHub Actions

Copy [`.github/workflows/api-security-scan.example.yml`](../.github/workflows/api-security-scan.example.yml) into your API's repository, or generate a tailored version in the dashboard (**Integrations → GitHub Actions**). Both use only implemented CLI options.

```yaml
name: API Security Scan

on:
  pull_request:
  push:
    branches: [main]

permissions:
  contents: read
  security-events: write   # only needed for SARIF upload

jobs:
  security:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with:
          python-version: "3.12"
      - name: Install APIShield
        run: pip install "apishield @ git+https://github.com/kirtanbhatt10/APIShield.git#subdirectory=backend"
      - name: Run API security scan
        env:
          APISHIELD_SCAN_TOKEN: ${{ secrets.APISHIELD_SCAN_TOKEN }}
        run: |
          apishield scan \
            --spec ./openapi.yaml \
            --base-url https://staging.example.com \
            --profile standard \
            --i-am-authorized \
            --bearer-env APISHIELD_SCAN_TOKEN \
            --fail-on high \
            --format json \
            --output apishield-results.json
      - uses: actions/upload-artifact@v4
        if: always()
        with:
          name: apishield-results
          path: apishield-results.json
```

> `pip install apishield` from PyPI will work once the package is published (see the roadmap). Until then, install from the Git subdirectory as shown.

## Security gates

| Gate | Option |
|---|---|
| Fail on critical findings | `--fail-on critical` |
| Fail on high or above | `--fail-on high` (default) |
| Fail on risk threshold | `--max-risk 30`: fail when `100 - security_score > 30` |
| Ignore approved findings | `--ignore-rule headers.version-disclosure` (repeatable) |
| Compare with a baseline | `--baseline .apishield-baseline.json`: only *new* findings can fail the build |
| Report only | `--fail-on none` |

### Baselines

```bash
# create or refresh a baseline from a reviewed run, then commit it
apishield scan --spec openapi.yaml --base-url https://staging.example.com \
  --i-am-authorized --fail-on none --format json --output .apishield-baseline.json
```

Baseline files can be full JSON results or `{"fingerprints": ["..."]}`. Fingerprints are stable for a given rule, method, path and parameter.

### Code scanning (SARIF)

Use `--format sarif --output apishield.sarif`, then upload it with `github/codeql-action/upload-sarif@v3` (`if: always()`, so results are uploaded even when the gate fails).

## Server mode in CI

To keep history in a central APIShield server, create an API key (with an expiry) and run:

```bash
APISHIELD_URL=https://apishield.internal APISHIELD_API_KEY=${{ secrets.APISHIELD_API_KEY }} \
  apishield scan --target <target-id> --profile standard --fail-on high --format json
```

The target must already have a current authorization on the server.

## This repository's own pipelines

| Workflow | Purpose |
|---|---|
| `ci.yml` | Ruff, mypy, migration drift check, backend tests with coverage, PostgreSQL migration round trip, SDK tests (with live backend), frontend lint, format, typecheck, tests, build and audit, Playwright e2e, Docker Compose smoke test |
| `codeql.yml` | CodeQL for Python and TypeScript |
| `dependency-audit.yml` | `pip-audit` and `npm audit` (daily and on dependency changes) |
| `release.yml` | Builds dashboard, wheels and sdists on `v*.*.*` tags and creates a GitHub release |
| `dependabot.yml` | Weekly updates for pip, npm, Actions and Docker |
