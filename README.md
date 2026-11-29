<div align="center">

<img src="frontend/public/favicon.svg" width="72" alt="APIShield logo" />

# APIShield

**Secure your APIs before attackers find the weaknesses.**

An open-source API security assessment and vulnerability management platform: scoped, evidence-based scanning of APIs **you own or are explicitly authorized to test**, with a web dashboard, a CI-friendly CLI and a Python SDK that share one scanning engine.

</div>

![APIShield overview dashboard](docs/screenshots/02-overview.png)

---

## Contents

- [Why APIShield](#why-apishield)
- [Features](#features)
- [Architecture](#architecture)
- [Screenshots](#screenshots)
- [Quick start](#quick-start)
- [Docker](#docker)
- [CLI](#cli)
- [Python SDK](#python-sdk)
- [Supported security checks](#supported-security-checks)
- [Safety model](#safety-model)
- [Technology stack](#technology-stack)
- [Documentation](#documentation)
- [Roadmap](#roadmap)
- [Contributing](#contributing) · [Security](#reporting-security-issues) · [License](#license)

## Why APIShield

- **Evidence over noise.** Every finding has a confidence level, redacted request/response evidence, reproduction steps and remediation. Weak signals are marked *needs manual verification* instead of being reported as facts.
- **Safe by default.** Authorization must be recorded before active scanning. Every request, including each redirect hop, is checked against the target's scope, with DNS pinning and SSRF protection. Request budgets and rate limits always apply.
- **Works offline.** No paid AI or SaaS dependency. The optional AI assistant falls back to deterministic guidance.
- **One engine, three interfaces.** The dashboard, the `apishield` CLI and the SDK all drive the same scanner code.

## Features

| Area | What you get |
|---|---|
| Targets & scope | Base URL / OpenAPI / Swagger / Postman / manual targets; allowed hosts, ports, paths, denied paths, methods; request budget, concurrency, timeout, duration and rate limits; isolated lab mode |
| Authorization gate | Explicit attestation with scope snapshot; scope changes invalidate it; audit-logged |
| Discovery | OpenAPI 3.x and Swagger 2.0 (JSON/YAML) with local `$ref` resolution, Postman v2.0/2.1, manual endpoints; hardened parsers (size limits, safe YAML, alias-bomb guard, no remote refs, scripts never run) |
| API Explorer | Endpoint list with search, method filter, grouping by tag, parameters, request/response schemas, auth requirements, testing history and associated findings |
| Scanning engine | Async, throttled, budgeted, cancellable; per-scanner isolation; live progress and logs; evidence redaction; cross-scan deduplication |
| Profiles | Passive, standard, comprehensive (intrusive tests need explicit confirmation) and custom profiles |
| Vulnerability management | Search, filters, sorting, lifecycle (new → confirmed → in remediation → resolved / accepted risk / false positive → reopened), notes, assignment, status history, automatic reopen on regression, analyst-supplied CVSS v3.1 |
| Reporting | HTML, JSON and PDF from real scan data with standard/strict redaction |
| CLI | Local scans from a spec or server-mode scans; JSON / SARIF / human output; `--fail-on`, `--max-risk`, baselines, ignore rules; stable exit codes |
| Python SDK | Typed client for targets, scans, findings and reports |
| AI assistant (optional) | OpenAI-compatible, Anthropic, Gemini, Ollama or custom adapters; consent-gated, redacted, clearly labelled; deterministic fallback |
| Platform security | Argon2id passwords, short-lived JWTs, hashed API keys, RBAC (admin/analyst/viewer), workspace isolation, Fernet-encrypted credentials, rate limiting, lockout, security headers, audit log |

## Architecture

```mermaid
flowchart LR
  subgraph Clients
    UI[React dashboard]
    CLI[apishield CLI]
    SDK[Python SDK]
  end
  UI -->|REST /api/v1| API
  SDK -->|REST /api/v1| API
  CLI -->|server mode| API
  CLI -->|local mode| ENG
  subgraph Backend [apishield package]
    API[FastAPI routes<br/>auth · RBAC · audit] --> SVC[Services<br/>targets · scans · findings · reports]
    SVC --> W[Worker<br/>local threads or Redis]
    W --> ENG[Scanning engine]
    ENG --> RULES[17 scanners<br/>OWASP API Top 10 2023]
    ENG --> GUARD[ScopeGuard<br/>SSRF · DNS pinning · budget]
    SVC --> DB[(SQLite / PostgreSQL)]
    SVC --> AI[AI assistant<br/>optional, redacted]
  end
  GUARD -->|only in-scope requests| T[(Authorized target API)]
```

Details: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

```text
APIShield/
├── backend/            # `apishield` package: engine, rules, REST API, CLI, migrations, tests
│   ├── src/apishield/  # api/ core/ engine/ rules/ importers/ services/ reports/ ai/ cli/ security/ workers/
│   └── tests/          # unit, api, cli, integration (+ intentionally vulnerable local labs)
├── frontend/           # React + TypeScript dashboard (Vitest + Playwright e2e)
├── sdk/                # `apishield-sdk` typed Python client
├── docs/               # guides and real screenshots
├── examples/           # sample config, OpenAPI document and SDK script
├── scripts/            # dev helpers (e2e runner)
└── .github/            # CI, CodeQL, dependency audit, release, templates
```

## Screenshots

All screenshots were captured automatically by the Playwright end-to-end suite (`SCREENSHOT_DIR=docs/screenshots scripts/run-e2e.sh`) while it scanned the bundled, intentionally vulnerable local lab.

| | |
|---|---|
| ![Scan results](docs/screenshots/05-scan-results.png) Scan results and live log | ![Finding detail](docs/screenshots/07-finding-detail.png) Finding evidence, triage and assistant |
| ![Target detail](docs/screenshots/03-target-detail.png) Target, scope and endpoints | ![Vulnerabilities](docs/screenshots/06-vulnerabilities.png) Vulnerability management |
| ![API explorer](docs/screenshots/09-api-explorer.png) API Explorer | ![Integrations](docs/screenshots/10-integrations.png) CI workflow generator & API keys |

## Quick start

Requirements: Python 3.12+, Node.js 20+ (only to build or develop the dashboard).

```bash
git clone https://github.com/kirtanbhatt10/APIShield.git && cd APIShield
cp .env.example .env
# set APISHIELD_SECRET_KEY and APISHIELD_ENCRYPTION_KEY (generation commands are in .env.example)

python -m venv .venv && . .venv/bin/activate
pip install -e "backend[dev]"
cd backend && apishield db upgrade && apishield server   # http://127.0.0.1:8000/api/docs
```

In another terminal, run the dashboard in development mode:

```bash
cd frontend && npm ci && npm run dev    # http://localhost:5173 (proxies /api to :8000)
```

Then register (the first account becomes the workspace admin), add a target, import its OpenAPI document, add user contexts, record authorization and start a scan. The full walkthrough is in [docs/QUICKSTART.md](docs/QUICKSTART.md).

> Local development uses SQLite and the in-process worker, so neither Redis nor PostgreSQL is required.

## Docker

```bash
cp .env.example .env        # set APISHIELD_SECRET_KEY and APISHIELD_ENCRYPTION_KEY
docker compose up -d --build                 # API + dashboard + PostgreSQL on http://127.0.0.1:8000
docker compose --profile redis up -d         # + Redis queue and a dedicated scan worker
docker compose --profile lab up -d           # + the intentionally vulnerable lab (internal network only)
```

The image builds the dashboard and serves it from the API container as a non-root user, with a read-only filesystem and all capabilities dropped. See [docs/INSTALLATION.md](docs/INSTALLATION.md).

## CLI

```bash
# Local scan of a spec: no server needed, so it suits CI
export API_TOKEN=...   # credentials come from env vars only, never from command-line arguments
apishield scan --spec ./openapi.yaml --base-url https://staging.example.com \
  --profile standard --i-am-authorized --bearer-env API_TOKEN \
  --fail-on high --format json --output apishield-results.json

apishield scan --spec ./openapi.yaml --i-am-authorized --format sarif --output apishield.sarif
apishield scan --spec ./openapi.yaml --i-am-authorized --baseline apishield-results.json

# Server mode (APISHIELD_URL + APISHIELD_API_KEY)
apishield target add --name "Staging API" --base-url https://staging.example.com
apishield target list
apishield import openapi ./openapi.yaml --target <target-id>
apishield scan --target <target-id> --profile passive
apishield results --scan-id <scan-id>
apishield findings list --severity critical --open
apishield report --scan-id <scan-id> --format pdf
```

Exit codes: `0` success · `1` policy violation · `2` invalid usage or configuration · `3` execution failure. Full reference: [docs/CLI_REFERENCE.md](docs/CLI_REFERENCE.md). For GitHub Actions, see [docs/CI_CD.md](docs/CI_CD.md).

## Python SDK

```python
from pathlib import Path

from apishield_sdk import APIShield

client = APIShield(base_url="http://localhost:8000", api_key="YOUR_API_KEY")

target = client.targets.create(name="Development API", base_url="https://api.example.com")
client.targets.import_spec(target.id, Path("openapi.yaml"))
client.targets.authorize(target.id, authorized_by="API owner", statement="Ticket SEC-123")

scan = client.scans.create(target_id=target.id, profile="standard")
scan = client.scans.wait(scan.id)
results = client.scans.get_results(scan.id)

for finding in results.findings:
    print(finding.title, finding.severity)
```

The SDK test suite runs this flow against a live backend and the local lab. See [docs/PYTHON_SDK.md](docs/PYTHON_SDK.md).

## Supported security checks

Mapped to the **OWASP API Security Top 10, 2023 edition**:

| OWASP 2023 | Scanner(s) | Profile |
|---|---|---|
| API1 Broken Object Level Authorization | `bola`: cross-user object comparison with operator-supplied contexts | standard |
| API2 Broken Authentication | `authentication`: missing auth, invalid/forged credential acceptance, JWT `alg:none`, signature and claim tampering, static JWT inspection; `spec-analysis` | standard / passive |
| API3 Broken Object Property Level Authorization | `property-exposure` (sensitive fields), `mass-assignment` (**intrusive**, opt-in) | standard / comprehensive |
| API4 Unrestricted Resource Consumption | `resource-consumption` (bounded rate-limit observation, page-size caps), unbounded schema inputs | standard |
| API5 Broken Function Level Authorization | `bfla`: admin functions across privilege levels | standard |
| API6 Unrestricted Access to Sensitive Business Flows | `business-flows`: manual-verification guidance | standard |
| API7 Server Side Request Forgery | `ssrf`: URL-parameter discovery, optional operator-owned callback | standard / comprehensive |
| API8 Security Misconfiguration | `http-security-headers`, `cors`, `http-methods`, `transport-security`, `information-disclosure`, `spec-analysis` | passive / standard |
| API9 Improper Inventory Management | `inventory`: deprecated operations, multiple versions, non-production servers, undocumented old versions | passive / standard |
| API10 Unsafe Consumption of APIs | `unsafe-consumption`: open redirects, plaintext upstream servers | standard |
| Beyond the Top 10 | `injection`: SQL/NoSQL/command error indicators, template evaluation, CRLF header injection (inert probes only) | standard |

Rule details, confidence model and the security score formula are in [docs/SECURITY_RULES.md](docs/SECURITY_RULES.md).

## Safety model

APIShield is for testing **systems you own or are explicitly authorized to test**.

- **Authorization gate.** Active scans need a recorded attestation. Changing the scope afterwards requires a new one.
- **Scope enforcement.** Every request is checked for scheme, host, port, method and normalized path, including each redirect hop. The scope is never expanded automatically, not even from imported `servers` entries.
- **SSRF and DNS rebinding.** Every resolved address is checked, and connections are pinned to the validated IP while TLS is still verified against the real hostname. Loopback, private, link-local and CGNAT addresses are blocked unless isolated lab mode is enabled both on the instance and on the target. Cloud-metadata addresses are always blocked.
- **No dangerous testing.** No brute force, credential stuffing, DoS, destructive payloads or identifier enumeration. Intrusive tests require the comprehensive profile *and* explicit confirmation.
- **Secrets.** Credentials are encrypted at rest and redacted from evidence, logs, reports, CLI output and AI prompts.

More: [docs/SCOPING_AND_SAFETY.md](docs/SCOPING_AND_SAFETY.md).

## Technology stack

**Backend:** Python 3.12+, FastAPI, Pydantic v2, SQLAlchemy 2, Alembic, HTTPX (async), Typer, PyJWT, cryptography, argon2-cffi, Jinja2, ReportLab. **Database:** SQLite (dev), PostgreSQL (prod). **Frontend:** React 19, TypeScript, Vite, Tailwind CSS v4, shadcn/ui-style components on Radix, React Router, TanStack Query, Recharts, Lucide, React Hook Form, Zod. **Quality:** pytest, Vitest, Testing Library, Playwright, Ruff, mypy, ESLint, Prettier. **Infrastructure:** Docker, Docker Compose, optional Redis, GitHub Actions.

## Documentation

[Architecture](docs/ARCHITECTURE.md) · [Installation](docs/INSTALLATION.md) · [Quick start](docs/QUICKSTART.md) · [Scanner engine](docs/SCANNER_ENGINE.md) · [Security rules](docs/SECURITY_RULES.md) · [Scoping & safety](docs/SCOPING_AND_SAFETY.md) · [REST API](docs/API_REFERENCE.md) · [CLI](docs/CLI_REFERENCE.md) · [Python SDK](docs/PYTHON_SDK.md) · [CI/CD](docs/CI_CD.md) · [Reporting](docs/REPORTING.md) · [Contributing](docs/CONTRIBUTING.md)

## Roadmap

**Completed (verified by the test suite)**
- Scoped async engine with SSRF/DNS-rebinding protection, budgets, cancellation and deduplication
- 17 scanners covering the OWASP API Top 10 (2023), plus injection indicators
- OpenAPI/Swagger/Postman import, API Explorer, vulnerability lifecycle, HTML/JSON/PDF reports
- Dashboard, CLI with SARIF and baselines, typed Python SDK, optional AI assistant with deterministic fallback
- Docker image and Docker Compose stack, smoke-tested by the `docker` job in CI

**In progress**
- CodeQL code scanning: the workflow is in place, but results can only be uploaded once code scanning is enabled for the repository (it is unavailable while the repository is private without GitHub Code Security)

**Planned**
- GraphQL and gRPC targets
- OAuth 2.0 client-credentials token acquisition and refresh
- Webhook delivery for scan completion (the integration record exists; delivery is not implemented yet)
- Per-workspace rate limiting backed by Redis
- PyPI publication of `apishield` and `apishield-sdk`

## Contributing

Contributions are welcome. Read [CONTRIBUTING.md](CONTRIBUTING.md) for the development setup, test commands and commit conventions.

## Reporting security issues

Please do **not** open public issues for vulnerabilities in APIShield itself. Follow [SECURITY.md](SECURITY.md).

## License

[MIT](LICENSE)
