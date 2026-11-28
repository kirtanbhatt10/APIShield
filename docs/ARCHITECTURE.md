# Architecture

APIShield is a monorepo with three deliverables that share one scanning engine:

| Package | Path | Purpose |
|---|---|---|
| `apishield` (Python) | `backend/` | Scanning engine, detection rules, REST API, background workers, reports, AI assistant, `apishield` CLI, database migrations |
| `apishield-dashboard` | `frontend/` | React/TypeScript single-page dashboard; production builds are served by the API process |
| `apishield-sdk` (Python) | `sdk/` | Typed HTTP client for the REST API |

> **Deviation from the original layout.** The build brief suggested separate `cli/` and top-level `rules/` directories. They live inside the `apishield` package instead (`apishield.cli`, `apishield.rules`), so `pip install apishield` provides the CLI, and the CLI and server are guaranteed to run the identical engine and rules.

## Layers

```text
apishield/
├── core/        configuration (env), database engine/session, password/JWT/API-key/Fernet primitives, migrations helper
├── models/      SQLAlchemy 2 models + shared enums (severity, confidence, lifecycle, OWASP 2023 mapping)
├── migrations/  Alembic environment and versioned migrations (shipped inside the wheel)
├── schemas.py   Pydantic v2 request/response models (secrets are write-only)
├── api/         FastAPI dependencies (auth, RBAC, pagination, audit, rate limiting) and routers
├── services/    business logic: targets & credentials, scan creation/execution, finding persistence & lifecycle, CVSS
├── workers/     local thread-pool worker (default) and Redis queue + `apishield worker`
├── security/    scope guard (SSRF, DNS pinning, traversal), secret redaction
├── importers/   OpenAPI 3.x / Swagger 2.0 / Postman parsers
├── engine/      scoped HTTP client, scanner interface, scan context, registry & profiles, runner, plan assembly
├── rules/       detection rules (one module per area) and shared signatures
├── reports/     report data assembly, HTML (Jinja2) / JSON / PDF (ReportLab) rendering
├── ai/          provider adapters, redaction/consent rules, deterministic explanations
├── cli/         Typer CLI, gate evaluation, SARIF, server client
└── main.py      app factory, security middleware, SPA hosting
```

## Request flow for a scan

```mermaid
sequenceDiagram
  participant U as Dashboard / SDK / CLI
  participant A as FastAPI
  participant S as services.scans
  participant W as Worker
  participant E as Engine
  participant G as ScopeGuard
  participant T as Target API
  U->>A: POST /api/v1/scans
  A->>S: create_scan (RBAC, authorization gate, scope snapshot)
  S-->>A: Scan(pending)
  A->>W: submit(scan_id)  (returns 202 immediately)
  W->>S: execute_scan(scan_id) in its own thread + event loop
  S->>E: execute(ScanPlan from frozen scope)
  loop every request and every redirect hop
    E->>G: approve(url, method)
    G-->>E: pinned IP or ScopeViolation
    E->>T: request to pinned IP (TLS verified for hostname)
  end
  E-->>S: EngineResult (deduplicated FindingDrafts with redacted evidence)
  S->>S: persist_findings (dedupe across scans, reopen regressions)
```

Key decisions:

* **Frozen scope.** `Scan.config` stores the scope snapshot at creation. Edits to the target never widen a running scan.
* **Non-blocking API.** Scans run in a bounded `ThreadPoolExecutor`, with a fresh asyncio loop per scan. With `APISHIELD_WORKER_MODE=redis`, scan IDs are pushed to Redis and executed by `apishield worker` processes. Cancellation is a DB flag polled at most once a second, plus an in-memory event in local mode.
* **Recovery.** On startup in local mode, scans left `pending`, `queued` or `running` are marked `failed`, with the reason recorded.
* **Deduplication.** Each finding has a fingerprint (`sha256(rule | method | path | parameter | discriminator)`), unique per target. Repeat observations update `last_seen_at`, `occurrences` and the evidence. A `resolved` finding that is seen again becomes `reopened`.

## Data model

```mermaid
erDiagram
  Workspace ||--o{ User : has
  Workspace ||--o{ Target : owns
  User ||--o{ APIKey : has
  User ||--|| UserSettings : has
  Target ||--o{ TargetAuthorization : "attested by"
  Target ||--o{ AuthenticationProfile : "user contexts"
  Target ||--o{ Endpoint : exposes
  Target ||--o{ Scan : scanned
  Scan ||--o{ ScanLog : logs
  Target ||--o{ Finding : has
  Finding ||--o{ FindingEvidence : supported_by
  Finding ||--o{ FindingHistory : timeline
  Scan ||--o{ Report : produces
  Workspace ||--o{ ScanProfile : custom
  Workspace ||--o{ Integration : configures
  Workspace ||--o{ AuditLog : records
```

All primary keys are UUIDs. Timestamps are stored timezone-aware in UTC. JSON columns hold genuinely document-shaped data, such as parameter schemas, scope lists and evidence headers. Relational data (findings, evidence, history, authorizations, credentials) lives in tables with foreign keys and indexes.

## Security of APIShield itself

| Control | Implementation |
|---|---|
| Passwords | Argon2id (`argon2-cffi`), constant-cost path for unknown users, lockout after 5 failures for 15 minutes |
| Sessions | HS256 JWTs (algorithm pinned; `exp`, `iat`, `iss`, `aud` required), default 60 min, sent as bearer headers (no cookies → no CSRF surface) |
| API keys | `ask_` prefix, SHA-256 hashed at rest, optional expiry, revocable, cannot mint other keys |
| RBAC | `viewer` < `analyst` < `admin`; every query scoped to the caller's workspace |
| Credentials | Fernet encryption with `APISHIELD_ENCRYPTION_KEY`; write-only in the API; masked hints only |
| Input | Pydantic validation; validation errors never echo values; upload size/type/extension checks; safe YAML |
| Output | Security headers + CSP on every response; `Cache-Control: no-store` on API; reports downloaded with `sandbox` CSP |
| Rate limiting | In-process sliding windows for auth endpoints and the API (use a gateway for multi-instance deployments) |
| Audit | Logins, failures, target/scope/authorization changes, credential rotation, scans, triage, reports, AI use |
| Errors | Unhandled exceptions return a generic 500; details only in server logs |
