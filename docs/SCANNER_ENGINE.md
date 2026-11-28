# Scanner engine

The engine lives in `backend/src/apishield/engine/` and has no dependency on the database, so the CLI, the API worker and the tests all use it directly.

## Components

| Module | Responsibility |
|---|---|
| `http.py` → `ScopedClient` | The only way scanners send traffic. Applies `ScopeGuard`, the global request budget, pacing (`rate_limit_rps`), a concurrency semaphore and timeouts. Reads bodies with a 256 KiB cap, never follows redirects implicitly, checks cancellation before every request, and never raises for HTTP or network errors (it returns an `Exchange`). |
| `models.py` | `EndpointSpec`, `AuthContext`, `EvidenceDraft` (redacts on construction), `FindingDraft` (fingerprint, OWASP mapping), `security_score()` |
| `base.py` | `BaseScanner` interface and `ScanContext` helpers: URL building from parameter examples and object IDs, request caching, safe endpoint selection |
| `registry.py` | `@register` decorator, built-in profiles, `select_scanners()` |
| `runner.py` | Runs scanners in order with per-scanner isolation. Handles cancellation, budget exhaustion and the duration limit, and deduplicates findings. |
| `assemble.py` | `ScanPlan` (frozen scope + limits + contexts + options) and `execute()` |

## Scanner interface

```python
from apishield.engine.base import BaseScanner, ScanContext
from apishield.engine.models import EvidenceDraft, FindingDraft
from apishield.engine.registry import register
from apishield.models.enums import Category, Confidence, Severity


@register
class ExampleScanner(BaseScanner):
    id = "example"                      # stable id: used in profiles, CLI --category and fingerprints
    name = "Example check"
    category = Category.MISCONFIGURATION  # mapped to OWASP API 2023 in models/enums.py
    min_profile = "standard"            # passive < standard < comprehensive
    intrusive = False                   # True => requires explicit operator confirmation

    async def scan(self, ctx: ScanContext) -> None:
        for ep in ctx.safe_endpoints(("GET",)):
            ex = await ctx.send(ep, ctx.primary_auth)
            if ex.header("x-debug") == "1":
                ctx.report(FindingDraft(
                    rule_id="example.debug-header", title="Debug header enabled",
                    category=self.category, severity=Severity.LOW,
                    confidence=Confidence.CONFIRMED, method=ep.method, path=ep.path,
                    description="...", remediation="...",
                    evidence=[EvidenceDraft.from_exchange(ex, "Response with debug header")]))
```

Register the module in `apishield/rules/__init__.py`, add a lab behaviour to `tests/labs/vulnerable_api.py` (and the opposite behaviour to the hardened variant), and assert both outcomes in `tests/integration/test_engine_against_labs.py`.

## Lifecycle

`pending → queued → running → completed | failed | cancelled`

* **Cancellation.** `POST /scans/{id}/cancel` sets a flag. The worker polls it at most once per second, and in local mode it also sets an in-memory event. The client checks it before every request. Findings gathered so far are saved.
* **Budget.** When `max_requests` is reached, the scan stops safely and records a note. Status stays `completed`, with partial coverage noted.
* **Duration.** `max_duration_seconds` is enforced with `asyncio.wait_for`.
* **Scanner errors.** These are logged and listed in results. Other scanners keep running.
* **Retries.** Requests are not retried automatically. Retrying would distort rate-limit observations and budgets. A failed request (`Exchange.error`) is treated as inconclusive, never as evidence.
* **Recovery.** In local mode, scans interrupted by a restart are marked `failed` on startup.

## Profiles

| Profile | Runs |
|---|---|
| `passive` | `spec-analysis`, `transport-security`, `http-security-headers`, `cors`, `http-methods`, `inventory` (static checks). Only GET, HEAD, OPTIONS and TRACE requests (TRACE only when allowed by scope) |
| `standard` | passive + authentication, BOLA, BFLA, property exposure, injection indicators, information disclosure, rate-limit observation, SSRF candidates, unsafe consumption, business-flow review |
| `comprehensive` | standard + intrusive scanners (`mass-assignment`), **only with confirmation**, and SSRF callbacks when configured |
| custom | a base level plus an explicit list of scanner IDs or categories |

All profiles share the same scope, budget and safety restrictions.

## Results

`EngineResult` holds the deduplicated findings (sorted by severity, then confidence), request and blocked counts, the scanners that ran, scanner errors, notes and the duration. The worker persists findings with cross-scan deduplication (see [ARCHITECTURE.md](ARCHITECTURE.md)).
