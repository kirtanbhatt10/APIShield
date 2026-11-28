# Security rules

Mapping edition: **OWASP API Security Top 10 — 2023** (`API1:2023` … `API10:2023`). Older (2019) numbering is not used.

## Confidence levels

| Level | Meaning |
|---|---|
| `confirmed` | Directly demonstrated by deterministic evidence, e.g. a forged token returned the protected data or an injected header appeared in the response |
| `high` | Strong evidence with a small chance of a benign explanation |
| `medium` | Consistent signal that needs context to confirm |
| `low` | Weak or indirect indicator, e.g. no rate limiting observed in a bounded test |
| `needs_manual_verification` | APIShield cannot decide automatically, e.g. a BOLA comparison without operator-confirmed ownership, or a business-flow review |

A status-code difference alone is never treated as proof. Comparisons use body identity or JSON equality, and anonymous baselines.

## Rules

| Rule ID | Scanner | OWASP | Severity | Logic (summary) |
|---|---|---|---|---|
| `bola.cross-user-object-access` | bola | API1 | high | The owner context's object is returned identically to a second regular user, while anonymous access is rejected. Confidence is `high` when object IDs are configured, otherwise `needs_manual_verification`. |
| `auth.missing-authentication` | authentication | API2 | high / medium | The documented-protected (or undocumented) GET returns the same data anonymously |
| `auth.invalid-token-accepted` | authentication | API2 | critical | A random credential returns the protected data |
| `auth.jwt-none-accepted` | authentication | API2 | critical | `alg: none` variant of the supplied JWT accepted |
| `auth.jwt-signature-not-verified` | authentication | API2 | critical | Corrupted signature accepted |
| `auth.jwt-claims-tamper-accepted` | authentication | API2 | critical | Modified payload with the original signature accepted |
| `auth.jwt-static-inspection` | authentication | API2 | ≤ medium | Offline token review: missing `exp`/`aud`/`iss`, long lifetime, `jku`/`x5u`, secrets in claims. This describes the token, not how the server validates it. |
| `spec.*` | spec-analysis | API2/API4/API8 | info–low | No security schemes, API key in query, Basic auth, OAuth implicit flow, unauthenticated mutations, unbounded inputs |
| `property.sensitive-fields-exposed` | property-exposure | API3 | high / medium | Response JSON contains password hashes, secrets, card data, SSNs, OTP secrets… (values redacted) |
| `property.mass-assignment` | mass-assignment (**intrusive**) | API3 | high | POST with documented body plus `role`/`is_admin`/… and the server echoes the injected values |
| `resource.no-rate-limit` | resource-consumption | API4 | medium (low conf.) | 15 paced requests, no 429 responses and no RateLimit/Retry-After headers |
| `resource.page-size-unbounded` | resource-consumption | API4 | medium | `limit=100000` returns over 1000 items and more than 10× the `limit=5` result |
| `bfla.privileged-function-low-privilege` | bfla | API5 | high | An admin-looking GET returns the same data to a lower-privilege context |
| `bfla.admin-function-anonymous` | bfla | API5 | high | Admin-looking GET returns data anonymously |
| `business.sensitive-flow-review` | business-flows | API6 | low / info (manual) | A checkout/transfer/OTP/sign-up style flow has no observed anti-automation signals |
| `ssrf.url-parameter` | ssrf | API7 | info (manual) | A parameter accepts URLs. With a configured callback in comprehensive scans, a tagged probe is sent for out-of-band review. |
| `headers.*` | http-security-headers | API8 | info–medium | HSTS missing/short, `nosniff` missing, HTML without CSP/XFO, version banners, cookie flags, cacheable authenticated responses |
| `cors.reflected-origin` / `cors.wildcard` / `cors.null-origin` / `cors.permissive-preflight` | cors | API8 | info–high | Context-aware: reflection with credentials is high, a wildcard without credentials is info |
| `methods.trace-enabled` / `methods.undocumented-allowed` | http-methods | API8 | low / info | TRACE echo; OPTIONS advertises undocumented risky methods |
| `transport.*` | transport-security | API8 | low–high | Plaintext HTTP, no HTTPS redirect, untrusted or expiring certificate, TLS 1.0/1.1 accepted (when the local TLS library can offer them) |
| `disclosure.stack-trace` / `internal-path` / `secret-leak` | information-disclosure | API8 | low–high | Signatures in normal, malformed-input, unknown-route and invalid-identifier responses |
| `inventory.*` | inventory | API9 | info–medium | Deprecated operations, multiple versions, non-production servers, older undocumented version still serving data |
| `unsafe.open-redirect` / `unsafe.insecure-server-url` | unsafe-consumption | API10 | medium / low | Redirect parameter sends clients to an arbitrary external host; documented plaintext servers |
| `injection.sql-error` | injection | — | high | A quote produces a DB error signature absent from the baseline. A balanced quote that removes the error raises confidence. |
| `injection.nosql-error` | injection | — | medium | Operator-style input yields a NoSQL driver error |
| `injection.command-error` | injection | — | high (medium conf.) | Shell metacharacter yields a shell error signature (no command is executed) |
| `injection.template` | injection | — | high | `{{7*1337}}`-style expression evaluated; a second expression confirms |
| `injection.header-crlf` | injection | — | medium | CR/LF in a query value creates a response header |

## Severity and CVSS

Severity reflects typical impact *for that class of issue when it is confirmed*. APIShield does **not** assign CVSS scores automatically. Analysts can record a CVSS v3.1 vector on a finding, and APIShield computes the base score from it with the FIRST formula (`services/cvss.py`).

## Security score

A 0–100 indicator for prioritization. It is not a compliance metric.

```
score = max(0, round(100 − Σ weight(severity) × factor(confidence)))
weight:  critical 25 · high 12 · medium 5 · low 1.5 · info 0
factor:  confirmed 1.0 · high 0.9 · medium 0.6 · low 0.3 · needs_manual_verification 0.2
```

The dashboard score is computed over **open** findings: statuses `new`, `confirmed`, `in_remediation` and `reopened`.
