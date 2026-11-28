# Reporting

Reports are generated from stored scan data. Nothing in them is synthetic.

## Formats

| Format | Use | Notes |
|---|---|---|
| HTML | Sharing with engineers | Self-contained, no scripts or external resources; strict CSP `<meta>`; prints cleanly |
| PDF | Formal deliverables | Rendered with ReportLab (no browser dependency) |
| JSON | Automation | Same data model as HTML/PDF; includes fingerprints for baselines |

Generate from **Security Reports** in the dashboard, with `apishield report --scan-id ID --format pdf`, through `POST /api/v1/reports`, or with `client.reports.export(scan_id, "report.pdf")`.

## Contents

1. **Executive summary**: target, profile, request totals, blocked requests, findings by severity, partial-scan notice
2. **Assessment scope**: hosts, ports, allowed/denied paths, methods, and the recorded authorization (who granted it, statement, date)
3. **Scan configuration**: profile, budget, rate, concurrency, number of user contexts, whether intrusive tests ran
4. **Scan timestamps** and traffic counters
5. **Endpoints tested**
6. **Vulnerability summary**: severity distribution and OWASP API Top 10 (2023) mapping
7. **Individual findings**: severity, confidence, status, OWASP, CWE, analyst CVSS (if set), description, impact, reproduction steps, remediation, references, and up to three evidence items
8. **False positives and accepted risks**, listed separately
9. **Limitations** of automated testing, plus scan warnings and errors

## Redaction controls

| Level | Behaviour |
|---|---|
| `standard` | Evidence is already redacted at capture time: credentials, cookies, API keys, JWTs, provider tokens, private keys, password-like JSON fields and sensitive query parameters |
| `strict` | Additionally masks every request header value, removes request bodies, keeps only a few diagnostic response headers (content-type, server, CORS, location, HSTS) and truncates response excerpts to 200 characters |
| `include_evidence: false` | Omits evidence entirely |

## Access control

Reports belong to a workspace and can only be downloaded by its members. Downloads use `Content-Disposition: attachment`, `Cache-Control: no-store`, `X-Content-Type-Options: nosniff` and a `sandbox` CSP. Each report stores its SHA-256 for integrity checks. Downloads are audit-logged.
