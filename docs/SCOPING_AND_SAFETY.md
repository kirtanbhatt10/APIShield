# Scoping and safety

APIShield sends real HTTP requests. Its guardrails exist so that operators cannot accidentally test systems they are not authorized to test, and so that malicious input (specifications, redirects, DNS) cannot turn APIShield into an attack tool.

## Authorization gate

* A target cannot be actively scanned until an analyst records an **authorization**. The record holds who granted permission, a statement or reference, an optional expiry and a **snapshot of the scope**.
* If the scope (base URL, hosts, ports, paths, methods, limits or lab mode) changes afterwards, the authorization no longer matches and scans are refused until it is confirmed again.
* Authorizations, scope changes and scans are recorded in the audit log.
* CLI local mode requires `--i-am-authorized`, or an interactive confirmation when it runs in a terminal.

## Scope

| Setting | Enforcement |
|---|---|
| Allowed hosts | Exact hostnames or `*.domain` wildcards (subdomains only). A bare `*` is rejected. The default is the base URL host. |
| Allowed ports | Explicit list. The default is the base URL's port. |
| Allowed / denied paths | Glob patterns on the **normalized** path. Paths are percent-decoded twice, dot segments are resolved, and NUL bytes and backslashes are rejected. Denied paths are checked first. |
| Methods | Allow-list. A request with any other method is never sent. |
| Budget & pacing | `max_requests` (hard stop), `rate_limit_rps` (global pacing), `max_concurrency`, `request_timeout`, `max_duration_seconds` |

The scope is **never expanded automatically**. Imported `servers` entries, Postman hosts and redirect targets are shown to you but are never added to it.

## Request validation pipeline (`apishield.security.scope.ScopeGuard`)

1. **Strict URL parsing.** Only `http` and `https`. URLs with userinfo (`user@host`), whitespace, control characters or backslashes are rejected, and so are ambiguous numeric hosts (`2130706433`, `0x7f000001`, `127.1`). Hostnames are IDNA-normalized.
2. **Static scope checks:** scheme, host, port, method, denied paths and allowed paths.
3. **Address checks.** IP literals and **every** address a hostname resolves to are classified. These are always refused: cloud metadata (`169.254.169.254`, `fd00:ec2::254`, `100.100.100.200`, `192.0.0.192`, `169.254.170.2`, `metadata.google.internal`…), link-local, multicast and unspecified addresses. These are refused unless lab mode is on: loopback, private, CGNAT (`100.64/10`), reserved and other non-global ranges. IPv4-mapped IPv6 addresses are unwrapped before they are checked.
4. **DNS pinning.** The first validated address is pinned for the whole scan. The engine connects to that IP and sends the original `Host` header and TLS SNI, so certificates are still verified against the real hostname. A rebinding answer is never used.
5. **Redirects.** These are never followed by the HTTP library. When a check needs to follow one, each `Location` goes back through steps 1–4. An out-of-scope redirect is recorded and not requested.

## Lab mode

Testing `localhost` or private addresses requires **both** of these:

* the instance flag `APISHIELD_ALLOW_PRIVATE_TARGETS=true`, and
* lab mode enabled on the individual target, or `--lab-mode` in the CLI.

Even in lab mode, cloud-metadata and link-local addresses stay blocked.

## What APIShield never does

* Brute force, password guessing or credential stuffing
* Denial-of-service or load testing (the rate-limit check is a bounded 15-request burst at the configured pace)
* Destructive payloads: no `DROP`, `DELETE`, stacked or `UNION` SQL, no OS commands, no file reads
* Enumeration of identifier ranges: BOLA uses only operator-configured or documented identifiers
* State-changing requests in passive or standard profiles, apart from one malformed-JSON request per write endpoint used to observe error handling. That request is rejected by the parser before any business logic runs. To keep even that out, remove `POST`/`PUT`/`PATCH` from the allowed methods.
* Intrusive tests (mass-assignment record creation) without the comprehensive profile **and** explicit confirmation
* Requests to third-party infrastructure for SSRF testing. SSRF callbacks go only to a URL you configure.

## Secrets

* Target credentials are encrypted with Fernet (`APISHIELD_ENCRYPTION_KEY`) and are write-only through the API.
* Evidence is redacted **before** storage: `Authorization`, cookies, API-key headers, JWTs, provider tokens, private keys, password-like JSON fields and sensitive query parameters.
* Reports offer **strict** redaction, which masks all header values and bodies.
* The CLI reads credentials only from environment variables, never from arguments (which are visible in process lists).
* The AI assistant receives redacted finding summaries and, only on explicit request, short redacted evidence excerpts. It never receives credentials.
