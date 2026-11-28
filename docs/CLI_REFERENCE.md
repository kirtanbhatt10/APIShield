# CLI reference

`pip install ./backend` installs the `apishield` command. Run `apishield --help` or `apishield <command> --help` at any time.

## Exit codes

| Code | Meaning |
|---|---|
| `0` | Success: the scan completed and the policy gate passed |
| `1` | Policy violation: findings at or above `--fail-on`, or risk above `--max-risk` |
| `2` | Invalid usage or configuration: bad options, missing spec/env var/API key, authorization not confirmed, HTTP 4xx from the server |
| `3` | Execution failure: the scan failed or was cancelled, the server is unreachable or returned 5xx |

## Configuration

Precedence: command-line options > `apishield.toml` (current directory, `--config`, or `APISHIELD_CONFIG`) > defaults.

```toml
# apishield.toml
[server]
url = "http://localhost:8000"
api_key_env = "APISHIELD_API_KEY"   # name of the env var holding the key

[scan]
profile = "standard"
fail_on = "high"
rate_limit = 5
max_requests = 500
```

Environment: `APISHIELD_URL`, `APISHIELD_API_KEY`, `APISHIELD_CONFIG`, and `APISHIELD_ALLOW_PRIVATE_TARGETS` (required together with `--lab-mode`).

## `apishield scan`

Local mode scans from a spec and/or base URL and needs no server. Server mode (`--target`) runs on an APIShield server and polls until the scan finishes.

| Option | Description |
|---|---|
| `--spec PATH` | OpenAPI 3.x / Swagger 2.0 / Postman file |
| `--base-url URL` | Target base URL (defaults to the first server in the spec) |
| `--target ID` | Server mode: scan a registered, authorized target |
| `--profile` | `passive`, `standard` (default), `comprehensive`, or a custom server profile |
| `--category ID` | Restrict to scanner IDs or categories (repeatable) |
| `--i-am-authorized` | Confirms you own or may test the target (required non-interactively) |
| `--bearer-env VAR` | Bearer token for the primary context, read from `$VAR` |
| `--context NAME=VAR[:privilege]` | Extra bearer contexts (privilege 0/1/2). Two regular users enable BOLA checks. |
| `--header-env Header=VAR` | Credential sent in a custom header |
| `--allowed-host`, `--allowed-path`, `--denied-path` | Scope (repeatable). Defaults to the base URL host and port, all paths. |
| `--rate-limit`, `--max-requests`, `--concurrency`, `--timeout`, `--max-duration` | Limits |
| `--lab-mode` | Allow loopback/private targets (also needs `APISHIELD_ALLOW_PRIVATE_TARGETS=true`) |
| `--confirm-intrusive` | Run intrusive tests (comprehensive only) |
| `--format` | `human` (default), `json`, `sarif` |
| `--output PATH` | Write results to a file |
| `--fail-on` | `critical`, `high` (default), `medium`, `low`, `info`, `none` |
| `--max-risk N` | Fail when `100 - security_score > N` |
| `--baseline PATH` | Previous JSON results (or `{"fingerprints": [...]}`); known findings don't fail the gate |
| `--ignore-rule ID` | Ignore a rule ID for gating (repeatable) |
| `-q / --quiet` | Suppress progress output (stderr) |

Results go to stdout (JSON/SARIF) or a file. Progress and warnings go to stderr, so `--format json > out.json` stays clean. Output contains only redacted evidence.

## Server-mode commands

| Command | Description |
|---|---|
| `apishield target add --name N --base-url U [--allowed-host H] [--authorize --authorized-by WHO] [--json]` | Register a target (optionally record authorization) |
| `apishield target list [--json]` | List targets |
| `apishield target show ID [--json]` | Show scope and status |
| `apishield import openapi FILE [--target ID] [--replace] [--json]` | Without `--target`: parse locally and list endpoints. With it: import on the server. |
| `apishield results --scan-id ID [--json]` | Scan status and findings |
| `apishield findings list [--severity S] [--status S] [--target ID] [--open] [--limit N] [--json]` | Query findings |
| `apishield report --scan-id ID --format html|json|pdf [--output PATH] [--strict] [--no-evidence]` | Generate and download a report |

## Operations

| Command | Description |
|---|---|
| `apishield server [--host] [--port] [--reload]` | Run the API (and bundled dashboard) |
| `apishield worker` | Redis-backed scan worker |
| `apishield db upgrade [REVISION]` | Apply migrations |
| `apishield rules [--json]` | List scanners, OWASP mapping and profiles |
| `apishield version` | Print version |
