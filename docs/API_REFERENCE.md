# REST API reference

Base path: `/api/v1`. Interactive OpenAPI documentation: `/api/docs`. Machine-readable schema: `/api/openapi.json`.

## Authentication

* **JWT**: `POST /auth/login` → `{"access_token", "expires_in"}`, then send `Authorization: Bearer <token>`.
* **API key**: create one in the dashboard (**Integrations**) or with `POST /api-keys`, then send `X-API-Key: ask_…` (or `Authorization: Bearer ask_…`).

Roles: `viewer` (read), `analyst` (manage targets, scans, findings, reports), `admin` (also users and the audit log). Every resource is scoped to the caller's workspace, and IDs from other workspaces return `404`.

Errors look like `{"detail": "..."}`. Validation errors (`422`) list locations and messages but never echo submitted values. Lists are paginated with `page` and `page_size` (max 200) and return `{items, total, page, page_size}`.

## Endpoints

### Auth & users
| Method | Path | Role | Description |
|---|---|---|---|
| POST | `/auth/register` | — | Create a workspace and its first admin (subject to `APISHIELD_ALLOW_REGISTRATION`) |
| POST | `/auth/login` | — | Rate-limited; 5 failures lock the account for 15 minutes |
| POST | `/auth/logout` | any | Records logout (tokens are short-lived) |
| GET | `/auth/me` | any | Current user |
| POST | `/auth/password` | any | Change password |
| GET/POST | `/api-keys` | viewer | List / create (key shown once) |
| DELETE | `/api-keys/{id}` | viewer | Revoke |
| GET/POST | `/users` | admin | List / create users |
| PATCH | `/users/{id}` | admin | Role, active flag, name |

### Targets
| Method | Path | Role | Description |
|---|---|---|---|
| GET/POST | `/targets` | viewer / analyst | List (search `q`, `enabled`) / create with scope |
| GET/PATCH/DELETE | `/targets/{id}` | viewer / analyst | Read (with stats and authorization state) / update / delete |
| GET/POST | `/targets/{id}/authorizations` | viewer / analyst | History / record (`confirm: true` required) |
| DELETE | `/targets/{id}/authorizations/{auth_id}` | analyst | Revoke |
| GET/POST | `/targets/{id}/auth-profiles` | viewer / analyst | User contexts (secrets write-only) |
| PATCH/DELETE | `/targets/{id}/auth-profiles/{pid}` | analyst | Update / rotate secret / delete |
| GET/POST | `/targets/{id}/endpoints` | viewer / analyst | List (`q`, `method`, `tag`) / create manual endpoint |
| GET/DELETE | `/targets/{id}/endpoints/{eid}` | viewer / analyst | Endpoint detail / delete |
| POST | `/targets/{id}/import` | analyst | JSON body `{content, format, replace}` |
| POST | `/targets/{id}/import/file` | analyst | Multipart upload (`.json`, `.yaml`, `.yml`; size-limited) |
| GET | `/targets/{id}/scans` | viewer | Target scan history |

### Scans
| Method | Path | Role | Description |
|---|---|---|---|
| POST | `/scans` | analyst | `{target_id, profile, categories?, auth_profile_ids?, intrusive_confirmed?, ssrf_callback_url?, object_ids?, sensitive_flows?}` → `202` |
| GET | `/scans` | viewer | List (`target_id`, `status`) |
| GET | `/scans/{id}` | viewer | Status, progress, counters, score, severity counts |
| POST | `/scans/{id}/cancel` | analyst | Request cancellation |
| GET | `/scans/{id}/logs` | viewer | Redacted log lines |
| GET | `/scans/{id}/summary` | viewer | Deterministic summary |
| GET | `/scanners` | viewer | Scanner catalogue with OWASP mapping |
| GET/POST | `/scan-profiles` | viewer / analyst | Built-in + custom profiles |
| DELETE | `/scan-profiles/{slug}` | analyst | Delete custom profile |

Scan creation errors: `403` no or stale authorization, or lab mode disabled on the instance · `409` a scan is already active for the target · `400` invalid profile, categories or intrusive flag.

### Findings
| Method | Path | Role | Description |
|---|---|---|---|
| GET | `/findings` | viewer | Filters: `q`, `severity[]`, `status[]`, `category[]`, `confidence[]`, `target_id`, `scan_id`, `open_only`; `sort` = severity, confidence, last_seen, first_seen, title |
| GET | `/findings/{id}` | viewer | Full detail with evidence and history |
| POST | `/findings/{id}/status` | analyst | `{status, note}`; transitions are validated, and accepted risk / false positive need a note |
| POST | `/findings/{id}/notes` | analyst | Analyst note |
| POST | `/findings/{id}/assign` | analyst | `{assignee_id}` |
| POST | `/findings/{id}/cvss` | analyst | `{vector}` (CVSS v3.1) → computed base score |
| POST | `/findings/{id}/explain` | viewer | `{use_ai, consent, include_evidence}` |

### Reports, dashboard, workspace
| Method | Path | Role | Description |
|---|---|---|---|
| POST | `/reports` | analyst | `{scan_id, format: html|json|pdf, redaction: standard|strict, include_evidence, title?}` |
| GET | `/reports` | viewer | List (`scan_id`) |
| GET | `/reports/{id}/download` | viewer | File download (`Content-Disposition`, sandbox CSP) |
| DELETE | `/reports/{id}` | analyst | Delete |
| GET | `/dashboard/summary` | viewer | Aggregates (`days` = 7–365) |
| GET | `/ai/status` | viewer | Provider status |
| GET | `/integrations/github-actions/workflow` | viewer | Generated workflow YAML |
| GET/POST/DELETE | `/integrations` | viewer / analyst | Integration records |
| GET/PATCH | `/settings/me` | viewer | Theme, AI consent, preferences |
| GET | `/audit-logs` | admin | Workspace audit trail |

Health check: `GET /api/health` (no auth).
