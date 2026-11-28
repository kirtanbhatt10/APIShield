# Installation

## Requirements

* Python **3.12+**
* Node.js **20+** (to build or develop the dashboard)
* Optional: PostgreSQL 14+ (production), Redis 6+ (distributed workers), Docker 24+

## Configuration

All settings are environment variables prefixed with `APISHIELD_`. A `.env` file in the working directory is also read. Start from the template:

```bash
cp .env.example .env
python -c "import secrets; print(secrets.token_urlsafe(48))"                                   # APISHIELD_SECRET_KEY
python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"       # APISHIELD_ENCRYPTION_KEY
```

| Variable | Default | Notes |
|---|---|---|
| `APISHIELD_ENV` | `development` | `production` enforces a strong secret and an explicit encryption key |
| `APISHIELD_SECRET_KEY` | random per process | Signs JWTs. **Set it**, otherwise sessions and stored credentials do not survive a restart |
| `APISHIELD_ENCRYPTION_KEY` | derived from secret | Fernet key for stored target credentials (required in production) |
| `APISHIELD_DATABASE_URL` | `sqlite:///./apishield.db` | e.g. `postgresql+psycopg://user:pass@host:5432/apishield` |
| `APISHIELD_ACCESS_TOKEN_MINUTES` | `60` | JWT lifetime |
| `APISHIELD_CORS_ORIGINS` | `http://localhost:5173` | Comma-separated; only needed when the dashboard is served from another origin |
| `APISHIELD_ALLOW_REGISTRATION` | `true` | When `false`, only the first account can self-register |
| `APISHIELD_ALLOW_PRIVATE_TARGETS` | `false` | Instance-wide opt-in for lab mode (loopback/private targets). Keep `false` unless isolated |
| `APISHIELD_MAX_UPLOAD_BYTES` | `5242880` | Spec upload limit |
| `APISHIELD_WORKER_MODE` | `local` | `local` (in-process threads) or `redis` |
| `APISHIELD_REDIS_URL` | `redis://localhost:6379/0` | Used in `redis` mode |
| `APISHIELD_AI_*` | disabled | See [AI assistant](#optional-ai-assistant) |

## From source

```bash
python -m venv .venv && . .venv/bin/activate
pip install -e "backend[dev]"              # add ,postgres and/or ,redis extras as needed
apishield db upgrade                       # applies Alembic migrations (server also does this on start)
apishield server --host 127.0.0.1 --port 8000
```

### Dashboard

Development (hot reload, proxies `/api` to `127.0.0.1:8000`):

```bash
cd frontend && npm ci && npm run dev
```

Production: build the dashboard and copy it into the package, so the API serves it from `/`:

```bash
cd frontend && npm ci && npm run build
rm -rf ../backend/src/apishield/static && cp -r dist ../backend/src/apishield/static
```

## Docker Compose

```bash
cp .env.example .env    # set APISHIELD_SECRET_KEY and APISHIELD_ENCRYPTION_KEY
docker compose up -d --build
```

| Profile | Adds |
|---|---|
| *(default)* | `db` (PostgreSQL 16) and `api` (API + dashboard on `127.0.0.1:8000`) |
| `redis` | `redis` and a `worker` running `apishield worker`; set `APISHIELD_WORKER_MODE=redis` |
| `lab` | the intentionally vulnerable lab API, reachable only inside the Compose network at `http://lab:9000` (needs `APISHIELD_ALLOW_PRIVATE_TARGETS=true` and lab mode on the target) |

Containers run as a non-root user with a read-only root filesystem, `no-new-privileges` and all capabilities dropped. The API port is bound to localhost; put a TLS-terminating reverse proxy in front for remote access.

## Optional AI assistant

```bash
APISHIELD_AI_PROVIDER=openai      # openai | anthropic | gemini | ollama
APISHIELD_AI_MODEL=...            # provider model name
APISHIELD_AI_API_KEY=...          # not needed for ollama
APISHIELD_AI_BASE_URL=...         # optional: OpenAI-compatible gateways, self-hosted Ollama, etc.
```

External providers are only called after the user enables consent in **Settings** *and* confirms per request. Without a provider, deterministic explanations are used.

## Upgrading

```bash
pip install -U ./backend && apishield db upgrade
```
