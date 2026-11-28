# Quick start

This walkthrough scans the **bundled intentionally vulnerable lab**, a local API that the test suite also uses, so you can see real findings without touching any external system.

## 1. Start the lab and APIShield

```bash
python -m venv .venv && . .venv/bin/activate
pip install -e "backend[dev]"

# Terminal 1: the vulnerable lab on 127.0.0.1:8766 (local only; never expose it)
cd backend && python -c "import uvicorn; from tests.labs.vulnerable_api import make_app; uvicorn.run(make_app(), host='127.0.0.1', port=8766)"

# Terminal 2: APIShield with lab mode allowed on this instance
export APISHIELD_SECRET_KEY=$(python -c "import secrets; print(secrets.token_urlsafe(48))")
export APISHIELD_ALLOW_PRIVATE_TARGETS=true
cd backend && apishield server

# Terminal 3: dashboard
cd frontend && npm ci && npm run dev
```

Open <http://localhost:5173> and create a workspace.

## 2. Add the target

**Targets → Add target**: name `Lab API`, base URL `http://127.0.0.1:8766`, environment `testing`, and turn on **Isolated lab mode**. The scope defaults to host `127.0.0.1` and port `8766`.

## 3. Import the API description

On the target page, paste `frontend/e2e/lab-openapi.json` (or upload it) and select **Import**. Ten endpoints appear. The `servers` entry is shown for reference only and is **not** added to scope.

## 4. Add user contexts

The lab accepts HS256 JWTs. Print two lab-only tokens:

```bash
cd backend && python -c "from tests.labs.vulnerable_api import ALICE, BOB; print(ALICE); print(BOB)"
```

**Authentication → Add context** twice: `alice` (type JWT, *Default*) and `bob` (type JWT). Secrets are encrypted at rest and never shown again.

## 5. Record authorization

**Authorization**: enter who granted permission and a reference, tick the confirmation and select **Record authorization**. This attestation is bound to the current scope. If you change the scope later, you have to confirm again.

## 6. Scan

Select **Scan**, choose the **Standard** profile, and under *Advanced options* set object identifiers to `{"alice": {"user_id": "1"}}` so the BOLA check knows that object 1 belongs to alice. Then start the scan.

The scan page shows live progress and the log. In a few seconds you should see findings such as:

* **Critical**: JWT with alg `none` accepted
* **High**: SQL injection indicator, object of one user readable by another user, sensitive properties returned, CORS reflecting arbitrary origins with credentials, endpoint returning data without authentication
* **Medium**: CRLF header injection, open redirect, stack trace exposure, unbounded page size, undocumented old API version

## 7. Triage and report

Open a finding to review the redacted evidence and reproduction steps, change its status and add notes. Then go to **Security Reports** and generate an HTML, JSON or PDF report.

## Same thing from the CLI

```bash
export LAB_ALICE=$(cd backend && python -c "from tests.labs.vulnerable_api import ALICE; print(ALICE)")
APISHIELD_ALLOW_PRIVATE_TARGETS=true apishield scan \
  --spec frontend/e2e/lab-openapi.json --base-url http://127.0.0.1:8766 \
  --lab-mode --i-am-authorized --bearer-env LAB_ALICE --fail-on high
echo $?   # 1 = policy violation (high/critical findings present)
```
