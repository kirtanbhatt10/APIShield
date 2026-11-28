"""Runs the README example against a real APIShield server and a local lab API.

Requires the backend package (``pip install -e backend``); skipped otherwise.
"""

import json
import os
import socket
import sys
import threading
import time
from pathlib import Path
from urllib.parse import urlsplit

import pytest

pytest.importorskip("apishield")

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "backend"))


def _port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


class Server:
    def __init__(self, app, port):  # type: ignore[no-untyped-def]
        import uvicorn

        self.port = port
        self.srv = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port,
                                                 log_level="error"))
        self.t = threading.Thread(target=self.srv.run, daemon=True)

    def __enter__(self):  # type: ignore[no-untyped-def]
        self.t.start()
        for _ in range(200):
            if self.srv.started:
                break
            time.sleep(0.05)
        return self

    def __exit__(self, *a):  # type: ignore[no-untyped-def]
        self.srv.should_exit = True
        self.t.join(5)


@pytest.fixture(scope="module")
def stack(tmp_path_factory):
    db = tmp_path_factory.mktemp("db") / "sdk.db"
    os.environ.update({"APISHIELD_ENV": "development", "APISHIELD_DATABASE_URL": f"sqlite:///{db}",
                       "APISHIELD_SECRET_KEY": "sdk-live-test-secret-key-0123456789abcdef",
                       "APISHIELD_ALLOW_PRIVATE_TARGETS": "true"})
    from apishield.core import database
    from apishield.core.config import get_settings

    get_settings.cache_clear()
    database.configure(f"sqlite:///{db}")
    from apishield.main import create_app
    from tests.labs.vulnerable_api import make_app

    with Server(make_app(False), _port()) as lab, Server(create_app(), _port()) as api:
        yield f"http://127.0.0.1:{api.port}", f"http://127.0.0.1:{lab.port}"


def test_readme_flow(stack, tmp_path):
    import httpx
    from tests.labs.vulnerable_api import ALICE, LAB_OPENAPI

    from apishield_sdk import APIShield

    api_url, lab_url = stack
    tok = httpx.post(f"{api_url}/api/v1/auth/register", json={
        "email": "sdk@example.com", "password": "sdk-test-password-123"}).json()["access_token"]
    key = httpx.post(f"{api_url}/api/v1/api-keys", json={"name": "sdk"},
                     headers={"Authorization": f"Bearer {tok}"}).json()["key"]

    client = APIShield(base_url=api_url, api_key=key)
    target = client.targets.create(name="Development API", base_url=lab_url, lab_mode=True,
                                   allowed_ports=[urlsplit(lab_url).port], rate_limit_rps=50)
    spec = tmp_path / "openapi.json"
    spec.write_text(json.dumps(LAB_OPENAPI))
    assert client.targets.import_spec(target.id, spec).imported == 10
    client.targets.add_auth_profile(target.id, "alice", "jwt", secret=ALICE, is_default=True)
    client.targets.authorize(target.id, "Lab owner", "Local lab owned by the test suite.")

    scan = client.scans.create(target_id=target.id, profile="standard")
    scan = client.scans.wait(scan.id, timeout=180, poll_interval=0.5)
    assert scan.status == "completed"

    results = client.scans.get_results(scan.id)
    assert results.findings
    for finding in results.findings:
        assert finding.title and finding.severity
    detail = client.findings.get(results.findings[0].id)
    assert ALICE not in detail.model_dump_json()

    out = client.reports.export(scan.id, tmp_path / "report.json")
    assert json.loads(out.read_text())["summary"]["total"] == len(results.findings)
    client.close()
