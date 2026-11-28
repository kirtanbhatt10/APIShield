from collections.abc import Iterator

import pytest
from fastapi.testclient import TestClient

from apishield.api.deps import api_limiter, auth_limiter
from apishield.core import database
from apishield.core.migrate import upgrade

PASSWORD = "correct-horse-battery-staple"


@pytest.fixture()
def client(tmp_path) -> Iterator[TestClient]:
    url = f"sqlite:///{tmp_path / 'test.db'}"
    upgrade(url)  # exercise real migrations
    database.configure(url)
    auth_limiter.reset()
    api_limiter.reset()
    from apishield.main import create_app
    from apishield.workers import reset_worker

    reset_worker()
    with TestClient(create_app()) as c:
        yield c
    reset_worker()


def register(client: TestClient, email: str = "owner@example.com", ws: str = "Acme") -> dict:
    r = client.post("/api/v1/auth/register", json={"email": email, "password": PASSWORD,
                                                   "workspace_name": ws})
    assert r.status_code == 201, r.text
    return {"Authorization": f"Bearer {r.json()['access_token']}"}


@pytest.fixture()
def owner(client) -> dict:
    return register(client)


def make_target(client, headers, url="https://api.example.com", **extra) -> dict:
    body = {"name": extra.pop("name", "Example API"), "base_url": url, **extra}
    r = client.post("/api/v1/targets", json=body, headers=headers)
    assert r.status_code == 201, r.text
    return r.json()


def authorize(client, headers, target_id) -> None:
    r = client.post(f"/api/v1/targets/{target_id}/authorizations", headers=headers, json={
        "confirm": True, "authorized_by": "Owner of the API",
        "statement": "I own this API and authorize security testing."})
    assert r.status_code == 201, r.text
