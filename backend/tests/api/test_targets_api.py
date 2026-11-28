import json

from tests.api.conftest import authorize, make_target, register
from tests.labs.vulnerable_api import LAB_OPENAPI


def test_create_target_defaults_scope_to_base_url(client, owner):
    t = make_target(client, owner, "https://api.example.com/v1")
    assert t["allowed_hosts"] == ["api.example.com"]
    assert t["allowed_ports"] == [443]
    assert t["authorized"] is False


def test_scope_validation(client, owner):
    bad = [
        {"allowed_hosts": ["*"]},
        {"allowed_hosts": ["other.example.com"]},  # base URL outside own scope
        {"allowed_ports": [70000]},
        {"allowed_methods": ["BREW"]},
        {"default_headers": {"Authorization": "Bearer x"}},
        {"lab_mode": True, "base_url": "ftp://x"},
    ]
    for i, extra in enumerate(bad):
        body = {"name": f"t{i}", "base_url": "https://api.example.com", **extra}
        assert client.post("/api/v1/targets", json=body, headers=owner).status_code in (400, 422)


def test_target_crud_and_tenant_isolation(client, owner):
    t = make_target(client, owner)
    other = register(client, "intruder@example.com", "Other")
    assert client.get(f"/api/v1/targets/{t['id']}", headers=other).status_code == 404
    assert client.patch(f"/api/v1/targets/{t['id']}", headers=other,
                        json={"name": "pwned"}).status_code == 404
    assert client.get("/api/v1/targets", headers=other).json()["total"] == 0
    r = client.patch(f"/api/v1/targets/{t['id']}", headers=owner, json={"enabled": False})
    assert r.json()["enabled"] is False
    assert client.delete(f"/api/v1/targets/{t['id']}", headers=owner).status_code == 204
    assert client.get(f"/api/v1/targets/{t['id']}", headers=owner).status_code == 404


def test_authorization_invalidated_by_scope_change(client, owner):
    t = make_target(client, owner)
    authorize(client, owner, t["id"])
    assert client.get(f"/api/v1/targets/{t['id']}", headers=owner).json()[
        "authorization_current"] is True
    client.patch(f"/api/v1/targets/{t['id']}", headers=owner, json={"max_requests": 900})
    got = client.get(f"/api/v1/targets/{t['id']}", headers=owner).json()
    assert got["authorized"] is True and got["authorization_current"] is False
    r = client.post("/api/v1/scans", headers=owner, json={"target_id": t["id"]})
    assert r.status_code == 403 and "Re-confirm" in r.json()["detail"]


def test_scan_requires_authorization(client, owner):
    t = make_target(client, owner)
    r = client.post("/api/v1/scans", headers=owner, json={"target_id": t["id"]})
    assert r.status_code == 403
    assert "authorization" in r.json()["detail"].lower()


def test_authorization_must_be_confirmed(client, owner):
    t = make_target(client, owner)
    r = client.post(f"/api/v1/targets/{t['id']}/authorizations", headers=owner, json={
        "confirm": False, "authorized_by": "me", "statement": "trust me please"})
    assert r.status_code == 422


def test_auth_profile_secrets_never_returned(client, owner):
    t = make_target(client, owner)
    secret = "super-secret-token-value-123"
    r = client.post(f"/api/v1/targets/{t['id']}/auth-profiles", headers=owner, json={
        "name": "alice", "auth_type": "bearer", "secret": secret})
    assert r.status_code == 201
    assert secret not in r.text
    assert r.json()["has_secret"] is True
    assert r.json()["secret_hint"].startswith("supe")
    listed = client.get(f"/api/v1/targets/{t['id']}/auth-profiles", headers=owner)
    assert secret not in listed.text
    # stored encrypted
    from apishield.core import database
    from apishield.models import AuthenticationProfile

    with database.session_factory()() as db:
        row = db.query(AuthenticationProfile).one()
        assert secret not in (row.encrypted_secret or "")
    # rotation
    r = client.patch(f"/api/v1/targets/{t['id']}/auth-profiles/{r.json()['id']}",
                     headers=owner, json={"secret": "rotated-secret-value-456"})
    assert r.json()["rotated_at"] is not None
    assert client.delete(f"/api/v1/targets/{t['id']}/auth-profiles/{r.json()['id']}",
                         headers=owner).status_code == 204


def test_openapi_import_and_explorer(client, owner):
    t = make_target(client, owner, "http://127.0.0.1:9", allowed_ports=[9])
    r = client.post(f"/api/v1/targets/{t['id']}/import", headers=owner,
                    json={"content": json.dumps(LAB_OPENAPI)})
    assert r.status_code == 200, r.text
    assert r.json()["imported"] == 10
    eps = client.get(f"/api/v1/targets/{t['id']}/endpoints?page_size=50", headers=owner).json()
    assert eps["total"] == 10
    user = next(e for e in eps["items"] if e["path"] == "/api/v2/users/{user_id}")
    assert user["requires_auth"] is True
    health = next(e for e in eps["items"] if e["path"] == "/api/v2/health")
    assert health["requires_auth"] is False
    filtered = client.get(f"/api/v1/targets/{t['id']}/endpoints?q=admin", headers=owner).json()
    assert filtered["total"] == 1
    # re-import updates rather than duplicates
    r = client.post(f"/api/v1/targets/{t['id']}/import", headers=owner,
                    json={"content": json.dumps(LAB_OPENAPI)})
    assert r.json()["updated"] == 10 and r.json()["imported"] == 0


def test_import_rejects_invalid_and_oversized(client, owner):
    t = make_target(client, owner)
    for content in ["not: [valid", '{"hello": 1}', '{"openapi": "2.0", "paths": {}}']:
        r = client.post(f"/api/v1/targets/{t['id']}/import", headers=owner,
                        json={"content": content})
        assert r.status_code == 422
    r = client.post(f"/api/v1/targets/{t['id']}/import/file", headers=owner,
                    files={"file": ("x.exe", b"MZ...", "application/octet-stream")})
    assert r.status_code == 415
    from apishield.core.config import get_settings

    big = b'{"openapi":"3.0.0","paths":{}, "x":"' + b"a" * (get_settings().max_upload_bytes) + b'"}'
    r = client.post(f"/api/v1/targets/{t['id']}/import/file", headers=owner,
                    files={"file": ("big.json", big, "application/json")})
    assert r.status_code == 413


def test_import_file_yaml(client, owner):
    import yaml

    t = make_target(client, owner)
    r = client.post(f"/api/v1/targets/{t['id']}/import/file", headers=owner,
                    files={"file": ("spec.yaml", yaml.safe_dump(LAB_OPENAPI).encode(),
                                    "application/yaml")})
    assert r.status_code == 200 and r.json()["format"] == "openapi"


def test_manual_endpoint(client, owner):
    t = make_target(client, owner)
    r = client.post(f"/api/v1/targets/{t['id']}/endpoints", headers=owner, json={
        "method": "GET", "path": "/status", "name": "Status"})
    assert r.status_code == 201
    assert client.post(f"/api/v1/targets/{t['id']}/endpoints", headers=owner, json={
        "method": "GET", "path": "/status"}).status_code == 409
    assert client.post(f"/api/v1/targets/{t['id']}/endpoints", headers=owner, json={
        "method": "GET", "path": "no-slash"}).status_code == 422
