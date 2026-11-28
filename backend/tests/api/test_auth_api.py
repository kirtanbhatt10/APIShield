from tests.api.conftest import PASSWORD, register


def test_register_login_me(client):
    register(client)
    r = client.post("/api/v1/auth/login", json={"email": "OWNER@example.com",
                                                "password": PASSWORD})
    assert r.status_code == 200
    token = r.json()["access_token"]
    me = client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {token}"}).json()
    assert me["email"] == "owner@example.com"
    assert me["role"] == "admin"
    assert "password_hash" not in me


def test_weak_password_rejected(client):
    r = client.post("/api/v1/auth/register", json={"email": "a@example.com", "password": "Zq9!x"})
    assert r.status_code == 422
    assert "Zq9!x" not in r.text  # submitted values are never echoed


def test_duplicate_email(client):
    register(client)
    r = client.post("/api/v1/auth/register", json={"email": "owner@example.com",
                                                   "password": PASSWORD})
    assert r.status_code == 409


def test_bad_login_and_lockout(client):
    register(client)
    for _ in range(5):
        r = client.post("/api/v1/auth/login", json={"email": "owner@example.com",
                                                    "password": "wrong-password-123"})
        assert r.status_code == 401
    r = client.post("/api/v1/auth/login", json={"email": "owner@example.com",
                                                "password": PASSWORD})
    assert r.status_code == 423


def test_login_rate_limited(client):
    codes = [client.post("/api/v1/auth/login", json={"email": "x@example.com",
                                                     "password": "nope-nope-nope"}).status_code
             for _ in range(12)]
    assert 429 in codes


def test_unauthenticated_and_tampered_tokens(client):
    assert client.get("/api/v1/targets").status_code == 401
    h = register(client)
    token = h["Authorization"].split()[1]
    head, body, sig = token.split(".")
    import base64
    import json

    none_header = base64.urlsafe_b64encode(json.dumps({"alg": "none"}).encode()).rstrip(b"=")
    for bad in [f"{head}.{body}.{sig[:-2]}AA", f"{none_header.decode()}.{body}.", "garbage"]:
        assert client.get("/api/v1/targets",
                          headers={"Authorization": f"Bearer {bad}"}).status_code == 401


def test_api_keys(client, owner):
    r = client.post("/api/v1/api-keys", json={"name": "ci"}, headers=owner)
    assert r.status_code == 201
    key = r.json()["key"]
    assert key.startswith("ask_")
    listed = client.get("/api/v1/api-keys", headers=owner).json()
    assert "key" not in listed[0] and "key_hash" not in listed[0]
    assert client.get("/api/v1/targets", headers={"X-API-Key": key}).status_code == 200
    assert client.get("/api/v1/targets",
                      headers={"Authorization": f"Bearer {key}"}).status_code == 200
    # an API key cannot mint more keys
    assert client.post("/api/v1/api-keys", json={"name": "x"},
                       headers={"X-API-Key": key}).status_code == 403
    client.delete(f"/api/v1/api-keys/{r.json()['id']}", headers=owner)
    assert client.get("/api/v1/targets", headers={"X-API-Key": key}).status_code == 401


def test_rbac_viewer_cannot_write(client, owner):
    r = client.post("/api/v1/users", headers=owner, json={
        "email": "viewer@example.com", "password": PASSWORD, "role": "viewer"})
    assert r.status_code == 201
    tok = client.post("/api/v1/auth/login", json={"email": "viewer@example.com",
                                                  "password": PASSWORD}).json()["access_token"]
    v = {"Authorization": f"Bearer {tok}"}
    assert client.get("/api/v1/targets", headers=v).status_code == 200
    assert client.post("/api/v1/targets", headers=v, json={
        "name": "x", "base_url": "https://a.example.com"}).status_code == 403
    assert client.get("/api/v1/users", headers=v).status_code == 403
    assert client.get("/api/v1/audit-logs", headers=v).status_code == 403


def test_admin_cannot_demote_self(client, owner):
    me = client.get("/api/v1/auth/me", headers=owner).json()
    r = client.patch(f"/api/v1/users/{me['id']}", headers=owner, json={"role": "viewer"})
    assert r.status_code == 400


def test_security_headers_present(client, owner):
    r = client.get("/api/v1/targets", headers=owner)
    assert r.headers["x-content-type-options"] == "nosniff"
    assert r.headers["x-frame-options"] == "DENY"
    assert r.headers["cache-control"] == "no-store"
    assert "default-src 'none'" in r.headers["content-security-policy"]


def test_audit_log_records_actions(client, owner):
    logs = client.get("/api/v1/audit-logs", headers=owner).json()["items"]
    assert any(entry["action"] == "auth.register" for entry in logs)
