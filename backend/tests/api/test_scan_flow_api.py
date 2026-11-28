"""Full flow through the REST API against the local vulnerable lab (127.0.0.1 only)."""

import json
from urllib.parse import urlsplit

from apishield.workers import get_worker
from tests.api.conftest import authorize, make_target
from tests.labs.vulnerable_api import ALICE, BOB, LAB_OPENAPI


def setup_lab_target(client, owner, lab_url: str) -> dict:
    port = urlsplit(lab_url).port
    t = make_target(client, owner, lab_url, lab_mode=True, allowed_ports=[port],
                    rate_limit_rps=100, max_requests=800, name="Lab")
    client.post(f"/api/v1/targets/{t['id']}/import", headers=owner,
                json={"content": json.dumps(LAB_OPENAPI)})
    for name, tok in (("alice", ALICE), ("bob", BOB)):
        r = client.post(f"/api/v1/targets/{t['id']}/auth-profiles", headers=owner, json={
            "name": name, "auth_type": "jwt", "secret": tok, "is_default": name == "alice"})
        assert r.status_code == 201
    authorize(client, owner, t["id"])
    return t


def run_scan(client, owner, target_id: str, **body) -> dict:
    r = client.post("/api/v1/scans", headers=owner, json={"target_id": target_id, **body})
    assert r.status_code == 202, r.text
    scan = r.json()
    get_worker().wait(scan["id"], timeout=120)
    return client.get(f"/api/v1/scans/{scan['id']}", headers=owner).json()


def test_scan_lifecycle_findings_and_reports(client, owner, vulnerable_lab):
    t = setup_lab_target(client, owner, vulnerable_lab.url)
    scan = run_scan(client, owner, t["id"], object_ids={"alice": {"user_id": "1"}})
    assert scan["status"] == "completed", scan
    assert scan["findings_count"] > 5
    assert scan["requests_made"] > 0
    assert scan["security_score"] is not None and scan["security_score"] < 50
    logs = client.get(f"/api/v1/scans/{scan['id']}/logs", headers=owner).json()
    assert any("Scan completed" in entry["message"] for entry in logs)
    assert not any(ALICE in entry["message"] for entry in logs)

    # findings: filters, details, redacted evidence
    page = client.get(f"/api/v1/findings?scan_id={scan['id']}&page_size=100",
                      headers=owner).json()
    rules = {f["rule_id"] for f in page["items"]}
    assert {"bola.cross-user-object-access", "injection.sql-error",
            "auth.jwt-none-accepted"} <= rules
    crit = client.get("/api/v1/findings?severity=critical", headers=owner).json()
    assert crit["total"] >= 1 and all(f["severity"] == "critical" for f in crit["items"])
    bola = next(f for f in page["items"] if f["rule_id"] == "bola.cross-user-object-access")
    detail = client.get(f"/api/v1/findings/{bola['id']}", headers=owner)
    assert detail.status_code == 200
    body = detail.text
    assert ALICE not in body and BOB not in body and "$argon2id$lab1" not in body
    d = detail.json()
    assert d["evidence"] and d["reproduction"] and d["remediation"]
    assert d["history"][0]["action"] == "detected"

    # lifecycle
    fid = bola["id"]
    r = client.post(f"/api/v1/findings/{fid}/status", headers=owner,
                    json={"status": "false_positive"})
    assert r.status_code == 409  # justification required
    r = client.post(f"/api/v1/findings/{fid}/status", headers=owner,
                    json={"status": "confirmed", "note": "verified with DB owner"})
    assert r.json()["status"] == "confirmed"
    r = client.post(f"/api/v1/findings/{fid}/status", headers=owner, json={"status": "resolved"})
    assert r.json()["status"] == "resolved" and r.json()["resolved_at"]
    assert client.post(f"/api/v1/findings/{fid}/status", headers=owner,
                       json={"status": "new"}).status_code == 409
    client.post(f"/api/v1/findings/{fid}/notes", headers=owner, json={"note": "patched in #42"})
    r = client.post(f"/api/v1/findings/{fid}/cvss", headers=owner,
                    json={"vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N"})
    assert r.json()["cvss_score"] == 6.5

    # re-scan: the resolved (still vulnerable) issue is reopened, not duplicated
    scan2 = run_scan(client, owner, t["id"], object_ids={"alice": {"user_id": "1"}})
    assert scan2["status"] == "completed"
    again = client.get(f"/api/v1/findings/{fid}", headers=owner).json()
    assert again["status"] == "reopened"
    assert again["occurrences"] == 2
    total_bola = client.get("/api/v1/findings?q=bola.cross-user", headers=owner).json()["total"]
    assert total_bola == 1

    # dashboard is computed from these real records
    dash = client.get("/api/v1/dashboard/summary", headers=owner).json()
    assert dash["targets"] == 1 and dash["scans"]["completed"] == 2
    assert dash["open_findings"]["critical"] >= 1
    assert dash["recent_scans"][0]["id"] == scan2["id"]

    # reports in every format
    for fmt in ("json", "html", "pdf"):
        r = client.post("/api/v1/reports", headers=owner,
                        json={"scan_id": scan2["id"], "format": fmt})
        assert r.status_code == 201, r.text
        dl = client.get(f"/api/v1/reports/{r.json()['id']}/download", headers=owner)
        assert dl.status_code == 200
        assert ALICE.encode() not in dl.content
        if fmt == "json":
            data = dl.json()
            assert data["summary"]["total"] == scan2["findings_count"]
            assert data["scope"]["authorization"]["authorized_by"] == "Owner of the API"
        elif fmt == "html":
            assert b"<script" not in dl.content.lower()
            assert b"Executive summary" in dl.content
        else:
            assert dl.content.startswith(b"%PDF")
    strict = client.post("/api/v1/reports", headers=owner, json={
        "scan_id": scan2["id"], "format": "json", "redaction": "strict"})
    data = client.get(f"/api/v1/reports/{strict.json()['id']}/download", headers=owner).json()
    for f in data["findings"]:
        for ev in f["evidence"]:
            assert all(v == "[REDACTED]" for v in ev["request_headers"].values())

    # deterministic explanation (no AI configured)
    r = client.post(f"/api/v1/findings/{fid}/explain", headers=owner, json={"use_ai": True,
                                                                           "consent": False})
    assert r.status_code == 200
    assert r.json()["ai_generated"] is False and r.json()["warnings"]


def test_cancel_scan(client, owner, vulnerable_lab):
    t = setup_lab_target(client, owner, vulnerable_lab.url)
    client.patch(f"/api/v1/targets/{t['id']}", headers=owner, json={"rate_limit_rps": 2})
    authorize(client, owner, t["id"])
    r = client.post("/api/v1/scans", headers=owner, json={"target_id": t["id"]})
    sid = r.json()["id"]
    assert client.post("/api/v1/scans", headers=owner,
                       json={"target_id": t["id"]}).status_code == 409  # one active per target
    c = client.post(f"/api/v1/scans/{sid}/cancel", headers=owner)
    assert c.status_code == 200
    get_worker().wait(sid, timeout=60)
    final = client.get(f"/api/v1/scans/{sid}", headers=owner).json()
    assert final["status"] == "cancelled"


def test_intrusive_requires_comprehensive(client, owner, vulnerable_lab):
    t = setup_lab_target(client, owner, vulnerable_lab.url)
    r = client.post("/api/v1/scans", headers=owner, json={
        "target_id": t["id"], "profile": "standard", "intrusive_confirmed": True})
    assert r.status_code == 400


def test_custom_profile(client, owner, vulnerable_lab):
    r = client.post("/api/v1/scan-profiles", headers=owner, json={
        "slug": "headers-only", "name": "Headers", "base_level": "passive",
        "categories": ["http_security", "cors"]})
    assert r.status_code == 201
    t = setup_lab_target(client, owner, vulnerable_lab.url)
    scan = run_scan(client, owner, t["id"], profile="headers-only")
    assert scan["status"] == "completed"
    cats = {f["category"] for f in client.get(
        f"/api/v1/findings?scan_id={scan['id']}&page_size=100", headers=owner).json()["items"]}
    assert cats and cats <= {"http_security", "cors", "information_disclosure", "misconfiguration"}
    assert "injection" not in cats and "bola" not in cats
    assert any(p["slug"] == "headers-only" for p in
               client.get("/api/v1/scan-profiles", headers=owner).json())


def test_scanner_catalogue_and_workflow(client, owner):
    scanners = client.get("/api/v1/scanners", headers=owner).json()
    assert len(scanners) >= 15 and any(s["intrusive"] for s in scanners)
    wf = client.get("/api/v1/integrations/github-actions/workflow", headers=owner)
    assert wf.status_code == 200
    assert "apishield scan" in wf.text and "--fail-on high" in wf.text
    assert "${{ secrets.APISHIELD_SCAN_TOKEN }}" in wf.text
