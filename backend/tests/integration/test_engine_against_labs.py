"""End-to-end engine tests against intentionally vulnerable and hardened local APIs.

Only 127.0.0.1 lab servers started by the test suite are scanned.
"""

import pytest

from apishield.engine.assemble import ScanPlan, execute
from apishield.engine.base import ScanOptions
from apishield.engine.http import ClientLimits
from apishield.engine.models import AuthContext
from apishield.importers.openapi import parse_openapi
from tests.labs.vulnerable_api import ADMIN, ALICE, BOB, LAB_OPENAPI


def bearer(name: str, token: str, privilege: int = 1, role: str = "user") -> AuthContext:
    return AuthContext(name=name, role=role, privilege=privilege, auth_type="bearer",
                       headers={"Authorization": f"Bearer {token}"}, secret=token,
                       secret_header="Authorization", secret_prefix="Bearer ")


def plan_for(url: str, profile: str = "standard", **kw) -> ScanPlan:
    api = parse_openapi(LAB_OPENAPI)
    return ScanPlan(
        base_url=url, endpoints=api.endpoints, lab_mode=True,
        limits=ClientLimits(max_requests=600, max_concurrency=4, rate_limit_rps=0, timeout=5),
        auth_contexts=[bearer("alice", ALICE), bearer("bob", BOB),
                       bearer("admin", ADMIN, privilege=2, role="admin")],
        options=ScanOptions(profile=profile, object_ids={"alice": {"user_id": "1"}}, **kw),
        spec=api.raw, spec_servers=api.servers)


async def _scan(url: str, profile: str = "standard", **kw):
    logs: list[str] = []
    result = await execute(plan_for(url, profile, **kw), log=lambda lvl, m: logs.append(m))
    assert result.status == "completed", logs
    assert not result.scanner_errors, result.scanner_errors
    return result


async def test_vulnerable_lab_findings(vulnerable_lab):
    result = await _scan(vulnerable_lab.url)
    rules = {f.rule_id for f in result.findings}
    expected = {
        "auth.missing-authentication",  # /api/v2/orders
        "auth.jwt-none-accepted",
        "bola.cross-user-object-access",
        "bfla.privileged-function-low-privilege",
        "property.sensitive-fields-exposed",
        "injection.sql-error",
        "injection.template",
        "injection.header-crlf",
        "unsafe.open-redirect",
        "cors.reflected-origin",
        "disclosure.stack-trace",
        "resource.page-size-unbounded",
        "inventory.undocumented-old-version",
        "headers.nosniff-missing",
        "headers.version-disclosure",
        "transport.plaintext-http",
    }
    missing = expected - rules
    assert not missing, f"missing: {missing}; got {sorted(rules)}"
    assert result.security_score < 30
    jwt_none = next(f for f in result.findings if f.rule_id == "auth.jwt-none-accepted")
    assert jwt_none.severity.value == "critical"
    # Evidence never contains raw credentials
    for f in result.findings:
        for ev in f.evidence:
            blob = str(ev.request_headers) + (ev.request_url or "") + (ev.response_excerpt or "")
            for token in (ALICE, BOB, ADMIN):
                assert token not in blob
            assert "$argon2id$lab1" not in blob


async def test_hardened_lab_has_no_high_findings(hardened_lab):
    result = await _scan(hardened_lab.url)
    high = [f for f in result.findings if f.severity.value in ("critical", "high")]
    assert not high, [(f.rule_id, f.description) for f in high]
    rules = {f.rule_id for f in result.findings}
    for absent in ("bola.cross-user-object-access", "injection.sql-error", "cors.reflected-origin",
                   "unsafe.open-redirect", "auth.missing-authentication",
                   "disclosure.stack-trace", "resource.page-size-unbounded"):
        assert absent not in rules


async def test_passive_profile_sends_only_safe_methods(vulnerable_lab):
    methods: set[str] = set()
    plan = plan_for(vulnerable_lab.url, "passive")
    from apishield.engine import assemble

    result = await assemble.execute(plan, log=lambda *a: None)
    assert result.status == "completed"
    assert result.requests_made > 0
    for f in result.findings:
        for ev in f.evidence:
            if ev.request_method:
                methods.add(ev.request_method)
    assert methods <= {"GET", "HEAD", "OPTIONS", "TRACE"}


async def test_budget_is_enforced(vulnerable_lab):
    plan = plan_for(vulnerable_lab.url)
    plan.limits.max_requests = 7
    result = await execute(plan)
    assert result.requests_made <= 7
    assert any("budget" in n.lower() for n in result.notes)


async def test_cancellation(vulnerable_lab):
    calls = {"n": 0}

    def stop() -> bool:
        calls["n"] += 1
        return calls["n"] > 5

    result = await execute(plan_for(vulnerable_lab.url), should_stop=stop)
    assert result.status == "cancelled"


async def test_lab_mode_requires_flag(vulnerable_lab):
    plan = plan_for(vulnerable_lab.url)
    plan.lab_mode = False
    result = await execute(plan)
    assert result.requests_made == 0
    assert result.requests_blocked > 0


@pytest.mark.parametrize("profile", ["passive", "standard"])
async def test_intrusive_scanners_excluded_without_confirmation(vulnerable_lab, profile):
    result = await _scan(vulnerable_lab.url, profile)
    assert "mass-assignment" not in result.scanners_run
