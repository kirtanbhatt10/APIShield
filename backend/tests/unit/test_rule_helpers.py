from datetime import UTC, datetime

import jwt
import pytest

from apishield.engine.models import FindingDraft, security_score
from apishield.engine.runner import deduplicate
from apishield.models import Finding
from apishield.models.enums import Category, Confidence, FindingStatus, Severity
from apishield.rules import jwt_tools
from apishield.rules.common import find_sensitive_fields
from apishield.services.cvss import CvssError, base_score
from apishield.services.findings import TransitionError, transition


def test_jwt_inspection():
    tok = jwt.encode({"sub": "1"}, "k", algorithm="HS256")
    info = jwt_tools.inspect_jwt(tok)
    msgs = " ".join(m for _, m in info.issues)
    assert info.algorithm == "HS256"
    assert "no 'exp'" in msgs and "no 'aud'" in msgs
    good = jwt.encode({"sub": "1", "exp": 4102444800, "iat": 4102441200, "aud": "a",
                       "iss": "i"}, "k", algorithm="HS256")
    assert all(s == "info" for s, _ in jwt_tools.inspect_jwt(good).issues)


def test_tamper_tokens_differ_and_stay_jwt_shaped():
    tok = jwt.encode({"sub": "1"}, "k", algorithm="HS256")
    for forged in (jwt_tools.unsigned_variant(tok), jwt_tools.tampered_signature(tok),
                   jwt_tools.tampered_claims(tok)):
        assert forged != tok and forged.count(".") == 2
        with pytest.raises(jwt.PyJWTError):
            jwt.decode(forged, "k", algorithms=["HS256"])
    assert jwt.get_unverified_header(jwt_tools.unsigned_variant(tok))["alg"] == "none"
    assert not jwt_tools.looks_like_jwt("abc.def")


def test_sensitive_fields():
    assert find_sensitive_fields({"user": {"password_hash": "x", "name": "a"},
                                  "items": [{"cvv": "123"}], "token_type": "bearer",
                                  "secret": ""}) == ["items[].cvv", "user.password_hash"]


@pytest.mark.parametrize("vector,score", [
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8),
    ("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N", 6.5),
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1),
    ("CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:N/I:N/A:N", 0.0),
])
def test_cvss(vector, score):
    assert base_score(vector) == score


def test_cvss_invalid():
    with pytest.raises(CvssError):
        base_score("CVSS:2.0/AV:N")


def draft(sev=Severity.HIGH, conf=Confidence.MEDIUM, path="/a") -> FindingDraft:
    return FindingDraft("r", "t", Category.BOLA, sev, conf, "d", "fix", method="GET", path=path)


def test_dedup_keeps_strongest():
    out = deduplicate([draft(conf=Confidence.LOW), draft(conf=Confidence.CONFIRMED),
                       draft(path="/b")])
    assert len(out) == 2
    assert next(f for f in out if f.path == "/a").confidence == Confidence.CONFIRMED


def test_security_score():
    assert security_score([]) == 100
    assert security_score([(Severity.INFO, Confidence.CONFIRMED)] * 50) == 100
    assert security_score([(Severity.CRITICAL, Confidence.CONFIRMED)] * 5) == 0
    assert security_score([(Severity.HIGH, Confidence.MANUAL)]) > security_score(
        [(Severity.HIGH, Confidence.CONFIRMED)])


def test_lifecycle_transitions():
    f = Finding(status="new", first_seen_at=datetime.now(UTC))
    f.history = []
    transition(f, FindingStatus.CONFIRMED, None, "")
    with pytest.raises(TransitionError):
        transition(f, FindingStatus.NEW, None, "")
    with pytest.raises(TransitionError, match="justification"):
        transition(f, FindingStatus.ACCEPTED_RISK, None, "  ")
    transition(f, FindingStatus.RESOLVED, None, "fixed")
    assert f.resolved_at is not None
    transition(f, FindingStatus.REOPENED, None, "")
    assert f.resolved_at is None and len(f.history) == 3
