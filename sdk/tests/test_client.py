import httpx
import pytest

from apishield_sdk import (
    APIShield,
    AuthenticationError,
    ConflictError,
    NotFound,
    ScanTimeout,
    ServerError,
    ValidationError,
)


def make(handler) -> APIShield:
    return APIShield("http://apishield.test", api_key="ask_test", transport=httpx.MockTransport(handler))


def test_requires_credentials():
    with pytest.raises(ValueError):
        APIShield("http://x")


def test_sends_api_key_and_parses_target():
    seen = {}

    def handler(req: httpx.Request) -> httpx.Response:
        seen["key"] = req.headers.get("x-api-key")
        seen["path"] = req.url.path
        return httpx.Response(200, json={"id": "t1", "name": "Dev", "base_url": "https://a.test",
                                         "unknown_future_field": 1})

    t = make(handler).targets.get("t1")
    assert t.id == "t1" and t.name == "Dev"
    assert seen == {"key": "ask_test", "path": "/api/v1/targets/t1"}


@pytest.mark.parametrize("status,exc", [(401, AuthenticationError), (404, NotFound),
                                        (409, ConflictError), (422, ValidationError),
                                        (500, ServerError)])
def test_error_mapping(status, exc):
    client = make(lambda req: httpx.Response(status, json={"detail": "nope"}))
    with pytest.raises(exc) as info:
        client.targets.get("x")
    assert info.value.status == status and info.value.detail == "nope"


def test_transport_error():
    def boom(req):
        raise httpx.ConnectError("refused")

    with pytest.raises(Exception, match="Could not reach"):
        make(boom).targets.list()


def test_wait_timeout():
    scan = {"id": "s1", "target_id": "t", "profile_slug": "standard", "status": "running",
            "created_at": "2026-01-01T00:00:00Z"}
    client = make(lambda req: httpx.Response(200, json=scan))
    with pytest.raises(ScanTimeout):
        client.scans.wait("s1", timeout=0.05, poll_interval=0.01)


def test_repr_hides_key():
    assert "ask_test" not in repr(make(lambda r: httpx.Response(200)))
