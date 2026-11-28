import pytest

from apishield.security.scope import (
    ScopeGuard,
    ScopePolicy,
    ScopeViolation,
    classify_address,
    normalise_path,
    parse_url,
)


def guard(resolved: list[str] | None = None, **kw) -> ScopeGuard:
    policy = ScopePolicy(allowed_hosts=kw.pop("hosts", ["api.example.com"]), **kw)

    async def fake_resolver(host: str, port: int) -> list[str]:
        return resolved if resolved is not None else ["93.184.216.34"]

    return ScopeGuard(policy, resolver=fake_resolver)


async def test_in_scope_request_is_approved_and_pinned():
    g = guard()
    approved = await g.approve("https://api.example.com/v1/users?id=1")
    assert approved.ip == "93.184.216.34"
    assert approved.target.path == "/v1/users"


@pytest.mark.parametrize(
    "url",
    [
        "https://evil.example.org/",
        "https://api.example.com.evil.org/",
        "https://evilapi.example.com/",
        "ftp://api.example.com/",
        "file:///etc/passwd",
        "gopher://api.example.com/",
        "https://user:pw@api.example.com/",
        "https://api.example.com@evil.org/",
        "https://api.example.com:8443/",
        "https://api.example.com\\@evil.org/",
        "https://api.example.com/a b",
        "http://169.254.169.254/latest/meta-data/",
        "http://metadata.google.internal/",
    ],
)
async def test_out_of_scope_urls_are_refused(url):
    with pytest.raises(ScopeViolation):
        await guard().approve(url)


async def test_wildcard_host_matches_subdomains_only():
    g = guard(hosts=["*.example.com"])
    await g.approve("https://a.b.example.com/")
    with pytest.raises(ScopeViolation):
        await g.approve("https://example.com/")


async def test_explicit_port_allowlist():
    g = guard(allowed_ports=[8443])
    await g.approve("https://api.example.com:8443/")
    with pytest.raises(ScopeViolation):
        await g.approve("https://api.example.com/")


@pytest.mark.parametrize("ip", ["127.0.0.1", "10.0.0.5", "192.168.1.1", "172.16.0.1", "::1",
                                "fd00::1", "100.64.0.1", "0.0.0.0", "::ffff:127.0.0.1"])
async def test_dns_resolving_to_internal_addresses_is_refused(ip):
    with pytest.raises(ScopeViolation):
        await guard(resolved=[ip]).approve("https://api.example.com/")


async def test_one_bad_record_in_set_poisons_resolution():
    with pytest.raises(ScopeViolation):
        await guard(resolved=["93.184.216.34", "127.0.0.1"]).approve("https://api.example.com/")


async def test_dns_pinning_defeats_rebinding():
    answers = [["93.184.216.34"], ["127.0.0.1"]]

    async def rebinding(host, port):
        return answers.pop(0)

    g = ScopeGuard(ScopePolicy(allowed_hosts=["api.example.com"]), resolver=rebinding)
    first = await g.approve("https://api.example.com/")
    second = await g.approve("https://api.example.com/other")
    assert first.ip == second.ip == "93.184.216.34"


async def test_lab_mode_allows_private_but_never_metadata():
    g = guard(hosts=["localhost", "169.254.169.254"], resolved=["127.0.0.1"],
              allow_private=True, allowed_ports=[8000, 80])
    await g.approve("http://localhost:8000/")
    with pytest.raises(ScopeViolation):
        await g.approve("http://169.254.169.254/")


@pytest.mark.parametrize("url", ["http://2130706433/", "http://0x7f000001/", "http://127.1/",
                                 "http://017700000001/"])
def test_ambiguous_numeric_hosts_rejected(url):
    with pytest.raises(ScopeViolation):
        parse_url(url)


async def test_path_traversal_cannot_escape_allowed_path():
    g = guard(allowed_paths=["/api/*"], denied_paths=["/api/admin"])
    await g.approve("https://api.example.com/api/users")
    for url in [
        "https://api.example.com/api/../internal",
        "https://api.example.com/api/%2e%2e/internal",
        "https://api.example.com/api/%252e%252e/internal",
        "https://api.example.com/api/admin/delete",
        "https://api.example.com/api/./admin",
    ]:
        with pytest.raises(ScopeViolation):
            await g.approve(url)


async def test_method_restrictions():
    g = guard(allowed_methods=frozenset({"GET"}))
    await g.approve("https://api.example.com/", "get")
    with pytest.raises(ScopeViolation):
        await g.approve("https://api.example.com/", "DELETE")


def test_normalise_path():
    assert normalise_path("/a/./b/../c") == "/a/c"
    assert normalise_path("/a/%2E%2E/b") == "/b"
    assert normalise_path("") == "/"


def test_classify_address():
    import ipaddress

    assert classify_address(ipaddress.ip_address("8.8.8.8")) is None
    assert classify_address(ipaddress.ip_address("169.254.169.254")) == "cloud-metadata"
    assert classify_address(ipaddress.ip_address("127.0.0.1")) == "loopback"


def test_policy_requires_a_host():
    with pytest.raises(ValueError):
        ScopePolicy(allowed_hosts=[])
