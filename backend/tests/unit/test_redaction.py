from apishield.security.redaction import (
    REDACTED,
    mask_secret,
    redact_data,
    redact_headers,
    redact_text,
    redact_url,
)


def test_sensitive_headers_are_masked_case_insensitively():
    out = redact_headers({"Authorization": "Bearer abc.def.ghi", "COOKIE": "sid=1",
                          "X-Api-Key": "k", "Accept": "application/json"})
    assert out["Authorization"] == REDACTED
    assert out["COOKIE"] == REDACTED
    assert out["X-Api-Key"] == REDACTED
    assert out["Accept"] == "application/json"


def test_set_cookie_keeps_name_and_attributes():
    out = redact_headers({"Set-Cookie": "session=supersecret; HttpOnly; Secure"})
    assert out["Set-Cookie"] == f"session={REDACTED}; HttpOnly; Secure"


def test_custom_header_names_redacted():
    assert redact_headers({"X-Tenant-Secret": "v"}, extra={"x-tenant-secret"})["X-Tenant-Secret"] == REDACTED


def test_text_patterns():
    jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NSJ9.c2lnbmF0dXJlX3ZhbHVl"
    text = (f"token={jwt} key AKIAABCDEFGHIJKLMNOP ghp_{'a' * 36} "
            '"password": "hunter2" Authorization: Bearer abcdefghijklmnop')
    out = redact_text(text)
    for secret in [jwt, "AKIAABCDEFGHIJKLMNOP", "ghp_", "hunter2", "abcdefghijklmnop"]:
        assert secret not in out


def test_private_key_block():
    pem = "-----BEGIN RSA PRIVATE KEY-----\nMIIabc\n-----END RSA PRIVATE KEY-----"
    assert "MIIabc" not in redact_text(pem)


def test_truncation():
    assert "truncated" in redact_text("x" * 100, max_len=10)


def test_url_userinfo_and_query():
    out = redact_url("https://u:p@h.example/x?api_key=abc&page=2&token=t")
    assert "u:p" not in out and "abc" not in out and "=t" not in out
    assert "page=2" in out


def test_nested_data():
    out = redact_data({"user": {"name": "a", "password": "p", "tokens": ["x"]},
                       "items": [{"secret": "s"}], "empty_token": ""})
    assert out["user"]["password"] == REDACTED
    assert out["user"]["tokens"] == REDACTED
    assert out["items"][0]["secret"] == REDACTED
    assert out["user"]["name"] == "a"
    assert out["empty_token"] == ""


def test_mask_secret():
    assert mask_secret("abcdefghijkl").startswith("abcd")
    assert "efgh" not in mask_secret("abcdefghijkl")
    assert mask_secret("") == ""
