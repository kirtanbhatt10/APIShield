"""Redaction of secrets in headers, bodies, URLs and free text before storage, logging or export."""

from __future__ import annotations

import re
from collections.abc import Mapping
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

REDACTED = "[REDACTED]"

SENSITIVE_HEADERS = frozenset(
    {
        "authorization",
        "proxy-authorization",
        "cookie",
        "set-cookie",
        "x-api-key",
        "api-key",
        "x-auth-token",
        "x-access-token",
        "x-csrf-token",
        "x-xsrf-token",
        "x-amz-security-token",
    }
)

SENSITIVE_KEY_RE = re.compile(
    r"(pass(word|wd)?|secret|token|api[_-]?key|apikey|^auth$|authorization|credential|private[_-]?key|"
    r"session|cookie|ssn|card[_-]?number|cvv|signature)",
    re.IGNORECASE,
)

# Patterns for secrets embedded in free text (responses, error pages, logs).
_TEXT_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]{8,}"), r"\1 " + REDACTED),
    (re.compile(r"\beyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]*"), REDACTED),  # JWT
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), REDACTED),  # AWS access key id
    (re.compile(r"\bgh[pousr]_[A-Za-z0-9]{30,}\b"), REDACTED),  # GitHub tokens
    (re.compile(r"\bsk-[A-Za-z0-9_-]{20,}\b"), REDACTED),  # common LLM-provider style keys
    (re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}\b"), REDACTED),  # Slack
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]+?-----END [A-Z ]*PRIVATE KEY-----"),
     REDACTED),
    (re.compile(r"\bask_[A-Za-z0-9_-]{20,}\b"), REDACTED),  # APIShield's own keys
    (
        re.compile(
            r'(?i)("?[\w-]*(?:password|passwd|secret|api[_-]?key|access[_-]?token|refresh[_-]?token|'
            r'private[_-]?key|session[_-]?id)[\w-]*"?\s*[:=]\s*)("[^"]*"|\'[^\']*\'|[^\s,;&}]+)'
        ),
        r"\1" + '"' + REDACTED + '"',
    ),
]


def redact_text(text: str | None, max_len: int | None = None) -> str:
    if not text:
        return text or ""
    out = _redact_json_text(text)
    for pattern, repl in _TEXT_PATTERNS:
        out = pattern.sub(repl, out)
    if max_len is not None and len(out) > max_len:
        out = out[:max_len] + f"... [truncated {len(out) - max_len} chars]"
    return out


def _redact_json_text(text: str) -> str:
    """If ``text`` is a JSON document, mask sensitive keys structurally."""
    stripped = text.lstrip()
    if stripped[:1] not in ("{", "["):
        return text
    import json

    try:
        data = json.loads(text)
    except ValueError:
        return text
    return json.dumps(_redact_keys(data), ensure_ascii=False)


def _redact_keys(data: Any, depth: int = 0) -> Any:
    if depth > 20:
        return REDACTED
    if isinstance(data, dict):
        return {k: (REDACTED if isinstance(k, str) and SENSITIVE_KEY_RE.search(k)
                    and v not in (None, "") else _redact_keys(v, depth + 1))
                for k, v in data.items()}
    if isinstance(data, list):
        return [_redact_keys(v, depth + 1) for v in data]
    return data


def redact_headers(headers: Mapping[str, str] | None, extra: set[str] | None = None) -> dict[str, str]:
    """Return a copy of headers with sensitive values masked (case-insensitive names)."""
    if not headers:
        return {}
    extra_l = {h.lower() for h in (extra or set())}
    result: dict[str, str] = {}
    for name, value in headers.items():
        lname = name.lower()
        if lname in SENSITIVE_HEADERS or lname in extra_l:
            if lname == "set-cookie":
                cookie_name = value.split("=", 1)[0]
                attrs = value.split(";", 1)[1] if ";" in value else ""
                result[name] = f"{cookie_name}={REDACTED}" + (f";{attrs}" if attrs else "")
            else:
                result[name] = REDACTED
        else:
            result[name] = redact_text(value)
    return result


def redact_url(url: str) -> str:
    """Mask userinfo and sensitive query parameters in a URL."""
    try:
        parts = urlsplit(url)
    except ValueError:
        return redact_text(url)
    netloc = parts.netloc
    if "@" in netloc:
        netloc = REDACTED + "@" + netloc.rsplit("@", 1)[1]
    query = parts.query
    if query:
        pairs = parse_qsl(query, keep_blank_values=True)
        query = urlencode(
            [(k, REDACTED if SENSITIVE_KEY_RE.search(k) else v) for k, v in pairs], safe="[]"
        )
    return urlunsplit((parts.scheme, netloc, parts.path, query, parts.fragment))


def redact_data(data: Any, depth: int = 0) -> Any:
    """Recursively mask values whose keys look sensitive in JSON-like structures."""
    if depth > 20:
        return REDACTED
    if isinstance(data, dict):
        return {
            k: (REDACTED if isinstance(k, str) and SENSITIVE_KEY_RE.search(k) and v not in (None, "")
                else redact_data(v, depth + 1))
            for k, v in data.items()
        }
    if isinstance(data, list):
        return [redact_data(v, depth + 1) for v in data]
    if isinstance(data, str):
        return redact_text(data)
    return data


def mask_secret(value: str | None, visible: int = 4) -> str:
    """Show only a short prefix of a secret, e.g. for UI hints (``abcd••••``)."""
    if not value:
        return ""
    if len(value) <= visible * 2:
        return "•" * 8
    return value[:visible] + "•" * 8
