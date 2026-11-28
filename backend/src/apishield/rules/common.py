"""Shared helpers and detection signatures for rules."""

from __future__ import annotations

import json
import re
from typing import Any

from apishield.engine.base import ScanContext
from apishield.engine.http import Exchange
from apishield.engine.models import EndpointSpec

OWASP_REF = "https://owasp.org/API-Security/editions/2023/en/"


def owasp_ref(slug: str) -> str:
    return OWASP_REF + slug


async def sample_responses(ctx: ScanContext, limit: int = 15) -> list[tuple[EndpointSpec, Exchange]]:
    """A bounded sample of GET responses (cached and reused across scanners)."""
    out: list[tuple[EndpointSpec, Exchange]] = []
    eps = ctx.safe_endpoints(("GET",))[:limit]
    if not eps:
        eps = [EndpointSpec("GET", "/")]
    auth = ctx.primary_auth

    async def one(ep: EndpointSpec) -> None:
        ex = await ctx.send(ep, auth)
        if ex.status is not None:
            out.append((ep, ex))

    await ctx.gather(eps, one)
    return out


# ---------- body similarity ----------
def json_shape(value: Any, depth: int = 0) -> Any:
    if depth > 6:
        return "…"
    if isinstance(value, dict):
        return {k: json_shape(v, depth + 1) for k, v in sorted(value.items())}
    if isinstance(value, list):
        return [json_shape(value[0], depth + 1)] if value else []
    return type(value).__name__


def similar_bodies(a: Exchange, b: Exchange) -> bool:
    """True if two responses carry the same data (identical body or identical JSON)."""
    if not a.body or not b.body:
        return False
    if a.body == b.body:
        return True
    ja, jb = a.json(), b.json()
    if ja is not None and jb is not None:
        return bool(ja == jb)
    return False


def meaningful(ex: Exchange) -> bool:
    """A 2xx response that actually returns data (not an empty object / login page)."""
    if not ex.ok or len(ex.body.strip()) < 3:
        return False
    data = ex.json()
    if data in ({}, [], None) and ex.content_type == "application/json":
        return False
    text = ex.text.lower()
    return not ("<form" in text and "password" in text)


def is_auth_rejection(ex: Exchange) -> bool:
    return ex.status in (401, 403) or (ex.status in (302, 303) and "login" in
                                         (ex.header("location") or "").lower())


# ---------- signatures ----------
SQL_ERRORS = [
    re.compile(p, re.I)
    for p in [
        r"SQL syntax.*?MySQL", r"Warning.*?\Wmysqli?_", r"MySqlException",
        r"valid MySQL result", r"PostgreSQL.*?ERROR", r"pg_query\(\)", r"PSQLException",
        r"unterminated quoted string at or near", r"syntax error at or near",
        r"ORA-\d{5}", r"Oracle error", r"Microsoft SQL Server", r"ODBC SQL Server Driver",
        r"Unclosed quotation mark after the character string", r"SQLServerException",
        r"SQLite/JDBCDriver", r"sqlite3\.OperationalError", r"SQLITE_ERROR",
        r"near \".*?\": syntax error", r"SQLSTATE\[", r"java\.sql\.SQLException",
        r"System\.Data\.SqlClient", r"unrecognized token:",
    ]
]
NOSQL_ERRORS = [
    re.compile(p, re.I)
    for p in [r"MongoError", r"MongoServerError", r"\$where", r"BSONTypeError",
              r"CastError: Cast to ObjectId failed", r"unknown operator: \$",
              r"bad query:", r"MongoDB\.Driver"]
]
SHELL_ERRORS = [
    re.compile(p, re.I)
    for p in [r"sh: \d+: .*?: not found", r"/bin/(ba)?sh:", r"syntax error near unexpected token",
              r"is not recognized as an internal or external command", r"command not found"]
]
STACK_TRACES = [
    (re.compile(r"Traceback \(most recent call last\):"), "Python traceback"),
    (re.compile(r"\bat [\w$.]+\([\w]+\.java:\d+\)"), "Java stack trace"),
    (re.compile(r"\bat [\w.<>]+\(.*?\) in .*?:line \d+"), ".NET stack trace"),
    (re.compile(r"\bat .+? \((?:/|[A-Z]:\\).+?:\d+:\d+\)"), "Node.js stack trace"),
    (re.compile(r"(?:Fatal error|Parse error|Warning): .+? in .+? on line \d+"), "PHP error"),
    (re.compile(r"\.rb:\d+:in `"), "Ruby backtrace"),
    (re.compile(r"goroutine \d+ \[running\]"), "Go panic trace"),
    (re.compile(r"Werkzeug Debugger|DEBUG = True|django\.core\.exceptions|Whoops! There was an error|"
                r"Laravel|Symfony\\Component\\Debug", re.I), "Framework debug page"),
]
INTERNAL_PATHS = re.compile(
    r"(?<![\w/])(/(?:home|var/www|usr/src|usr/local|opt|srv|app)/[\w.\-/]{3,}\.(?:py|js|ts|rb|php|java|go|cs))"
    r"|([A-Z]:\\(?:Users|inetpub|Program Files)\\[\w.\-\\ ]{3,})"
)
SECRET_PATTERNS = [
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "AWS access key ID"),
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"), "Private key"),
    (re.compile(r"\bgh[pousr]_[A-Za-z0-9]{30,}\b"), "GitHub token"),
    (re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}"), "Slack token"),
    (re.compile(r"\bsk_live_[0-9a-zA-Z]{20,}"), "Stripe live secret key"),
    (re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b"), "Google API key"),
    (re.compile(r"(?i)\b(?:mongodb(?:\+srv)?|postgres(?:ql)?|mysql|redis|amqp)://[^\s:@/]+:[^\s@/]+@"),
     "Database connection string with credentials"),
]
SENSITIVE_FIELDS = re.compile(
    r"^(password|passwd|password_hash|hashed_password|pwd_hash|secret|client_secret|"
    r"api_?key|private_?key|ssn|social_security(_number)?|credit_?card(_number)?|card_?number|"
    r"cvv|cvc|pin|otp_?secret|mfa_?secret|totp_?secret|refresh_?token|reset_?token|"
    r"security_?answer)$",
    re.I,
)


def find_sensitive_fields(data: Any, prefix: str = "", depth: int = 0) -> list[str]:
    found: list[str] = []
    if depth > 8:
        return found
    if isinstance(data, dict):
        for k, v in data.items():
            path = f"{prefix}.{k}" if prefix else str(k)
            if isinstance(k, str) and SENSITIVE_FIELDS.match(k) and v not in (None, "", [], {}):
                found.append(path)
            found.extend(find_sensitive_fields(v, path, depth + 1))
    elif isinstance(data, list):
        for item in data[:5]:
            found.extend(find_sensitive_fields(item, prefix + "[]", depth + 1))
    return sorted(set(found))


def dumps_short(value: Any, limit: int = 300) -> str:
    s = json.dumps(value, default=str)
    return s if len(s) <= limit else s[:limit] + "…"
