"""Scanner interface and the per-scan context handed to every scanner."""

from __future__ import annotations

import asyncio
import json
import re
from collections.abc import Awaitable, Callable, Iterable
from dataclasses import dataclass, field
from typing import Any, ClassVar
from urllib.parse import quote, urljoin

from apishield.engine.http import Exchange, ScopedClient
from apishield.engine.models import ANONYMOUS, AuthContext, EndpointSpec, FindingDraft
from apishield.models.enums import Category

LogFn = Callable[[str, str], None]  # (level, message)


@dataclass
class ScanOptions:
    profile: str = "standard"
    categories: set[str] = field(default_factory=set)
    intrusive_confirmed: bool = False
    ssrf_callback_url: str | None = None
    object_ids: dict[str, dict[str, str]] = field(default_factory=dict)  # ctx -> {param: id}
    sensitive_flows: list[str] = field(default_factory=list)  # path globs
    max_endpoints: int = 200


@dataclass
class ScanContext:
    base_url: str
    client: ScopedClient
    endpoints: list[EndpointSpec]
    auth_contexts: list[AuthContext] = field(default_factory=list)
    options: ScanOptions = field(default_factory=ScanOptions)
    spec: dict[str, Any] | None = None
    spec_servers: list[str] = field(default_factory=list)
    log: LogFn = lambda level, msg: None  # noqa: E731
    findings: list[FindingDraft] = field(default_factory=list)
    # cache of responses observed by earlier scanners, keyed by (ctx name, method, url)
    observed: dict[tuple[str, str, str], Exchange] = field(default_factory=dict)

    # ---------- helpers ----------
    def report(self, finding: FindingDraft) -> None:
        self.findings.append(finding)

    @property
    def authenticated(self) -> list[AuthContext]:
        return [a for a in self.auth_contexts if not a.is_anonymous]

    @property
    def primary_auth(self) -> AuthContext:
        auth = self.authenticated
        return auth[0] if auth else ANONYMOUS

    def url_for(self, ep: EndpointSpec, overrides: dict[str, str] | None = None,
                ctx: AuthContext | None = None) -> str:
        values: dict[str, str] = {}
        if ctx is not None:
            values.update(self.options.object_ids.get(ctx.name, {}))
        values.update(overrides or {})
        path = ep.path
        for name in ep.path_params:
            value = values.get(name) or example_value(ep, name)
            path = path.replace("{" + name + "}", quote(str(value), safe=""))
        return urljoin(self.base_url.rstrip("/") + "/", path.lstrip("/"))

    def required_query(self, ep: EndpointSpec) -> dict[str, str]:
        return {p["name"]: str(example_value(ep, p["name"]))
                for p in ep.params_in("query") if p.get("required")}

    async def send(self, ep: EndpointSpec, ctx: AuthContext | None = None, *,
                   url: str | None = None, method: str | None = None,
                   headers: dict[str, str] | None = None, params: dict[str, str] | None = None,
                   json_body: Any = None, content: str | None = None,
                   cache: bool = True) -> Exchange:
        ctx = ctx or ANONYMOUS
        method = (method or ep.method).upper()
        url = url or self.url_for(ep, ctx=ctx)
        merged_params = {**self.required_query(ep), **ctx.query, **(params or {})}
        merged_headers = {**ep.example_headers, **ctx.headers, **(headers or {})}
        key = (ctx.name, method, url + json.dumps(merged_params, sort_keys=True))
        simple = cache and not headers and not params and json_body is None and content is None
        if simple and key in self.observed:
            return self.observed[key]
        body = json_body
        if body is None and content is None and method in ("POST", "PUT", "PATCH"):
            content = ep.example_body
            if content is not None:
                merged_headers.setdefault("Content-Type", "application/json")
        ex = await self.client.request(method, url, headers=merged_headers, params=merged_params,
                                       json=body, content=content)
        if simple:
            self.observed[key] = ex
        return ex

    def safe_endpoints(self, methods: Iterable[str] = ("GET", "HEAD")) -> list[EndpointSpec]:
        allowed = {m.upper() for m in methods}
        return [e for e in self.endpoints if e.method.upper() in allowed]

    async def gather(self, items: Iterable[Any], fn: Callable[[Any], Awaitable[None]]) -> None:
        """Run ``fn`` over items concurrently (bounded by the client's semaphore)."""
        await asyncio.gather(*(fn(i) for i in items))


def example_value(ep: EndpointSpec, name: str) -> Any:
    for p in ep.parameters:
        if p.get("name") == name:
            if p.get("example") is not None:
                return p["example"]
            schema = p.get("schema") or {}
            if schema.get("example") is not None:
                return schema["example"]
            if schema.get("default") is not None:
                return schema["default"]
            if schema.get("enum"):
                return schema["enum"][0]
            t = schema.get("type")
            fmt = schema.get("format")
            if fmt == "uuid":
                return "00000000-0000-4000-8000-000000000001"
            if t in ("integer", "number"):
                return 1
            if t == "boolean":
                return "true"
            return "1" if re.search(r"id$", name, re.I) else "test"
    return "1"


class BaseScanner:
    """All scanners implement this interface.

    * ``id`` — stable rule-group identifier used in profiles and fingerprints
    * ``category`` — :class:`Category` (mapped to OWASP API Top 10 2023)
    * ``min_profile`` — lowest profile that runs it: passive < standard < comprehensive
    * ``intrusive`` — needs explicit operator confirmation even in comprehensive scans
    """

    id: ClassVar[str] = ""
    name: ClassVar[str] = ""
    category: ClassVar[Category]
    description: ClassVar[str] = ""
    min_profile: ClassVar[str] = "standard"
    intrusive: ClassVar[bool] = False

    async def scan(self, ctx: ScanContext) -> None:
        raise NotImplementedError
