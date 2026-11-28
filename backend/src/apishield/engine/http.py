"""Scoped, throttled, budgeted HTTP client used by every scanner.

Guarantees:
* every request (including each redirect hop) is approved by :class:`ScopeGuard` first;
* connections go to the DNS-pinned IP while TLS is still verified against the real hostname;
* global request budget, concurrency limit, rate limit, timeout and cancellation are enforced;
* response bodies are read with a hard size cap; nothing is followed automatically.
"""

from __future__ import annotations

import asyncio
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlencode, urljoin, urlsplit, urlunsplit

import httpx

from apishield import __version__
from apishield.security.scope import ScopeGuard, ScopeViolation

MAX_BODY_BYTES = 256 * 1024
USER_AGENT = f"APIShield/{__version__} (+authorized security assessment)"


class BudgetExceeded(Exception):
    """The scan's maximum request budget has been used up."""


class ScanCancelled(Exception):
    """The operator cancelled the scan (or its time limit elapsed)."""


@dataclass
class Exchange:
    """One HTTP request/response pair as observed by the engine (not yet redacted)."""

    method: str
    url: str
    request_headers: dict[str, str]
    request_body: str | None
    status: int | None = None
    headers: dict[str, str] = field(default_factory=dict)
    header_list: list[tuple[str, str]] = field(default_factory=list)
    body: bytes = b""
    truncated: bool = False
    elapsed_ms: float = 0.0
    error: str | None = None
    blocked: str | None = None  # scope violation reason
    redirects: list[str] = field(default_factory=list)
    redirect_blocked: str | None = None

    @property
    def ok(self) -> bool:
        return self.status is not None and 200 <= self.status < 300

    @property
    def text(self) -> str:
        return self.body.decode("utf-8", errors="replace")

    def header(self, name: str, default: str | None = None) -> str | None:
        return self.headers.get(name.lower(), default)

    def json(self) -> Any:
        import json

        try:
            return json.loads(self.body)
        except (ValueError, UnicodeDecodeError):
            return None

    @property
    def content_type(self) -> str:
        return (self.header("content-type") or "").split(";")[0].strip().lower()


@dataclass
class ClientLimits:
    max_requests: int = 500
    max_concurrency: int = 4
    rate_limit_rps: float = 5.0
    timeout: float = 10.0
    max_redirects: int = 5


class ScopedClient:
    def __init__(
        self,
        guard: ScopeGuard,
        limits: ClientLimits | None = None,
        default_headers: Mapping[str, str] | None = None,
        should_stop: Callable[[], bool] | None = None,
        transport: httpx.AsyncBaseTransport | None = None,
        on_request: Callable[[Exchange], None] | None = None,
    ) -> None:
        self.guard = guard
        self.limits = limits or ClientLimits()
        self.default_headers = dict(default_headers or {})
        self._should_stop = should_stop or (lambda: False)
        self._sem = asyncio.Semaphore(max(1, self.limits.max_concurrency))
        self._rate_lock = asyncio.Lock()
        self._next_slot = 0.0
        self.requests_made = 0
        self.requests_blocked = 0
        self._on_request = on_request
        self._client = httpx.AsyncClient(
            verify=True,  # never disabled
            follow_redirects=False,
            trust_env=False,  # never route scans through ambient proxies/netrc
            timeout=httpx.Timeout(self.limits.timeout),
            transport=transport,
            headers={"User-Agent": USER_AGENT},
        )

    async def __aenter__(self) -> ScopedClient:
        return self

    async def __aexit__(self, *exc: object) -> None:
        await self.aclose()

    async def aclose(self) -> None:
        await self._client.aclose()

    @property
    def budget_left(self) -> int:
        return max(0, self.limits.max_requests - self.requests_made)

    def check_cancel(self) -> None:
        if self._should_stop():
            raise ScanCancelled()

    async def _throttle(self) -> None:
        rps = self.limits.rate_limit_rps
        if rps <= 0:
            return
        interval = 1.0 / rps
        async with self._rate_lock:
            now = time.monotonic()
            wait = self._next_slot - now
            self._next_slot = max(now, self._next_slot) + interval
        if wait > 0:
            await asyncio.sleep(wait)

    async def request(
        self,
        method: str,
        url: str,
        *,
        headers: Mapping[str, str] | None = None,
        params: Mapping[str, str] | None = None,
        json: Any = None,
        content: str | bytes | None = None,
        follow_redirects: bool = False,
        use_default_headers: bool = True,
    ) -> Exchange:
        """Send one request inside scope. Never raises for HTTP/network errors — inspect
        ``Exchange.error`` / ``Exchange.blocked``. Raises only for budget and cancellation."""
        method = method.upper()
        if params:
            parts = urlsplit(url)
            q = parts.query + ("&" if parts.query else "") + urlencode(params, doseq=True)
            url = urlunsplit((parts.scheme, parts.netloc, parts.path, q, parts.fragment))
        merged: dict[str, str] = dict(self.default_headers) if use_default_headers else {}
        merged.update(headers or {})
        body: bytes | None
        if json is not None:
            import json as _json

            body = _json.dumps(json).encode()
            merged.setdefault("Content-Type", "application/json")
        elif isinstance(content, str):
            body = content.encode()
        else:
            body = content
        body_text = body.decode("utf-8", errors="replace")[:4096] if body else None

        exchange = Exchange(method, url, dict(merged), body_text)
        current_url, current_method, current_body = url, method, body
        for hop in range(self.limits.max_redirects + 1):
            self.check_cancel()
            try:
                approved = await self.guard.approve(current_url, current_method)
            except ScopeViolation as exc:
                if hop == 0:
                    self.requests_blocked += 1
                    exchange.blocked = exc.reason
                    return exchange
                exchange.redirect_blocked = exc.reason
                return exchange
            if self.requests_made >= self.limits.max_requests:
                raise BudgetExceeded()
            self.requests_made += 1
            await self._throttle()
            async with self._sem:
                await self._send(exchange, approved.target, approved.ip, current_method,
                                 merged, current_body)
            if self._on_request:
                self._on_request(exchange)
            location = exchange.header("location")
            if not (follow_redirects and exchange.status in (301, 302, 303, 307, 308) and location):
                break
            current_url = urljoin(current_url, location)
            exchange.redirects.append(current_url)
            if exchange.status in (301, 302, 303):
                current_method, current_body = "GET", None
        return exchange

    async def _send(self, ex: Exchange, target: Any, ip: str, method: str,
                    headers: dict[str, str], body: bytes | None) -> None:
        host_for_url = f"[{ip}]" if ":" in ip else ip
        default_port = 443 if target.scheme == "https" else 80
        netloc = host_for_url if target.port == default_port else f"{host_for_url}:{target.port}"
        pinned_url = f"{target.scheme}://{netloc}{target.raw_path_query}"
        host_header = target.host if target.port == default_port else f"{target.host}:{target.port}"
        send_headers = {"Host": host_header, **headers}
        extensions: dict[str, Any] = {}
        if target.scheme == "https" and not target.host_is_ip:
            extensions["sni_hostname"] = target.host  # TLS verified against the real name
        req = self._client.build_request(method, pinned_url, headers=send_headers, content=body,
                                         extensions=extensions)
        start = time.perf_counter()
        try:
            resp = await self._client.send(req, stream=True)
            try:
                chunks: list[bytes] = []
                size = 0
                async for chunk in resp.aiter_bytes():  # decoded, size-capped
                    chunks.append(chunk)
                    size += len(chunk)
                    if size > MAX_BODY_BYTES:
                        ex.truncated = True
                        break
                raw = b"".join(chunks)[:MAX_BODY_BYTES]
            finally:
                await resp.aclose()
            ex.body = raw
            ex.status = resp.status_code
            ex.header_list = [(k.decode().lower(), v.decode("latin-1"))
                              for k, v in resp.headers.raw]
            ex.headers = {k.lower(): v for k, v in resp.headers.items()}
            ex.error = None
        except httpx.TimeoutException:
            ex.error = "timeout"
        except httpx.HTTPError as exc:
            ex.error = f"{type(exc).__name__}: {exc}"[:300]
        finally:
            ex.elapsed_ms = round((time.perf_counter() - start) * 1000, 1)

