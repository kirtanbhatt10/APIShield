"""Minimal client for an APIShield server, used by server-mode CLI commands."""

from __future__ import annotations

from typing import Any

import httpx


class RemoteError(Exception):
    def __init__(self, message: str, status: int | None = None) -> None:
        super().__init__(message)
        self.status = status


class Remote:
    def __init__(self, url: str, api_key: str, timeout: float = 30) -> None:
        if not api_key:
            raise RemoteError("No API key: set APISHIELD_API_KEY (or [server].api_key_env in "
                              "apishield.toml)", status=400)
        self._c = httpx.Client(base_url=url.rstrip("/") + "/api/v1", timeout=timeout,
                               headers={"X-API-Key": api_key, "X-APIShield-Client": "cli"},
                               follow_redirects=False)

    def __enter__(self) -> Remote:
        return self

    def __exit__(self, *exc: object) -> None:
        self._c.close()

    def call(self, method: str, path: str, **kw: Any) -> Any:
        try:
            r = self._c.request(method, path, **kw)
        except httpx.HTTPError as exc:
            raise RemoteError(f"Cannot reach APIShield server: {exc}") from exc
        if r.status_code >= 400:
            try:
                detail = r.json().get("detail")
            except ValueError:
                detail = r.text[:200]
            raise RemoteError(f"HTTP {r.status_code}: {detail}", r.status_code)
        if r.status_code == 204:
            return None
        ctype = r.headers.get("content-type", "")
        return r.json() if "json" in ctype and not path.endswith("/download") else r.content
