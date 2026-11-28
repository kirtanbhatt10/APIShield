"""Synchronous APIShield client."""

from __future__ import annotations

import builtins
import time
from pathlib import Path
from typing import Any, TypeVar

import httpx
from pydantic import BaseModel

from apishield_sdk.models import (
    Authorization,
    AuthProfile,
    Finding,
    FindingDetail,
    ImportResult,
    Page,
    Report,
    Scan,
    ScanResults,
    Target,
)

__version__ = "0.1.0"
M = TypeVar("M", bound=BaseModel)


class APIShieldError(Exception):
    """Base error. ``status`` is the HTTP status (None for transport errors)."""

    def __init__(self, message: str, status: int | None = None, detail: Any = None) -> None:
        super().__init__(message)
        self.status = status
        self.detail = detail


class AuthenticationError(APIShieldError):
    pass


class PermissionDenied(APIShieldError):
    pass


class NotFound(APIShieldError):
    pass


class ValidationError(APIShieldError):
    pass


class ConflictError(APIShieldError):
    pass


class RateLimited(APIShieldError):
    pass


class ServerError(APIShieldError):
    pass


class ScanTimeout(APIShieldError):
    pass


_ERRORS: dict[int, type[APIShieldError]] = {401: AuthenticationError, 403: PermissionDenied,
                                            404: NotFound, 409: ConflictError,
                                            422: ValidationError, 400: ValidationError,
                                            429: RateLimited}


class _Resource:
    def __init__(self, client: APIShield) -> None:
        self._c = client


class Targets(_Resource):
    def list(self, page: int = 1, page_size: int = 50, q: str | None = None) -> Page[Target]:
        data = self._c.request("GET", "/targets", params={"page": page, "page_size": page_size,
                                                          **({"q": q} if q else {})})
        return Page[Target].model_validate(data)

    def get(self, target_id: str) -> Target:
        return self._c.parse(Target, self._c.request("GET", f"/targets/{target_id}"))

    def create(self, name: str, base_url: str, **scope: Any) -> Target:
        """Create a target. ``scope`` accepts allowed_hosts, allowed_ports, allowed_paths,
        denied_paths, allowed_methods, max_requests, rate_limit_rps, lab_mode, etc."""
        body = {"name": name, "base_url": base_url, **scope}
        return self._c.parse(Target, self._c.request("POST", "/targets", json=body))

    def update(self, target_id: str, **fields: Any) -> Target:
        return self._c.parse(Target, self._c.request("PATCH", f"/targets/{target_id}",
                                                     json=fields))

    def delete(self, target_id: str) -> None:
        self._c.request("DELETE", f"/targets/{target_id}")

    def authorize(self, target_id: str, authorized_by: str, statement: str,
                  valid_until: str | None = None) -> Authorization:
        """Record that you own / are authorized to test the target (required before scans)."""
        body: dict[str, Any] = {"confirm": True, "authorized_by": authorized_by,
                                "statement": statement}
        if valid_until:
            body["valid_until"] = valid_until
        return self._c.parse(Authorization, self._c.request(
            "POST", f"/targets/{target_id}/authorizations", json=body))

    def add_auth_profile(self, target_id: str, name: str, auth_type: str,
                         secret: str | None = None, **fields: Any) -> AuthProfile:
        body = {"name": name, "auth_type": auth_type, "secret": secret, **fields}
        return self._c.parse(AuthProfile, self._c.request(
            "POST", f"/targets/{target_id}/auth-profiles", json=body))

    def import_spec(self, target_id: str, spec: str | Path, replace: bool = False,
                    fmt: str = "auto") -> ImportResult:
        content = Path(spec).read_text(encoding="utf-8") if isinstance(spec, Path) else spec
        return self._c.parse(ImportResult, self._c.request(
            "POST", f"/targets/{target_id}/import",
            json={"content": content, "replace": replace, "format": fmt}))


class Scans(_Resource):
    def create(self, target_id: str, profile: str = "standard", *,
               categories: builtins.list[str] | None = None,
               auth_profile_ids: builtins.list[str] | None = None,
               intrusive_confirmed: bool = False, **options: Any) -> Scan:
        body = {"target_id": target_id, "profile": profile, "categories": categories,
                "auth_profile_ids": auth_profile_ids,
                "intrusive_confirmed": intrusive_confirmed, **options}
        return self._c.parse(Scan, self._c.request("POST", "/scans", json=body))

    def get(self, scan_id: str) -> Scan:
        return self._c.parse(Scan, self._c.request("GET", f"/scans/{scan_id}"))

    def list(self, target_id: str | None = None, page: int = 1,
             page_size: int = 50) -> Page[Scan]:
        params: dict[str, Any] = {"page": page, "page_size": page_size}
        if target_id:
            params["target_id"] = target_id
        return Page[Scan].model_validate(self._c.request("GET", "/scans", params=params))

    def cancel(self, scan_id: str) -> Scan:
        return self._c.parse(Scan, self._c.request("POST", f"/scans/{scan_id}/cancel"))

    def wait(self, scan_id: str, timeout: float = 900, poll_interval: float = 2.0) -> Scan:
        deadline = time.monotonic() + timeout
        while True:
            scan = self.get(scan_id)
            if scan.is_finished:
                return scan
            if time.monotonic() > deadline:
                raise ScanTimeout(f"Scan {scan_id} still {scan.status} after {timeout}s")
            time.sleep(poll_interval)

    def logs(self, scan_id: str) -> builtins.list[dict[str, Any]]:
        data = self._c.request("GET", f"/scans/{scan_id}/logs")
        return builtins.list(data)

    def get_results(self, scan_id: str) -> ScanResults:
        scan = self.get(scan_id)
        findings: builtins.list[Finding] = []
        page = 1
        while True:
            data = self._c.request("GET", "/findings", params={"scan_id": scan_id, "page": page,
                                                               "page_size": 200})
            batch = Page[Finding].model_validate(data)
            findings.extend(batch.items)
            if page * batch.page_size >= batch.total:
                break
            page += 1
        return ScanResults(scan=scan, findings=findings)


class Findings(_Resource):
    def list(self, *, severity: builtins.list[str] | None = None,
             status: builtins.list[str] | None = None,
             target_id: str | None = None, open_only: bool = False, q: str | None = None,
             page: int = 1, page_size: int = 50) -> Page[Finding]:
        params: dict[str, Any] = {"page": page, "page_size": page_size, "open_only": open_only}
        for k, v in (("severity", severity), ("status", status), ("target_id", target_id),
                     ("q", q)):
            if v:
                params[k] = v
        return Page[Finding].model_validate(self._c.request("GET", "/findings", params=params))

    def get(self, finding_id: str) -> FindingDetail:
        return self._c.parse(FindingDetail, self._c.request("GET", f"/findings/{finding_id}"))

    def set_status(self, finding_id: str, status: str, note: str = "") -> FindingDetail:
        return self._c.parse(FindingDetail, self._c.request(
            "POST", f"/findings/{finding_id}/status", json={"status": status, "note": note}))

    def add_note(self, finding_id: str, note: str) -> FindingDetail:
        return self._c.parse(FindingDetail, self._c.request(
            "POST", f"/findings/{finding_id}/notes", json={"note": note}))


class Reports(_Resource):
    def create(self, scan_id: str, fmt: str = "html", redaction: str = "standard",
               include_evidence: bool = True) -> Report:
        return self._c.parse(Report, self._c.request("POST", "/reports", json={
            "scan_id": scan_id, "format": fmt, "redaction": redaction,
            "include_evidence": include_evidence}))

    def download(self, report_id: str) -> bytes:
        return self._c.request("GET", f"/reports/{report_id}/download", raw=True)  # type: ignore[no-any-return]

    def export(self, scan_id: str, path: str | Path, fmt: str | None = None,
               **kw: Any) -> Path:
        path = Path(path)
        rep = self.create(scan_id, fmt or path.suffix.lstrip(".") or "html", **kw)
        path.write_bytes(self.download(rep.id))
        return path


class APIShield:
    """Client for an APIShield server.

    >>> client = APIShield(base_url="http://localhost:8000", api_key="ask_...")
    """

    def __init__(self, base_url: str = "http://localhost:8000", api_key: str | None = None,
                 *, token: str | None = None, timeout: float = 30.0,
                 transport: httpx.BaseTransport | None = None) -> None:
        if not api_key and not token:
            raise ValueError("Provide api_key (recommended) or token")
        headers = {"User-Agent": f"apishield-sdk/{__version__}", "X-APIShield-Client": "sdk"}
        if api_key:
            headers["X-API-Key"] = api_key
        else:
            headers["Authorization"] = f"Bearer {token}"
        self._http = httpx.Client(base_url=base_url.rstrip("/") + "/api/v1", headers=headers,
                                  timeout=timeout, transport=transport, follow_redirects=False)
        self.targets = Targets(self)
        self.scans = Scans(self)
        self.findings = Findings(self)
        self.reports = Reports(self)

    def __enter__(self) -> APIShield:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    def close(self) -> None:
        self._http.close()

    def __repr__(self) -> str:  # never show credentials
        return f"APIShield(base_url={str(self._http.base_url)!r})"

    @staticmethod
    def parse(model: type[M], data: Any) -> M:
        return model.model_validate(data)

    def request(self, method: str, path: str, *, raw: bool = False, **kw: Any) -> Any:
        try:
            r = self._http.request(method, path, **kw)
        except httpx.TimeoutException as exc:
            raise APIShieldError(f"Request timed out: {method} {path}") from exc
        except httpx.HTTPError as exc:
            raise APIShieldError(f"Could not reach APIShield: {exc}") from exc
        if r.status_code >= 400:
            try:
                detail = r.json().get("detail")
            except ValueError:
                detail = r.text[:300]
            cls = _ERRORS.get(r.status_code, ServerError if r.status_code >= 500 else APIShieldError)
            raise cls(f"HTTP {r.status_code}: {detail}", r.status_code, detail)
        if r.status_code == 204:
            return None
        return r.content if raw else r.json()
