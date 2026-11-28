"""Postman Collection v2.0/v2.1 importer (untrusted input; no scripts are executed)."""

from __future__ import annotations

import re
from typing import Any
from urllib.parse import urlsplit

from apishield.engine.models import EndpointSpec
from apishield.importers.openapi import ImportedAPI, ImportErrorInvalid, load_document

MAX_ITEMS = 5000
VAR_RE = re.compile(r"{{\s*([\w.\-]+)\s*}}")


def _render(value: str, variables: dict[str, str]) -> str:
    return VAR_RE.sub(lambda m: variables.get(m.group(1), m.group(0)), value)


def _url_of(url: Any, variables: dict[str, str]) -> tuple[str, list[dict[str, Any]]]:
    params: list[dict[str, Any]] = []
    if isinstance(url, str):
        raw = _render(url, variables)
    elif isinstance(url, dict):
        raw = _render(str(url.get("raw") or ""), variables)
        if not raw:
            host = url.get("host") or []
            host = ".".join(host) if isinstance(host, list) else str(host)
            path = url.get("path") or []
            path = "/".join(str(p) for p in path) if isinstance(path, list) else str(path)
            raw = _render(f"{url.get('protocol', 'https')}://{host}/{path}", variables)
        for q in url.get("query") or []:
            if isinstance(q, dict) and q.get("key") and not q.get("disabled"):
                params.append({"name": str(q["key"]), "in": "query",
                               "example": _render(str(q.get("value") or ""), variables)})
        for v in url.get("variable") or []:
            if isinstance(v, dict) and v.get("key"):
                params.append({"name": str(v["key"]), "in": "path", "required": True,
                               "example": str(v.get("value") or "1")})
    else:
        raw = ""
    return raw, params


def parse_postman(content: bytes | str | dict[str, Any]) -> ImportedAPI:
    doc = content if isinstance(content, dict) else load_document(content)
    info = doc.get("info") or {}
    schema = str(info.get("schema") or "")
    if "item" not in doc or ("postman" not in schema and "_postman_id" not in info):
        raise ImportErrorInvalid("Not a Postman collection (v2.0/v2.1)")
    variables = {str(v.get("key")): str(v.get("value") or "")
                 for v in doc.get("variable") or [] if isinstance(v, dict) and v.get("key")}
    warnings: list[str] = []
    if doc.get("event"):
        warnings.append("Collection scripts (pre-request/test) are ignored and never executed")
    endpoints: list[EndpointSpec] = []
    origins: list[str] = []

    def walk(items: list[Any], tags: list[str]) -> None:
        for it in items:
            if len(endpoints) >= MAX_ITEMS or not isinstance(it, dict):
                return
            if isinstance(it.get("item"), list):
                walk(it["item"], [*tags, str(it.get("name") or "")])
                continue
            req = it.get("request")
            if isinstance(req, str):
                req = {"method": "GET", "url": req}
            if not isinstance(req, dict):
                continue
            raw, params = _url_of(req.get("url"), variables)
            parts = urlsplit(raw)
            if parts.scheme not in ("http", "https") or not parts.netloc:
                warnings.append(f"Skipped item with unresolved URL: {raw[:120]}")
                continue
            origin = f"{parts.scheme}://{parts.netloc}"
            if origin not in origins:
                origins.append(origin)
            # Postman ":id" path variables -> OpenAPI style "{id}"
            path = re.sub(r"/:([A-Za-z_][\w]*)", r"/{\1}", parts.path or "/")
            path = VAR_RE.sub(lambda m: "{" + m.group(1) + "}", path)
            headers = {str(h.get("key")): _render(str(h.get("value") or ""), variables)
                       for h in req.get("header") or []
                       if isinstance(h, dict) and h.get("key") and not h.get("disabled")
                       and str(h.get("key")).lower() not in ("authorization", "cookie")}
            body = req.get("body") or {}
            example_body = None
            if isinstance(body, dict) and body.get("mode") == "raw":
                example_body = _render(str(body.get("raw") or ""), variables)[:20000] or None
            auth = req.get("auth") or doc.get("auth")
            endpoints.append(EndpointSpec(
                method=str(req.get("method") or "GET").upper()[:10], path=path,
                name=str(it.get("name") or path)[:300],
                summary=str(req.get("description") or "")[:2000] if isinstance(
                    req.get("description"), str) else "",
                parameters=params, tags=[t for t in tags if t][:20],
                requires_auth=None if auth is None else (auth.get("type") != "noauth"
                                                         if isinstance(auth, dict) else None),
                example_body=example_body, example_headers=headers,
                request_body={"content_type": "application/json"} if example_body else None,
            ))

    walk(doc["item"], [])
    if len(origins) > 1:
        warnings.append("Collection references several hosts; only hosts you add to the target "
                        "scope will be tested: " + ", ".join(origins))
    return ImportedAPI("postman", str(info.get("name") or "Postman collection")[:300], "",
                       origins, endpoints, {}, doc, warnings)


def detect_and_parse(content: bytes | str) -> ImportedAPI:
    """Auto-detect OpenAPI/Swagger/Postman."""
    from apishield.importers.openapi import parse_openapi

    doc = load_document(content)
    if "openapi" in doc or "swagger" in doc:
        return parse_openapi(doc)
    if "item" in doc and "info" in doc:
        return parse_postman(doc)
    raise ImportErrorInvalid("Unrecognised format: expected OpenAPI 3.x, Swagger 2.0 or Postman v2")
