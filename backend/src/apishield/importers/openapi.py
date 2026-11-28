"""OpenAPI 3.x / Swagger 2.0 importer. Untrusted input: size-limited, safe YAML, no remote refs."""

from __future__ import annotations

import copy
import json
import re
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urljoin

import yaml

from apishield.engine.models import EndpointSpec

HTTP_METHODS = ("get", "put", "post", "delete", "options", "head", "patch", "trace")
MAX_SPEC_BYTES = 10 * 1024 * 1024
MAX_OPERATIONS = 5000
MAX_REF_DEPTH = 12
MAX_YAML_ALIASES = 500
_YAML_ALIAS = re.compile(r"(?:^|[\s\[,:-])\*[A-Za-z0-9_-]+", re.M)


class ImportErrorInvalid(ValueError):
    """The supplied document is not a valid / supported API description."""


@dataclass
class ImportedAPI:
    format: str  # openapi | swagger | postman
    title: str
    version: str
    servers: list[str]
    endpoints: list[EndpointSpec]
    security_schemes: dict[str, Any] = field(default_factory=dict)
    raw: dict[str, Any] = field(default_factory=dict)
    warnings: list[str] = field(default_factory=list)


def load_document(content: bytes | str) -> dict[str, Any]:
    if isinstance(content, str):
        content = content.encode()
    if len(content) > MAX_SPEC_BYTES:
        raise ImportErrorInvalid(f"Document exceeds {MAX_SPEC_BYTES // (1024 * 1024)} MB limit")
    try:
        text = content.decode("utf-8-sig") if content else ""
    except UnicodeDecodeError as exc:
        raise ImportErrorInvalid("Document must be UTF-8 encoded") from exc
    stripped = text.lstrip()
    if not stripped.startswith("{") and len(_YAML_ALIAS.findall(text)) > MAX_YAML_ALIASES:
        raise ImportErrorInvalid("Too many YAML aliases (possible alias-expansion attack)")
    try:
        if stripped.startswith("{"):
            data = json.loads(text)
        else:
            data = yaml.safe_load(text)  # safe_load: no arbitrary object construction
    except (json.JSONDecodeError, yaml.YAMLError) as exc:
        raise ImportErrorInvalid(f"Could not parse document: {exc}") from exc
    if not isinstance(data, dict):
        raise ImportErrorInvalid("Document root must be an object")
    return data


class _Resolver:
    def __init__(self, root: dict[str, Any], warnings: list[str]) -> None:
        self.root = root
        self.warnings = warnings

    def lookup(self, ref: str) -> Any:
        if not ref.startswith("#/"):
            self.warnings.append(f"External $ref not followed: {ref[:200]}")
            return {}
        node: Any = self.root
        for part in ref[2:].split("/"):
            part = part.replace("~1", "/").replace("~0", "~")
            if not isinstance(node, dict) or part not in node:
                self.warnings.append(f"Unresolvable $ref: {ref[:200]}")
                return {}
            node = node[part]
        return node

    def resolve(self, node: Any, depth: int = 0, seen: tuple[str, ...] = ()) -> Any:
        if depth > MAX_REF_DEPTH:
            return {}
        if isinstance(node, dict):
            if "$ref" in node and isinstance(node["$ref"], str):
                ref = node["$ref"]
                if ref in seen:
                    return {"type": "object", "x-circular-ref": ref}
                return self.resolve(copy.deepcopy(self.lookup(ref)), depth + 1, (*seen, ref))
            return {k: self.resolve(v, depth + 1, seen) for k, v in node.items()}
        if isinstance(node, list):
            return [self.resolve(v, depth + 1, seen) for v in node]
        return node


def _servers_v3(spec: dict[str, Any]) -> list[str]:
    out = []
    for s in spec.get("servers") or []:
        if isinstance(s, dict) and isinstance(s.get("url"), str):
            url = s["url"]
            for name, var in (s.get("variables") or {}).items():
                if isinstance(var, dict) and "default" in var:
                    url = url.replace("{" + name + "}", str(var["default"]))
            out.append(url)
    return out


def _servers_v2(spec: dict[str, Any]) -> list[str]:
    host = spec.get("host")
    if not host:
        return []
    base = spec.get("basePath") or ""
    schemes = spec.get("schemes") or ["https"]
    return [f"{sch}://{host}{base}" for sch in schemes if sch in ("http", "https")]


def parse_openapi(content: bytes | str | dict[str, Any], source_url: str | None = None) -> ImportedAPI:
    spec = content if isinstance(content, dict) else load_document(content)
    if "openapi" in spec:
        fmt, is_v3 = "openapi", True
        if not str(spec["openapi"]).startswith("3."):
            raise ImportErrorInvalid(f"Unsupported OpenAPI version {spec['openapi']!r}")
    elif str(spec.get("swagger", "")).startswith("2"):
        fmt, is_v3 = "swagger", False
    else:
        raise ImportErrorInvalid("Not an OpenAPI 3.x or Swagger 2.0 document")
    if not isinstance(spec.get("paths"), dict):
        raise ImportErrorInvalid("Document has no 'paths' object")

    warnings: list[str] = []
    resolver = _Resolver(spec, warnings)
    info = spec.get("info") or {}
    servers = _servers_v3(spec) if is_v3 else _servers_v2(spec)
    if source_url:
        servers = [urljoin(source_url, s) for s in servers] or [urljoin(source_url, "/")]
    schemes = (spec.get("components") or {}).get("securitySchemes") if is_v3 else \
        spec.get("securityDefinitions")
    schemes = resolver.resolve(schemes or {})
    global_security = spec.get("security")

    endpoints: list[EndpointSpec] = []
    for path, item in spec["paths"].items():
        if not isinstance(item, dict) or not isinstance(path, str):
            continue
        item = resolver.resolve(item)
        shared_params = item.get("parameters") or []
        for method in HTTP_METHODS:
            op = item.get(method)
            if not isinstance(op, dict):
                continue
            if len(endpoints) >= MAX_OPERATIONS:
                warnings.append(f"Operation limit {MAX_OPERATIONS} reached; remainder ignored")
                break
            params = _merge_params(shared_params, op.get("parameters") or [])
            body = None
            if is_v3 and isinstance(op.get("requestBody"), dict):
                body = _request_body_v3(op["requestBody"])
            elif not is_v3:
                body_params = [p for p in params if p.get("in") == "body"]
                form = [p for p in params if p.get("in") == "formData"]
                if body_params:
                    body = {"content_type": "application/json",
                            "schema": body_params[0].get("schema") or {},
                            "required": bool(body_params[0].get("required"))}
                elif form:
                    body = {"content_type": "application/x-www-form-urlencoded",
                            "schema": {"type": "object", "properties": {
                                p["name"]: {"type": p.get("type", "string")} for p in form}}}
                params = [p for p in params if p.get("in") not in ("body", "formData")]
                for p in params:  # normalise v2 inline types into a schema
                    if "schema" not in p and "type" in p:
                        p["schema"] = {k: p[k] for k in ("type", "format", "enum", "default",
                                                         "maximum", "minimum") if k in p}
            security = op.get("security", global_security)
            requires_auth: bool | None
            if security is None:
                requires_auth = None if not schemes else False
            else:
                requires_auth = bool(security) and not any(s == {} for s in security)
            example_body = None
            if body and isinstance(body.get("example"), (dict, list)):
                example_body = json.dumps(body["example"])
            endpoints.append(EndpointSpec(
                method=method.upper(), path=path,
                name=str(op.get("operationId") or op.get("summary") or f"{method.upper()} {path}")[:300],
                summary=str(op.get("summary") or op.get("description") or "")[:2000],
                parameters=params, request_body=body,
                responses={str(k): {"description": (v or {}).get("description", "")}
                           for k, v in (op.get("responses") or {}).items() if isinstance(v, dict)},
                security=security, requires_auth=requires_auth,
                deprecated=bool(op.get("deprecated")),
                tags=[str(t) for t in op.get("tags") or []][:20],
                example_body=example_body,
            ))

    return ImportedAPI(fmt, str(info.get("title") or "Imported API")[:300],
                       str(info.get("version") or "")[:50], servers, endpoints,
                       schemes if isinstance(schemes, dict) else {}, spec, warnings)


def _merge_params(shared: list[Any], own: list[Any]) -> list[dict[str, Any]]:
    merged: dict[tuple[str, str], dict[str, Any]] = {}
    for p in [*shared, *own]:
        if isinstance(p, dict) and "name" in p and "in" in p:
            clean = {k: v for k, v in p.items() if k in ("name", "in", "required", "schema",
                                                         "description", "example", "type",
                                                         "format", "enum", "default", "maximum",
                                                         "minimum", "deprecated")}
            if p["in"] == "path":
                clean["required"] = True
            merged[(p["name"], p["in"])] = clean
    return list(merged.values())


def _request_body_v3(rb: dict[str, Any]) -> dict[str, Any] | None:
    content = rb.get("content") or {}
    if not isinstance(content, dict) or not content:
        return None
    ctype = "application/json" if "application/json" in content else next(iter(content))
    media = content.get(ctype) or {}
    example = media.get("example")
    if example is None and isinstance(media.get("examples"), dict):
        first: Any = next(iter(media["examples"].values()), {})
        example = first.get("value") if isinstance(first, dict) else None
    schema = media.get("schema") or {}
    if example is None and isinstance(schema, dict):
        example = schema.get("example")
    return {"content_type": ctype, "schema": schema, "required": bool(rb.get("required")),
            "example": example}
